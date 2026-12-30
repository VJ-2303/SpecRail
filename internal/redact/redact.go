package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Replacement is the marker substituted for every redacted secret. It is
// deliberately free of JSON-significant characters so replacing it inside a
// JSON string value never breaks JSON syntax.
const Replacement = "[REDACTED]"

// envKeyPattern matches environment variable names whose values may contain
// credentials, per docs/plan.md Section 8.
var envKeyPattern = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASS|AUTH|CRED|COOKIE|DSN|PRIVATE)`)

type staticPattern struct {
	re   *regexp.Regexp
	repl string
}

// staticPatterns are applied in order after literal secret replacement.
var staticPatterns = []staticPattern{
	{
		// PEM private key blocks (RSA, EC, OPENSSH, ENCRYPTED, PKCS#8, ...),
		// including truncated blocks with no -----END ...----- trailer.
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)`),
		repl: Replacement,
	},
	{
		// Authorization: Bearer <token> — keep the "Bearer " prefix.
		re:   regexp.MustCompile(`(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]+)`),
		repl: "${1}" + Replacement,
	},
	{
		re:   regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`),
		repl: Replacement,
	},
	{
		// GitHub classic and fine-grained tokens.
		re:   regexp.MustCompile(`\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}`),
		repl: Replacement,
	},
	{
		// AWS access key IDs.
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}`),
		repl: Replacement,
	},
	{
		// URL credentials: keep scheme ("://") and host, redact "user:pass".
		re:   regexp.MustCompile(`(://)([^/\s:@"'<>]+(?::[^/\s@"'<>]*)?)@`),
		repl: "${1}" + Replacement + "@",
	},
}

type trieNode struct {
	children map[byte]*trieNode
	terminal bool
}

// Redactor performs value-by-value secret redaction. It is immutable after
// construction and safe for concurrent use by multiple goroutines.
type Redactor struct {
	literals []string
	trie     *trieNode
}

// New builds a Redactor from environ entries ("KEY=VALUE" pairs as returned by
// os.Environ) plus explicit extraSecrets (for example a resolved inference API
// key regardless of its environment variable name). Only environment values
// from credential-looking keys and only literal secrets of length >= 8 are
// collected.
func New(environ []string, extraSecrets ...string) *Redactor {
	seen := make(map[string]struct{})
	add := func(val string) {
		if len(val) < 8 {
			return
		}
		for _, form := range secretForms(val) {
			if form != "" {
				seen[form] = struct{}{}
			}
		}
	}
	for _, entry := range environ {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if envKeyPattern.MatchString(key) {
			add(val)
		}
	}
	for _, secret := range extraSecrets {
		add(secret)
	}

	literals := make([]string, 0, len(seen))
	for lit := range seen {
		literals = append(literals, lit)
	}
	// Longest-match-first so overlapping secrets never leave trailing
	// fragments behind.
	sort.Slice(literals, func(i, j int) bool {
		if len(literals[i]) != len(literals[j]) {
			return len(literals[i]) > len(literals[j])
		}
		return literals[i] < literals[j]
	})

	root := &trieNode{children: make(map[byte]*trieNode)}
	for _, lit := range literals {
		node := root
		for i := 0; i < len(lit); i++ {
			child, ok := node.children[lit[i]]
			if !ok {
				child = &trieNode{children: make(map[byte]*trieNode)}
				node.children[lit[i]] = child
			}
			node = child
		}
		node.terminal = true
	}
	return &Redactor{literals: literals, trie: root}
}

// NewFromEnv builds a Redactor from the current process environment plus any
// extraSecrets.
func NewFromEnv(extraSecrets ...string) *Redactor {
	return New(os.Environ(), extraSecrets...)
}

// secretForms returns the raw secret plus its common JSON-string-escaped
// representations so redaction also catches secrets serialized into JSON text.
func secretForms(secret string) []string {
	forms := []string{secret}
	if escaped, err := marshalJSONStringContent(secret, true); err == nil && escaped != secret {
		forms = append(forms, escaped)
	}
	if plain, err := marshalJSONStringContent(secret, false); err == nil && plain != secret {
		forms = append(forms, plain)
	}
	return forms
}

func marshalJSONStringContent(s string, escapeHTML bool) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return "", err
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	if len(out) >= 2 && out[0] == '"' && out[len(out)-1] == '"' {
		out = out[1 : len(out)-1]
	}
	return out, nil
}

// RedactString redacts literal secrets and well-known credential patterns from
// s. The replacement marker is JSON-safe.
func (r *Redactor) RedactString(s string) string {
	if r == nil || s == "" {
		return s
	}
	out := r.replaceLiterals(s)
	for _, p := range staticPatterns {
		out = p.re.ReplaceAllString(out, p.repl)
	}
	return out
}

// replaceLiterals scans s left to right using the literal trie. It picks the
// longest literal at each position and merges any overlapping match that
// extends past the current end, so overlapping secrets never leave trailing
// fragments behind.
func (r *Redactor) replaceLiterals(s string) string {
	if len(r.literals) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		n := r.longestMatchAt(s, i)
		if n == 0 {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := i + n
		for j := i + 1; j < end; j++ {
			if m := r.longestMatchAt(s, j); j+m > end {
				end = j + m
			}
		}
		b.WriteString(Replacement)
		i = end
	}
	return b.String()
}

func (r *Redactor) longestMatchAt(s string, start int) int {
	node := r.trie
	best := 0
	for i := start; i < len(s); i++ {
		next, ok := node.children[s[i]]
		if !ok {
			break
		}
		node = next
		if node.terminal {
			best = i - start + 1
		}
	}
	return best
}

// RedactStringSafeForJSON redacts s while preserving JSON syntax. If s is
// valid JSON it is redacted value-by-value and re-marshaled so patterns such
// as truncated PEM blocks cannot consume surrounding quotes or structural
// characters. Non-JSON input falls back to RedactString.
func (r *Redactor) RedactStringSafeForJSON(s string) string {
	if r == nil || s == "" {
		return s
	}
	raw := []byte(s)
	if json.Valid(raw) {
		if out, err := r.RedactJSON(raw); err == nil {
			return string(out)
		}
	}
	return r.RedactString(s)
}

// RedactBytes redacts b and returns a new slice. Empty or nil input is
// returned unchanged. Valid JSON input is redacted structurally and
// re-marshaled so the result remains valid JSON even for patterns spanning
// JSON string boundaries.
func (r *Redactor) RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	if json.Valid(b) {
		if out, err := r.RedactJSON(b); err == nil {
			return out
		}
	}
	return []byte(r.RedactString(string(b)))
}

// RedactJSON decodes raw JSON, redacts every string value (and key if it
// contains a secret) value-by-value, and re-marshals it so the output is
// guaranteed to be valid JSON. Numbers are preserved via json.Number.
func (r *Redactor) RedactJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("redact: decode JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("redact: unexpected trailing JSON value")
		}
		return nil, fmt.Errorf("redact: trailing data after JSON: %w", err)
	}
	out, err := json.Marshal(r.redactJSONValue(value))
	if err != nil {
		return nil, fmt.Errorf("redact: marshal JSON: %w", err)
	}
	return out, nil
}

func (r *Redactor) redactJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return r.RedactString(x)
	case []any:
		for i := range x {
			x[i] = r.redactJSONValue(x[i])
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			redactedKey := r.RedactString(k)
			out[redactedKey] = r.redactJSONValue(val)
		}
		return out
	default:
		return v
	}
}
