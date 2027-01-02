package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

// SecretIssue identifies a secret detected in a JSON document by JSONPath and
// rule class without ever echoing the secret value itself.
type SecretIssue struct {
	Path string
	Rule string
}

// Replacement is the marker substituted for every redacted secret. It is
// deliberately free of JSON-significant characters so replacing it inside a
// JSON string value never breaks JSON syntax.
const Replacement = "[REDACTED]"

// envKeyPattern matches environment variable names whose values may contain
// credentials, per docs/plan.md Section 8.
var envKeyPattern = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASS|AUTH|CRED|COOKIE|DSN|PRIVATE)`)

type staticPattern struct {
	name string
	re   *regexp.Regexp
	repl string
}

var staticPatterns = []staticPattern{
	{
		name: "pem_private_key",
		// PEM private key blocks (RSA, EC, OPENSSH, ENCRYPTED, PKCS#8, ...),
		// including truncated blocks with no -----END ...----- trailer.
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)`),
		repl: Replacement,
	},
	{
		name: "bearer_token",
		re:   regexp.MustCompile(`(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]+)`),
		repl: "${1}" + Replacement,
	},
	{
		name: "openai_key",
		re:   regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`),
		repl: Replacement,
	},
	{
		name: "github_token",
		re:   regexp.MustCompile(`\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}`),
		repl: Replacement,
	},
	{
		name: "aws_key",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}`),
		repl: Replacement,
	},
	{
		name: "url_userinfo",
		re:   regexp.MustCompile(`(://)([^/\s:@"'<>]+(?::[^/\s@"'<>]*)?|:[^/\s@"'<>]+)@`),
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
	trie *trieNode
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

	root := &trieNode{children: make(map[byte]*trieNode)}
	for lit := range seen {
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
	return &Redactor{trie: root}
}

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
	if len(r.trie.children) == 0 {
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

func (r *Redactor) RedactBytes(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	if out, err := r.RedactJSON(b); err == nil {
		return out
	}
	return []byte(r.RedactString(string(b)))
}

func decodeSingleJSON(raw []byte) (any, error) {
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
	return value, nil
}

// RedactJSON decodes raw JSON, redacts every string value (and key if it
// contains a secret) value-by-value, and re-marshals it without HTML-escaping
// '<', '>', or '&' so the output is guaranteed to be valid JSON. Numbers are
// preserved via json.Number.
func (r *Redactor) RedactJSON(raw []byte) ([]byte, error) {
	if r == nil {
		return nil, errors.New("redact: nil redactor")
	}
	value, err := decodeSingleJSON(raw)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r.redactJSONValue(value)); err != nil {
		return nil, fmt.Errorf("redact: marshal JSON: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// FindSecretIssues decodes raw JSON value-by-value and reports exact JSONPath(s)
// and rule class ("env_secret" or "static_pattern:<name>") for any detected
// secrets without ever echoing the secret value itself.
func (r *Redactor) FindSecretIssues(raw []byte) ([]SecretIssue, error) {
	if r == nil {
		return nil, errors.New("redact: nil redactor")
	}
	value, err := decodeSingleJSON(raw)
	if err != nil {
		return nil, err
	}
	var issues []SecretIssue
	r.collectSecretIssues("$", value, &issues)
	return issues, nil
}

func (r *Redactor) collectSecretIssues(jsonPath string, v any, issues *[]SecretIssue) {
	switch x := v.(type) {
	case string:
		for _, rule := range r.findStringRules(x) {
			*issues = append(*issues, SecretIssue{Path: jsonPath, Rule: rule})
		}
	case []any:
		for i, elem := range x {
			r.collectSecretIssues(fmt.Sprintf("%s[%d]", jsonPath, i), elem, issues)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			keyRules := r.findStringRules(k)
			var childPath string
			if len(keyRules) > 0 {
				childPath = jsonPath + ".<redacted-key>"
				for _, rule := range keyRules {
					*issues = append(*issues, SecretIssue{Path: childPath, Rule: rule})
				}
			} else if isSimpleJSONKey(k) {
				childPath = jsonPath + "." + k
			} else {
				childPath = fmt.Sprintf("%s[%q]", jsonPath, k)
			}
			r.collectSecretIssues(childPath, x[k], issues)
		}
	}
}

func (r *Redactor) findStringRules(s string) []string {
	if s == "" {
		return nil
	}
	var rules []string
	afterLit := r.replaceLiterals(s)
	if afterLit != s {
		rules = append(rules, "env_secret")
	}
	for _, p := range staticPatterns {
		if p.name == "url_userinfo" {
			matches := p.re.FindAllStringSubmatch(afterLit, -1)
			matchedReal := false
			for _, m := range matches {
				if len(m) >= 3 && m[2] != Replacement {
					matchedReal = true
					break
				}
			}
			if matchedReal {
				rules = append(rules, "static_pattern:"+p.name)
			}
			continue
		}
		if p.re.MatchString(afterLit) {
			rules = append(rules, "static_pattern:"+p.name)
		}
	}
	return rules
}

func isSimpleJSONKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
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
