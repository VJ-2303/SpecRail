package redact

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestNewFiltersEnvKeysAndLengths(t *testing.T) {
	env := []string{
		"API_KEY=good-secret-value",
		"SHORT_KEY=short",             // < 8 chars ignored
		"LONG_TOKEN=another-secret-1", // matches TOKEN
		"DB_PASSWORD=super-secret-pw", // matches PASS
		"MY_SECRET=secret-12345",
		"AUTH_HEADER=auth-value-123",
		"MY_CREDENTIAL=cred-value-123",
		"SESSION_COOKIE=cookie-value-123",
		"DB_DSN=postgres://dsn-value",
		"SSH_PRIVATE=private-value-1",
		"PLAIN_VALUE=plain-value-12345", // no credential keyword
		"=orphan",                       // missing key
		"NO_EQUALS",                     // malformed entry
		"CASELESS_key=case-key-value",
	}
	r := New(env)

	for _, secret := range []string{
		"good-secret-value",
		"another-secret-1",
		"super-secret-pw",
		"secret-12345",
		"auth-value-123",
		"cred-value-123",
		"cookie-value-123",
		"postgres://dsn-value",
		"private-value-1",
		"case-key-value",
	} {
		got := r.RedactString("prefix " + secret + " suffix")
		want := "prefix " + Replacement + " suffix"
		if got != want {
			t.Errorf("secret %q: got %q, want %q", secret, got, want)
		}
	}
	for _, notSecret := range []string{"short", "plain-value-12345"} {
		got := r.RedactString("prefix " + notSecret + " suffix")
		if got != "prefix "+notSecret+" suffix" {
			t.Errorf("non-secret %q was redacted: %q", notSecret, got)
		}
	}
}

func TestExtraSecrets(t *testing.T) {
	r := New(nil, "extra-secret-value", "short", "")
	if got := r.RedactString("a extra-secret-value b"); got != "a "+Replacement+" b" {
		t.Fatalf("got %q", got)
	}
	if got := r.RedactString("a short b"); got != "a short b" {
		t.Fatalf("short extra secret was redacted: %q", got)
	}
}

func TestOverlappingSecretsLongestMatchFirst(t *testing.T) {
	r := New(nil, "abcdefgh", "abcdefghij", "cdefghij")
	got := r.RedactString("x abcdefghij y")
	if got != "x "+Replacement+" y" {
		t.Fatalf("longest-first failed: %q", got)
	}
	if strings.Contains(got, "ij") || strings.Contains(got, "cdef") {
		t.Fatalf("fragment leaked: %q", got)
	}

	// Overlap at a later offset where a shorter secret starts earlier must not
	// leave a fragment of the longer overlapping one.
	r2 := New(nil, "01234567", "34567890ab")
	got2 := r2.RedactString("01234567890ab")
	if strings.Contains(got2, "890ab") {
		t.Fatalf("fragment leaked: %q", got2)
	}
}

func TestJSONEscapedLiteralForms(t *testing.T) {
	secret := "pa\"ss\\word\nline<tag>&"
	r := New(nil, secret)
	obj := map[string]string{
		"msg":  "before " + secret + " after",
		"html": "x " + secret + " y",
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Raw byte-level fallback (invalid JSON wrapper) must still redact JSON-escaped forms.
	wrapped := append([]byte("LOG_PREFIX "), raw...)
	redactedRaw := string(r.RedactBytes(wrapped))
	if strings.Contains(redactedRaw, `pa\"ss\\word`) || strings.Contains(redactedRaw, `\u003ctag\u003e`) {
		t.Fatalf("JSON-escaped secret leaked in raw fallback redaction: %s", redactedRaw)
	}
	if !strings.Contains(redactedRaw, Replacement) {
		t.Fatalf("raw fallback redaction missing marker: %s", redactedRaw)
	}
	// Valid JSON byte-level redaction must stay valid JSON and redact values.
	redacted := r.RedactBytes(raw)
	if !json.Valid(redacted) {
		t.Fatalf("RedactBytes produced invalid JSON: %s", redacted)
	}
	if strings.Contains(string(redacted), "ss\\\\word") {
		t.Fatalf("secret leaked in JSON bytes: %s", redacted)
	}
	var parsed map[string]string
	if err := json.Unmarshal(redacted, &parsed); err != nil {
		t.Fatalf("unmarshal redacted: %v", err)
	}
	for k, v := range parsed {
		if strings.Contains(v, "word") || strings.Contains(v, "ss") {
			t.Errorf("key %s leaked: %q", k, v)
		}
		if !strings.Contains(v, Replacement) {
			t.Errorf("key %s missing marker: %q", k, v)
		}
	}

	// RedactJSON walks values and re-marshals valid JSON.
	clean, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if !json.Valid(clean) {
		t.Fatalf("RedactJSON invalid JSON: %s", clean)
	}
	parsed = nil
	if err := json.Unmarshal(clean, &parsed); err != nil {
		t.Fatalf("unmarshal RedactJSON output: %v", err)
	}
	for k, v := range parsed {
		if v != "before "+Replacement+" after" && v != "x "+Replacement+" y" {
			t.Errorf("key %s unexpected value: %q", k, v)
		}
	}
}

func TestRedactJSONNestedAndKeys(t *testing.T) {
	r := New(nil, "topsecretvalue")
	raw := []byte(`{
		"topsecretvalue_key": "value topsecretvalue",
		"nested": {"list": ["a", 123, true, null, {"k": "topsecretvalue"}]},
		"big": 9007199254740993,
		"plain": "nothing here"
	}`)
	out, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if !json.Valid(out) {
		t.Fatalf("invalid JSON: %s", out)
	}
	if strings.Contains(string(out), "topsecretvalue") {
		t.Fatalf("secret leaked: %s", out)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !strings.Contains(string(out), "9007199254740993") {
		t.Errorf("large integer precision lost: %s", out)
	}
	if parsed[Replacement+"_key"] != "value "+Replacement {
		t.Errorf("redacted key/value mismatch: %v", parsed)
	}
	if parsed["plain"] != "nothing here" {
		t.Errorf("plain value changed: %v", parsed["plain"])
	}
}

func TestRedactJSONErrors(t *testing.T) {
	r := New(nil)
	for _, raw := range []string{"", "   ", "{", `{"a":1}{"b":2}`, "not json"} {
		if out, err := r.RedactJSON([]byte(raw)); err == nil {
			t.Errorf("RedactJSON(%q) = %q, nil; want error", raw, out)
		}
	}
}

func TestRedactJSONTopLevelScalars(t *testing.T) {
	r := New(nil, "secretvalue1")
	cases := map[string]string{
		`"secretvalue1"`:      `"[REDACTED]"`,
		`null`:                `null`,
		`true`:                `true`,
		`42`:                  `42`,
		`["secretvalue1", 1]`: `["[REDACTED]",1]`,
	}
	for in, want := range cases {
		out, err := r.RedactJSON([]byte(in))
		if err != nil {
			t.Errorf("RedactJSON(%s): %v", in, err)
			continue
		}
		if string(out) != want {
			t.Errorf("RedactJSON(%s) = %s, want %s", in, out, want)
		}
	}
}

func TestStaticPatterns(t *testing.T) {
	r := New(nil)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\nabcd\n-----END RSA PRIVATE KEY-----"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "pem block",
			in:   "before\n" + pem + "\nafter",
			want: "before\n" + Replacement + "\nafter",
		},
		{
			name: "pem openssh",
			in:   "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
			want: Replacement,
		},
		{
			name: "pem truncated without end marker",
			in:   "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\nabcd",
			want: "before\n" + Replacement,
		},
		{
			name: "pem header only truncated",
			in:   "-----BEGIN PRIVATE KEY-----",
			want: Replacement,
		},
		{
			name: "pem truncated followed by another block",
			in:   "-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\nsecret-tail",
			want: Replacement + "\n" + Replacement,
		},
		{
			name: "bearer preserves prefix",
			in:   "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
			want: "Authorization: Bearer " + Replacement,
		},
		{
			name: "bearer lowercase",
			in:   "authorization: bearer abcdef123456",
			want: "authorization: bearer " + Replacement,
		},
		{
			name: "openai key",
			in:   "key=sk-abcdefghijklmnop1234 end",
			want: "key=" + Replacement + " end",
		},
		{
			name: "openai key with underscore dash",
			in:   "sk-proj_abc-def_1234567890",
			want: Replacement,
		},
		{
			name: "github ghp",
			in:   "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
			want: Replacement,
		},
		{
			name: "github gho",
			in:   "gho_abcdefghijklmnopqrstuvwxyz0123456789",
			want: Replacement,
		},
		{
			name: "github fine grained",
			in:   "github_pat_abcdefghijklmnopqrstuvwxyz0123456789",
			want: Replacement,
		},
		{
			name: "aws akia",
			in:   "aws AKIAIOSFODNN7EXAMPLE x",
			want: "aws " + Replacement + " x",
		},
		{
			name: "aws asia",
			in:   "aws ASIAIOSFODNN7EXAMPLE",
			want: "aws " + Replacement,
		},
		{
			name: "url credentials",
			in:   "postgres://user:supersecret@db.example.com:5432/app",
			want: "postgres://" + Replacement + "@db.example.com:5432/app",
		},
		{
			name: "https url user only",
			in:   "https://tokenuser@example.com/path",
			want: "https://" + Replacement + "@example.com/path",
		},
		{
			name: "short sk not redacted",
			in:   "task-manager sk-abc",
			want: "task-manager sk-abc",
		},
		{
			name: "short github token not redacted",
			in:   "ghp_short",
			want: "ghp_short",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.RedactString(tc.in); got != tc.want {
				t.Errorf("RedactString(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestStaticPatternsInJSONStayValid(t *testing.T) {
	r := New(nil)
	raw := []byte(`{"auth":"Bearer abcdef123456","url":"https://u:p@host/x","key":"sk-abcdefghijklmnop","aws":"AKIAIOSFODNN7EXAMPLE"}`)
	out, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if !json.Valid(out) {
		t.Fatalf("invalid JSON: %s", out)
	}
	var parsed map[string]string
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed["auth"] != "Bearer "+Replacement {
		t.Errorf("auth = %q", parsed["auth"])
	}
	if parsed["url"] != "https://"+Replacement+"@host/x" {
		t.Errorf("url = %q", parsed["url"])
	}
	if parsed["key"] != Replacement || parsed["aws"] != Replacement {
		t.Errorf("unexpected: %v", parsed)
	}
}

func TestRedactBytesAndEmptyInputs(t *testing.T) {
	r := New([]string{"API_KEY=abcdefgh"}, "")
	if got := r.RedactBytes(nil); got != nil {
		t.Errorf("RedactBytes(nil) = %v, want nil", got)
	}
	if got := r.RedactBytes([]byte{}); len(got) != 0 {
		t.Errorf("RedactBytes(empty) = %q, want empty", got)
	}
	if got := r.RedactString(""); got != "" {
		t.Errorf("RedactString(\"\") = %q", got)
	}
	in := []byte("v=abcdefgh")
	out := r.RedactBytes(in)
	if string(out) != "v="+Replacement {
		t.Errorf("RedactBytes = %q", out)
	}
	if string(in) != "v=abcdefgh" {
		t.Errorf("RedactBytes mutated input: %q", in)
	}
	var nilR *Redactor
	if got := nilR.RedactString("abc"); got != "abc" {
		t.Errorf("nil Redactor = %q", got)
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("RAIL_TEST_TOKEN", "env-token-12345")
	r := NewFromEnv("explicit-secret-1")
	if got := r.RedactString("a env-token-12345 b explicit-secret-1"); got != "a "+Replacement+" b "+Replacement {
		t.Fatalf("got %q", got)
	}
}

func TestRedactBytesHandlesJSONAndPEM(t *testing.T) {
	r := New(nil, "json-secret-value")
	raw := `{"pem":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234","secret":"json-secret-value","ok":true}`
	got := string(r.RedactBytes([]byte(raw)))
	if !json.Valid([]byte(got)) {
		t.Fatalf("produced invalid JSON: %s", got)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if strings.Contains(got, "PRIVATE KEY") || strings.Contains(got, "json-secret-value") {
		t.Fatalf("leaked secret: %s", got)
	}
	if parsed["pem"] != Replacement || parsed["secret"] != Replacement || parsed["ok"] != true {
		t.Fatalf("parsed = %v", parsed)
	}

	if got := string(r.RedactBytes([]byte("plain json-secret-value text"))); got != "plain "+Replacement+" text" {
		t.Errorf("plain RedactBytes = %q", got)
	}
	var nilR *Redactor
	if got := nilR.RedactBytes([]byte(`{"a":"b"}`)); string(got) != `{"a":"b"}` {
		t.Errorf("nil RedactBytes = %q", got)
	}
}

func TestRedactJSONUnicodeEscapesAndHTML(t *testing.T) {
	secret := `pa"ss\word` + "\n" + `line<tag>&` + "\u2028end"
	r := New(nil, secret)
	raw, err := json.Marshal(map[string]any{
		"nested": []any{map[string]string{"a": "x " + secret + " y"}, 42, nil, true},
		"html":   "before <tag> & " + secret,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	if !json.Valid(out) {
		t.Fatalf("invalid JSON: %s", out)
	}
	if strings.Contains(string(out), "word") || strings.Contains(string(out), `pa\"ss`) {
		t.Fatalf("secret leaked: %s", out)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed["html"] != "before <tag> & "+Replacement {
		t.Errorf("html = %q", parsed["html"])
	}
	nested := parsed["nested"].([]any)
	if nested[0].(map[string]any)["a"] != "x "+Replacement+" y" {
		t.Errorf("nested = %v", nested)
	}
}

func TestRedactJSONRejectsTrailingGarbage(t *testing.T) {
	r := New(nil, "secret-value-1")
	if _, err := r.RedactJSON([]byte(`{"a":1} garbage`)); err == nil {
		t.Fatal("RedactJSON accepted trailing garbage")
	}
	if _, err := r.RedactJSON([]byte(`{"a":1}s`)); err == nil {
		t.Fatal("RedactJSON accepted trailing token")
	}
}

func TestRedactLongInputNoLeakOrBreak(t *testing.T) {
	r := New(nil, strings.Repeat("z", 64))
	long := strings.Repeat("a", 200000) + " -----BEGIN RSA PRIVATE KEY-----\nTAIL"
	out := r.RedactString(long)
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "TAIL") {
		t.Fatalf("long truncated PEM not fully redacted (len %d)", len(out))
	}
	if !strings.HasSuffix(out, Replacement) {
		t.Fatalf("expected output to end with %q", Replacement)
	}
}

func TestConcurrentRedaction(t *testing.T) {
	r := New([]string{"API_KEY=concurrent-secret-value"}, "another-secret-value")
	in := `{"a":"Bearer tok_1234567890","b":"concurrent-secret-value another-secret-value","c":"sk-abcdefghijklmnop"}`
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				out, err := r.RedactJSON([]byte(in))
				if err != nil {
					t.Errorf("RedactJSON: %v", err)
					return
				}
				if !json.Valid(out) {
					t.Errorf("invalid JSON: %s", out)
					return
				}
				if strings.Contains(string(out), "concurrent-secret-value") ||
					strings.Contains(string(out), "another-secret-value") ||
					strings.Contains(string(out), "sk-abc") {
					t.Errorf("secret leaked: %s", out)
					return
				}
				if strings.Contains(r.RedactString(in), "concurrent-secret-value") {
					t.Errorf("RedactString leaked")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestRedactJSONNoHTMLEscaping(t *testing.T) {
	r := New(nil, "env-secret-123")
	raw := []byte(`{"expr":"a < b && c > d env-secret-123","num":9007199254740993}`)
	out, err := r.RedactJSON(raw)
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	s := string(out)
	if strings.Contains(s, `\u003c`) || strings.Contains(s, `\u003e`) || strings.Contains(s, `\u0026`) {
		t.Fatalf("RedactJSON HTML-escaped output: %s", s)
	}
	if !strings.Contains(s, `"a < b && c > d [REDACTED]"`) {
		t.Fatalf("expected unescaped HTML chars and redaction, got %s", s)
	}
	if !strings.Contains(s, "9007199254740993") {
		t.Fatalf("expected json.Number preserved, got %s", s)
	}
	if strings.HasSuffix(s, "\n") {
		t.Fatalf("expected trailing newline trimmed, got %q", s)
	}
	if _, err := r.RedactJSON([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatal("expected trailing JSON value rejected")
	}
}

func TestFindSecretIssues(t *testing.T) {
	const (
		envVal = "super-env-val-99"
		pemVal = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----"
		brVal  = "eyJhbGciOiJIUzI1NiJ9.payload.sig"
		skVal  = "sk-abcdefghijklmnop1234"
		ghVal  = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
		awsVal = "AKIAIOSFODNN7EXAMPLE"
		urlVal = "postgres://dbuser:dbpass@db.example.com:5432/app"
	)
	r := New([]string{"MY_API_KEY=" + envVal})

	doc := `{
		"steps": [
			{
				"invariants": [
					"clean",
					"use ` + envVal + `"
				]
			}
		],
		"pem": "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA1234\\n-----END RSA PRIVATE KEY-----",
		"auth": "Bearer ` + brVal + `",
		"openai": "` + skVal + `",
		"gh": "` + ghVal + `",
		"aws": "` + awsVal + `",
		"dsn": "` + urlVal + `",
		"bad-key": "clean",
		"` + envVal + `_k": "ok",
		"plain": 123
	}`

	issues, err := r.FindSecretIssues([]byte(doc))
	if err != nil {
		t.Fatalf("FindSecretIssues: %v", err)
	}

	got := make(map[string]string, len(issues))
	for _, iss := range issues {
		got[iss.Path] = iss.Rule
		for _, secret := range []string{envVal, pemVal, "MIIEowIBAAKCAQEA1234", brVal, skVal, ghVal, awsVal, "dbpass"} {
			if strings.Contains(iss.Path, secret) || strings.Contains(iss.Rule, secret) {
				t.Fatalf("SecretIssue leaked secret %q: %+v", secret, iss)
			}
		}
	}

	want := map[string]string{
		"$.steps[0].invariants[1]": "env_secret",
		"$.pem":                    "static_pattern:pem_private_key",
		"$.auth":                   "static_pattern:bearer_token",
		"$.openai":                 "static_pattern:openai_key",
		"$.gh":                     "static_pattern:github_token",
		"$.aws":                    "static_pattern:aws_key",
		"$.dsn":                    "static_pattern:url_userinfo",
		"$.<redacted-key>":         "env_secret",
	}
	if len(got) != len(want) {
		t.Fatalf("FindSecretIssues count=%d want=%d: got=%+v", len(got), len(want), issues)
	}
	for p, rule := range want {
		if got[p] != rule {
			t.Errorf("issue[%s] = %q, want %q", p, got[p], rule)
		}
	}

	// Nil receiver and invalid/trailing JSON errors.
	var nilR *Redactor
	if _, err := nilR.FindSecretIssues([]byte(`{}`)); err == nil {
		t.Fatal("expected error for nil redactor")
	}
	if _, err := r.FindSecretIssues([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatal("expected error for trailing JSON value")
	}
	if _, err := r.FindSecretIssues([]byte(`{`)); err == nil {
		t.Fatal("expected error for invalid JSON")
	}

	// Password-only RFC 3986 userinfo is redacted, while already-redacted placeholders are not re-flagged.
	pwURL := `redis://:mysecretpass@cache.example:6379/0`
	if gotRed := r.RedactString(pwURL); gotRed != `redis://[REDACTED]@cache.example:6379/0` {
		t.Fatalf("password-only URL not redacted: %q", gotRed)
	}
	redactedJSON := []byte(`{"dsn":"postgres://[REDACTED]@db.example.com/app"}`)
	if iss, err := r.FindSecretIssues(redactedJSON); err != nil || len(iss) != 0 {
		t.Fatalf("already-redacted URL placeholder falsely flagged: issues=%+v err=%v", iss, err)
	}
}
