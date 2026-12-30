package workspace

import (
	"strings"
	"testing"
)

func TestStripExcludedDiffs(t *testing.T) {
	excluded := map[string]bool{
		".env":                      true,
		"dir with spaces/.env":      true,
		"weird\"name.env":           true,
		"nested/secret dir/a b.txt": true,
		"space secret.txt":          true,
		"tab\tsecret.txt":           true,
		"new secret.txt":            true,
	}

	diff := strings.Join([]string{
		"diff --git a/src/keep.go b/src/keep.go",
		"--- a/src/keep.go",
		"+++ b/src/keep.go",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git a/dev/null b/.env",
		"--- /dev/null",
		"+++ b/.env",
		"@@ -0,0 +1 @@",
		"+SECRET=1",
		"diff --git a/dir with spaces/.env b/dir with spaces/.env",
		"--- a/dir with spaces/.env",
		"+++ b/dir with spaces/.env",
		"@@ -1 +0,0 @@",
		"-SECRET=2",
		`diff --git "a/weird\"name.env" "b/weird\"name.env"`,
		`--- "a/weird\"name.env"`,
		`+++ "b/weird\"name.env"`,
		"@@ -1 +1 @@",
		"-a",
		"+b",
		"diff --git a/dev/null b/nested/secret dir/a b.txt",
		"--- /dev/null",
		"+++ b/nested/secret dir/a b.txt",
		"@@ -0,0 +1 @@",
		"+hidden",
		"diff --git c/space secret.txt w/space secret.txt",
		"--- c/space secret.txt\t",
		"+++ w/space secret.txt\t",
		"@@ -1 +1 @@",
		"-old",
		"+new",
		`diff --git "c/tab\tsecret.txt" "w/tab\tsecret.txt"`,
		`--- "c/tab\tsecret.txt"`,
		`+++ "w/tab\tsecret.txt"`,
		"@@ -1 +1 @@",
		"-old",
		"+new",
		"diff --git 1/new secret.txt 2/new secret.txt",
		"--- /dev/null",
		"+++ 2/new secret.txt\t",
		"@@ -0,0 +1 @@",
		"+a",
		"diff --git c/keep.txt w/keep.txt",
		"--- c/keep.txt",
		"+++ w/keep.txt",
		"@@ -1 +1 @@",
		"-keep old",
		"+keep new",
		"diff --git a/src/keep two.go b/src/keep two.go",
		"--- a/src/keep two.go",
		"+++ b/src/keep two.go",
		"@@ -1 +1 @@",
		"-x",
		"+y",
		"",
	}, "\n")

	got := StripExcludedDiffs(diff, excluded)
	for _, forbidden := range []string{"SECRET=1", "SECRET=2", "weird", "hidden", "space secret.txt", "tab\tsecret.txt", "new secret.txt"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("excluded content %q leaked in:\n%s", forbidden, got)
		}
	}
	for _, kept := range []string{"src/keep.go", "+new", "diff --git c/keep.txt w/keep.txt", "-keep old", "+keep new", "src/keep two.go", "+y"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("expected kept content %q missing in:\n%s", kept, got)
		}
	}
}
