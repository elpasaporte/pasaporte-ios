package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// must stops the test at an error that is not what the test is about.
func must(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

// wantError checks that err is set and its message holds want.
func wantError(t *testing.T, err error, want string) {
	t.Helper()

	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want an error with %q, got %v", want, err)
	}
}

func write(t *testing.T, dir, path, text string) {
	t.Helper()

	full := filepath.Join(dir, path)
	must(t, os.MkdirAll(filepath.Dir(full), 0o700))
	must(t, os.WriteFile(full, []byte(text), 0o600))
}

func read(t *testing.T, dir, path string) string {
	t.Helper()

	text, err := os.ReadFile(filepath.Join(dir, path)) //nolint:gosec // a test's own temporary folder
	must(t, err)

	return string(text)
}
