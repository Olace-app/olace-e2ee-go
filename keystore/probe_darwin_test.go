//go:build darwin

package keystore

import (
	"os"
	"path/filepath"
	"testing"
)

// The truth table for the gate that keeps a background daemon from
// putting a modal keychain dialog in front of whoever is at the Mac.
//
// Deliberately NOT an end-to-end test of Available(). Exercising the
// ungated path is exactly the thing that raises the dialog, so a test
// that "proved" the gate by removing it would interrupt the person
// running the suite. The gate is a pure function of the filesystem for
// that reason: it is the part that can be tested without a person in the
// loop, and Available() does nothing but consult it.
func TestProbeSafe(t *testing.T) {
	keychains := func(t *testing.T, names ...string) string {
		t.Helper()
		home := t.TempDir()
		if names != nil {
			dir := filepath.Join(home, "Library", "Keychains")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, n := range names {
				if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return home
	}

	cases := []struct {
		name  string
		files []string
		want  bool
	}{
		// The case that fired on a real Mac: a HOME with nothing under
		// it, which is every scratch-HOME test run and every sandboxed
		// or redirected HOME.
		{"no Library/Keychains at all", nil, false},
		{"the directory exists but is empty", []string{}, false},
		{"the ordinary macOS default", []string{"login.keychain-db"}, true},
		// Pre-Sierra naming still resolves, and a renamed default
		// keychain is a legitimate setup we must not push onto the
		// weaker machine-id key for no reason.
		{"the older filename", []string{"login.keychain"}, true},
		{"a renamed default", []string{"work.keychain-db"}, true},
		{"unrelated files only", []string{"README", "metadata.plist"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", keychains(t, tc.files...))
			if got := probeSafe(); got != tc.want {
				t.Fatalf("probeSafe() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Every uncertain answer must be false. Returning true costs a dialog;
// returning false costs the machine-id fallback, which the package header
// already describes as the intended degraded mode.
func TestProbeSafeFailsTowardsTheFallback(t *testing.T) {
	t.Setenv("HOME", "")
	if probeSafe() {
		t.Fatal("an unresolvable HOME must not be treated as probeable")
	}

	// A Keychains path that is a FILE rather than a directory: ReadDir
	// fails, and the answer has to be false rather than an error nobody
	// checks.
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "Library"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "Library", "Keychains"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if probeSafe() {
		t.Fatal("an unreadable Keychains path must not be treated as probeable")
	}
}
