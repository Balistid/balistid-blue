package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// rec is Laurel's record of an open of inode ino under key, in the shape the decoy service matches.
func rec(key string, ino uint64) string { return recBy("/usr/bin/head", key, ino) }

// recBy is rec of a process whose title starts with argv0.
func recBy(argv0, key string, ino uint64) string {
	return fmt.Sprintf(`{"ID":"1794933833.971:186","SYSCALL":{"syscall":257,"key":%q,"SYSCALL":"openat"},`+
		`"CWD":{"cwd":"/"},"PATH":[{"item":0,"name":"/","inode":2,"dev":"00:01","nametype":"PARENT"},`+
		`{"item":1,"name":"x","inode":%d,"dev":"00:1f","nametype":"NORMAL"}],"PROCTITLE":{"ARGV":[%q,"x"]}}`, key, ino, argv0)
}

// Each of the four is its own verdict: head's and base64's reads of the decoy caught by the product's match, a walk of
// its directory and the sibling's read quiet; a missing record, another key, another program, a walk or a sibling
// under the decoy key, or an unread store says which.
func TestDecoyReadIsTheProductsMatch(t *testing.T) {
	head, b64 := rec("balistid-decoy", 11)+"\n", recBy("/usr/bin/base64", "balistid-decoy", 11)+"\n"
	sibling := rec("balistid-state", 12) + "\n"
	for label, c := range map[string]struct {
		lines string
		err   error
		want  string
	}{
		"caught, caught, quiet, quiet":    {head + b64 + sibling, nil, "caught,caught,quiet,quiet"},
		"base64's read missed":            {head + sibling, nil, "caught,missed,quiet,quiet"},
		"head's read missed":              {b64 + sibling, nil, "missed,caught,quiet,quiet"},
		"another key's record":            {rec("balistid-state", 11) + "\n", nil, "missed,missed,quiet,quiet"},
		"the walk alarmed":                {head + b64 + recBy("/usr/bin/ls", "balistid-decoy", 11) + "\n", nil, "caught,caught,alarmed,quiet"},
		"the walk alarmed on the sibling": {head + b64 + recBy("/usr/bin/ls", "balistid-decoy", 12) + "\n", nil, "caught,caught,alarmed,quiet"},
		"the sibling alarmed":             {head + b64 + rec("balistid-decoy", 12) + "\n", nil, "caught,caught,quiet,alarmed"},
		"another program only":            {recBy("/usr/bin/cat", "balistid-decoy", 11) + "\n", nil, "missed,missed,quiet,quiet"},
		"unread":                          {"", errors.New("x"), "unread: "},
	} {
		got := decoyRead([]byte(c.lines), 11, 12, c.err)
		if c.err == nil && got != c.want || c.err != nil && !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", label, got, c.want)
		}
	}
}

// The guest runs decoyRead's four in its order: head and base64 on the decoy, a walk of its directory, head on the
// sibling.
func TestDecoyActionsInDecoyReadsOrder(t *testing.T) {
	d, s := filepath.Join(decoyDir, "key-ab"), filepath.Join(decoyDir, decoySibling)
	want := [][]string{{"/usr/bin/head", "-c", "1", d}, {"/usr/bin/base64", d}, {"/usr/bin/ls", "-laR", decoyDir},
		{"/usr/bin/head", "-c", "1", s}}
	got := decoyActions(d, s)
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) { // each argument by itself: exec passes them apart
			t.Errorf("action %d: %q, want %q", i, got[i], want[i])
		}
	}
}

// The rules are the decoy file's first, by position: too few, another rule first, or the rest not the shipped ones
// is no pin.
func TestDecoyRulesPinnedByPosition(t *testing.T) {
	d := []byte("....balistid-decoy")
	other := []byte("....balistid-exec")
	for label, c := range map[string]struct {
		payloads [][]byte
		want     string
	}{
		"too few":              {[][]byte{d}, "1 rules loaded, fewer than the decoy file's 2"},
		"another rule first":   {[][]byte{d, other, other}, "rule 2 is not the decoys'"},
		"the rest not shipped": {[][]byte{d, d, other}, "decoy rules 2 first, then count 1 digest "},
	} {
		if got := decoyRulesPinned(c.payloads, 2); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", label, got, c.want)
		}
	}
}

// The boot's rules file names one decoy in the directory and loads its three rules; the sibling is not in it.
func TestDecoyRulesFileNamesOneDecoy(t *testing.T) {
	text := string(decoy.RulesText(decoy.State{Decoys: []decoy.Decoy{{Number: 1, Path: filepath.Join(decoyDir, "key-ab")}}}))
	if strings.Count(text, "\n-a ") != 3 || strings.Contains(text, decoySibling) || strings.Contains(text, "path= ") {
		t.Fatalf("rules %q", text)
	}
}

// A decoy rules file without a rule, or with rules but no path, is no decoy: audit_rules and decoy_read both fail on it
// rather than pass the shipped list alone (the mutant of range-kvm check run 145692408030).
func TestDecoyRulesFileWithoutARuleIsNoDecoy(t *testing.T) {
	dir := t.TempDir()
	for label, text := range map[string]string{
		"empty":       "-c\n## nothing\n",
		"no path":     "-c\n-a always,exit -F arch=b64 -S openat -k balistid-decoy\n",
		"no file yet": "",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(label, " ", "-"))
		if text != "" {
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if n, path, err := decoyRulesIn(p); err == nil {
			t.Errorf("%s: %d rules, path %q", label, n, path)
		}
	}
	good := filepath.Join(dir, "good")
	text := decoy.RulesText(decoy.State{Decoys: []decoy.Decoy{{Number: 1, Path: "/var/lib/balistid-range-decoy/key-ab"}}})
	if err := os.WriteFile(good, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, path, err := decoyRulesIn(good); err != nil || n != 3 || path != "/var/lib/balistid-range-decoy/key-ab" {
		t.Errorf("good: %d %q %v", n, path, err)
	}
}
