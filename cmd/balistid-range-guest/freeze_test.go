package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// recUID is rec of the decoy key's open of ino by uid.
func recUID(ino uint64, uid int) string {
	return strings.Replace(rec("balistid-decoy", ino), `"syscall":257,`, `"syscall":257,"uid":`+strconv.Itoa(uid)+`,`, 1)
}

// The trial counts only the worker's reads of the decoy: the decoy service's matcher and the worker's uid.
func TestFreezeMatchesTheWorkersDecoyReads(t *testing.T) {
	lines := recUID(11, 7) + "\n" + recUID(11, 7) + "\n" + recUID(11, 0) + "\n" + recUID(12, 7) + "\n" +
		strings.Replace(recUID(11, 7), "balistid-decoy", "balistid-state", 1) + "\nnot json\n"
	if n := freezeMatches([]byte(lines), 11, 7); n != 2 {
		t.Fatalf("%d matches, want 2 (root's read, another inode and another key are not the worker's)", n)
	}
}

// A thaw lost no work only if the count runs 1, 2, 3, … with nothing missing or repeated.
func TestGaplessCount(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]bool{
		"1\n2\n3\n": true, "1\n2\n": true, "1\n3\n": false, "1\n2\n2\n": false, "2\n3\n": false, "": false,
	} {
		name := filepath.Join(dir, "count")
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := gapless(name); got != want {
			t.Errorf("%q: %v, want %v", body, got, want)
		}
	}
}
