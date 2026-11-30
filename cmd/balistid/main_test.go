package main

import (
	"testing"

	"github.com/Balistid/balistid-blue/internal/status"
)

// A result that is not OK exits 1 in text and in JSON, an OK one 0: the light reads red from the exit code.
func TestShowExitsByTheResult(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		if got := show(status.Result{OK: true}, asJSON); got != 0 {
			t.Errorf("OK, json %v: exit %d", asJSON, got)
		}
		if got := show(status.Result{}, asJSON); got != 1 {
			t.Errorf("not OK, json %v: exit %d", asJSON, got)
		}
	}
}

// Anything but the three commands is a usage error, never a status.
func TestUsageIsExitTwo(t *testing.T) {
	for _, args := range [][]string{nil, {"status", "--yaml"}, {"status", "--json", "x"}, {"--json", "status"}, {"Status"},
		{"record"}, {"status", "--json", "record"}, {"status", "record", "x"}, {"status", "record", "--json", "x"}} {
		if got := run(args); got != 2 {
			t.Errorf("%q: exit %d", args, got)
		}
	}
}
