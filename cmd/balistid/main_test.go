package main

import (
	"context"
	"io/fs"
	"testing"
	"time"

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

type info struct{ mtime time.Time }

func (i info) Name() string       { return "audit.log" }
func (i info) Size() int64        { return 1 }
func (i info) Mode() fs.FileMode  { return 0 }
func (i info) ModTime() time.Time { return i.mtime }
func (i info) IsDir() bool        { return false }
func (i info) Sys() any           { return nil }

// record is a host whose file the probe changes when writes is set, with auditd running.
func record(writes bool) status.RecordSources {
	now := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	mtime := now.Add(-time.Hour)
	return status.RecordSources{
		Units: func(context.Context, []string) ([]status.UnitState, error) {
			return []status.UnitState{{ID: "auditd.service", Load: "loaded", Active: "active", Sub: "running"}}, nil
		},
		Stat:  func() (fs.FileInfo, error) { return info{mtime}, nil },
		Now:   func() time.Time { return now },
		Probe: func(context.Context) error { return nil },
		Sleep: func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			if writes {
				mtime = now
			}
			return nil
		},
	}
}

// `status record` answers from the record's sources: 0 when the file is written, 1 when it is not, in both forms.
func TestStatusRecordExitsByTheRecord(t *testing.T) {
	for _, args := range [][]string{{"status", "record"}, {"status", "record", "--json"}} {
		if got := run(args, record(true)); got != 0 {
			t.Errorf("%q, written: exit %d", args, got)
		}
		if got := run(args, record(false)); got != 1 {
			t.Errorf("%q, silent: exit %d", args, got)
		}
	}
}

// Anything but the three commands is a usage error, never a status.
func TestUsageIsExitTwo(t *testing.T) {
	for _, args := range [][]string{nil, {"status", "--yaml"}, {"status", "--json", "x"}, {"--json", "status"}, {"Status"},
		{"record"}, {"status", "--json", "record"}, {"status", "record", "x"}, {"status", "record", "--json", "x"}} {
		if got := run(args, record(true)); got != 2 {
			t.Errorf("%q: exit %d", args, got)
		}
	}
}
