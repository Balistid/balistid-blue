package status

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeInfo struct {
	mode  fs.FileMode
	mtime time.Time
}

func (f fakeInfo) Name() string       { return "audit.log" }
func (f fakeInfo) Size() int64        { return 1 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return f.mtime }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

// world is a host for CheckRecord: a wall clock, the file, the probe and auditd's unit; each case changes one thing.
type world struct {
	now, mtime time.Time
	mode       fs.FileMode
	statErr    error
	probeErr   error
	sleepErr   error
	unitErr    error
	noUnits    bool
	writes     bool // the host writes the file at every wait, as a recording one does several times a second
	unit       UnitState
	asked      []string
	probes     int
	sleeps     int
	afterProbe func(w *world) // the probe's effect on the file, seen from the first wait on
}

func newWorld(age time.Duration) *world {
	now := time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC)
	return &world{now: now, mtime: now.Add(-age), unit: UnitState{"auditd.service", "loaded", "active", "running"}}
}

func (w *world) sources() RecordSources {
	return RecordSources{
		Units: func(_ context.Context, names []string) ([]UnitState, error) {
			w.asked = names
			if w.noUnits {
				return nil, nil
			}
			return []UnitState{w.unit}, w.unitErr
		},
		Stat: func() (fs.FileInfo, error) {
			if w.statErr != nil {
				return nil, w.statErr
			}
			return fakeInfo{mode: w.mode, mtime: w.mtime}, nil
		},
		Now:   func() time.Time { return w.now },
		Probe: func(context.Context) error { w.probes++; return w.probeErr },
		Sleep: func(_ context.Context, d time.Duration) error {
			w.sleeps++
			w.now = w.now.Add(d)
			if w.writes {
				w.statErr, w.mtime = nil, w.now
			}
			if w.sleeps == 1 && w.afterProbe != nil {
				w.afterProbe(w)
			}
			return w.sleepErr
		},
	}
}

func check(t *testing.T, w *world) (Result, Part) {
	t.Helper()
	res := CheckRecord(t.Context(), w.sources())
	return res, part(res, RecordPart)
}

// A host that writes is OK after one probe, whatever the file's time before it; a recent time alone is not enough,
// since the wall clock never decides alone (T22).
func TestWritingRecordIsOKAndATimeAloneIsNot(t *testing.T) {
	for _, age := range []time.Duration{0, time.Second, RecordMaxAge, time.Hour, -time.Hour} {
		w := newWorld(age)
		w.writes = true
		res, p := check(t, w)
		if !res.OK || p.State != OK || w.probes != 1 || !slices.Equal(w.asked, []string{"auditd.service"}) {
			t.Errorf("age %v: ok %v, %+v, probes %d, asked %q", age, res.OK, p, w.probes, w.asked)
		}
		quiet := newWorld(age)
		if res, p := check(t, quiet); res.OK || p.State != Fail {
			t.Errorf("age %v, nothing written: ok %v, %+v", age, res.OK, p)
		}
	}
}

// An old or missing file that the probe brings back, as after a resume or during a rotation, is OK.
func TestProbeThatRefreshesTheRecordIsOK(t *testing.T) {
	for name, w := range map[string]*world{"old": newWorld(RecordMaxAge + 1), "missing": newWorld(0)} {
		if name == "missing" {
			w.statErr = fs.ErrNotExist
		}
		w.afterProbe = func(w *world) { w.statErr, w.mtime = nil, w.now }
		if res, p := check(t, w); !res.OK || p.State != OK || w.probes != 1 {
			t.Errorf("%s: ok %v, %+v, probes %d", name, res.OK, p, w.probes)
		}
	}
}

// A record the probe does not change is FAIL after one probe and the whole wait: old, missing, or dated ahead.
func TestRecordTheProbeDoesNotChangeFails(t *testing.T) {
	cases := map[string]struct {
		w    *world
		want string
	}{
		"old":     {newWorld(10 * time.Minute), "last written 10m5s ago"},
		"missing": {func() *world { w := newWorld(0); w.statErr = fs.ErrNotExist; return w }(), "missing"},
		"future":  {newWorld(-30 * time.Second), "dated 25s ahead"},
		"changed to an old time": {func() *world {
			w := newWorld(time.Hour)
			w.afterProbe = func(w *world) { w.mtime = w.now.Add(-RecordMaxAge - time.Second) }
			return w
		}(), "last written"},
		"changed to a future time": {func() *world {
			w := newWorld(time.Hour)
			w.afterProbe = func(w *world) { w.mtime = w.now.Add(time.Minute) }
			return w
		}(), "ahead"},
	}
	for name, c := range cases {
		res, p := check(t, c.w)
		if res.OK || p.State != Fail || !strings.Contains(p.Detail, c.want) || p.Hint == "" ||
			c.w.probes != 1 || c.w.sleeps != probePolls {
			t.Errorf("%s: ok %v, %+v, probes %d, sleeps %d", name, res.OK, p, c.w.probes, c.w.sleeps)
		}
	}
}

// Whatever cannot be read is UNKNOWN, never OK: a refused stat, a file that is not a regular one, a probe that did
// not run, a wait cut short, a stat refused while waiting.
func TestUnreadableRecordIsUnknown(t *testing.T) {
	cases := map[string]*world{}
	for _, name := range []string{"stat refused", "not regular", "probe failed", "wait cut", "refused later"} {
		cases[name] = newWorld(time.Hour)
	}
	cases["stat refused"].statErr = fs.ErrPermission
	cases["not regular"].mode, cases["not regular"].mtime = fs.ModeSymlink, cases["not regular"].now
	cases["probe failed"].probeErr = errors.New("exec")
	cases["wait cut"].sleepErr = context.Canceled
	cases["refused later"].afterProbe = func(w *world) { w.statErr = fs.ErrPermission }
	probes := map[string]int{"stat refused": 0, "not regular": 0, "probe failed": 1, "wait cut": 1, "refused later": 1}
	for name, w := range cases {
		if res, p := check(t, w); res.OK || p.State != Unknown || p.Hint == "" || w.probes != probes[name] {
			t.Errorf("%s: ok %v, %+v, probes %d", name, res.OK, p, w.probes)
		}
	}
}

// A file the probe did not change is not fresh because the clock stepped back during the wait (T22).
func TestClockSteppedBackDuringTheWaitFails(t *testing.T) {
	w := newWorld(RecordMaxAge + 5*time.Second)
	w.afterProbe = func(w *world) { w.now = w.now.Add(-time.Minute) }
	if res, p := check(t, w); res.OK || p.State != Fail {
		t.Fatalf("ok %v, %+v", res.OK, p)
	}
}

// A written record does not make the answer OK while auditd is not running or systemd does not answer.
func TestAuditdNotRunningIsNotOK(t *testing.T) {
	stopped, silent, empty := newWorld(0), newWorld(0), newWorld(0)
	stopped.writes, silent.writes, empty.writes = true, true, true
	stopped.unit = UnitState{"auditd.service", "loaded", "inactive", "dead"}
	silent.unitErr = errors.New("bus")
	empty.noUnits = true
	for name, c := range map[string]struct {
		w    *world
		want string
	}{"stopped": {stopped, Fail}, "no answer": {silent, Unknown}, "empty answer": {empty, Unknown}} {
		if res, p := check(t, c.w); res.OK || part(res, "auditd.service").State != c.want || p.State != OK {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// The probe is the fixed binary with no argument and an empty environment, not the caller's.
func TestProbeIsTrueWithNothingElse(t *testing.T) {
	cmd := probeCommand(t.Context())
	if cmd.Path != probeBinary || !slices.Equal(cmd.Args, []string{probeBinary}) || cmd.Env == nil || len(cmd.Env) != 0 {
		t.Fatalf("path %q, args %q, env %q", cmd.Path, cmd.Args, cmd.Env)
	}
}

// On the host the file is read without following a link, at Laurel's fixed path.
func TestHostRecordIsReadWithoutFollowingALink(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "audit.log"), filepath.Join(dir, "link")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	fi, err := recordHost(link).Stat()
	if err != nil || fi.Mode()&fs.ModeSymlink == 0 || RecordFile != "/var/log/laurel/audit.log" {
		t.Fatalf("%v %v %s", fi, err, RecordFile)
	}
}
