package decoy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Laurel's file that cannot be opened at the start is a gap even when the first retry opens it, and a record written in
// between is read: the follower goes on from where the file stood at the start (the host's audit, Codex 2026-12-10, H2).
func TestARecordBetweenAFailedOpenAndTheRetryIsRead(t *testing.T) {
	for name, c := range map[string]struct {
		before func(t *testing.T, f *fixture)
		after  func(t *testing.T, f *fixture)
	}{
		"unreadable": {
			func(t *testing.T, f *fixture) {
				appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "before the start")+"\n")
				must(t, os.Chmod(f.log, 0))
			},
			func(t *testing.T, f *fixture) { must(t, os.Chmod(f.log, 0o640)) }, //nolint:gosec // Laurel's mode on the host
		},
		"not there": {
			func(t *testing.T, f *fixture) { must(t, os.Remove(f.log)) },
			func(t *testing.T, f *fixture) { writeFile(t, f.log, "", 0o640) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c.before(t, f)
			msgs := make(chanSender, 64)
			s := &stint{t: t, msgs: msgs}
			afterFirstOpen = func() {
				afterFirstOpen = nil
				c.after(t, f)
				appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
			}
			defer func() { afterFirstOpen = nil }()
			stop := runWith(t, f, &clock{t: at(3, 9, 0, 0)}, msgs, "")
			defer stop()
			s.expect(f, 2, "started, no cursor", "gap in laurel's file "+gapUnread, "decoy 1 touched")
		})
	}
}

// placeNow is where a file that cannot be opened ends now; a name that is no file has no place.
func TestPlaceNow(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log")
	writeFile(t, p, "12345", 0)
	if c := placeNow(p); c.Ino != statDecoy(t, 0, p).Ino || c.Offset != 5 {
		t.Fatalf("an unreadable file: %+v", c)
	}
	must(t, os.Symlink(p, filepath.Join(dir, "link")))
	for _, name := range []string{"absent", "link", "."} {
		if c := placeNow(filepath.Join(dir, name)); c.Ino != 0 || c.Offset != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// A watched tree that was there and is gone fails the daily test by its number, before a restart and after it, until
// it is back; one never there does not (the host's audit, Codex 2026-12-10, H3; ADR 0097's moved ancestor).
func TestAGoneTargetFailsTheDailyTest(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	units, never := filepath.Join(home, "config", "user"), filepath.Join(home, "never")
	must(t, os.MkdirAll(units, 0o700))
	u.s.c.State.Persist = []PersistTarget{{never, "autostart", "dir"}, {units, "unit", "dir"}}
	u.s.c.Cursor = t.TempDir()
	u.s = newService(u.s.c)
	must(t, os.Rename(filepath.Dir(units), filepath.Join(home, "moved")))
	verdict := func(day int) string {
		t.Helper()
		u.clock.set(at(day, 11, 0, 0))
		u.tick(t)
		u.clock.add(wantWait)
		u.tick(t)
		got := u.out.take()
		if len(got) != 1 {
			t.Fatalf("day %d: %q", day, got)
		}
		return got[0]
	}
	if got := verdict(2); !strings.HasPrefix(got, "test failed ") || !strings.Contains(got, "persistence unit 2 gone") || strings.Contains(got, "autostart") {
		t.Fatalf("a moved tree: %q", got)
	}
	if want := " (první po restartu) selhala, nefunguje: hlídání samospouštění. Řekni to Claudovi."; !strings.HasSuffix(u.out.last.Text, want) {
		t.Fatalf("got %s, want %s", u.out.last.Text, want)
	}
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	c := cursorNow(t, u.s.c.Cursor)
	if len(c.Present) != 1 || strings.Contains(strings.Join(c.Present, ""), "/") || len(c.Present[0]) != 12 {
		t.Fatalf("the cursor names %q", c.Present)
	}
	c.Present = append(c.Present, "another state's")
	u.s = newService(u.s.c)
	u.s.owe(c)
	if len(u.s.present) != 1 {
		t.Fatalf("after a restart: %q", u.s.present)
	}
	if got := verdict(3); !strings.Contains(got, "persistence unit 2 gone") {
		t.Fatalf("after a restart: %q", got)
	}
	must(t, os.Rename(filepath.Join(home, "moved"), filepath.Dir(units)))
	if got := verdict(4); strings.Contains(got, "gone") || !strings.Contains(got, "persistence unit 2 rule not seen") {
		t.Fatalf("back, its rule detached: %q", got)
	}
}

// A target made after the start counts as there from the next cursor write on.
func TestATargetMadeLaterIsRemembered(t *testing.T) {
	u := newUnit(t)
	p := filepath.Join(filepath.Dir(u.f.st.Decoys[0].Path), ".zlogin")
	u.s.c.State.Persist = []PersistTarget{{p, "rc", "path"}}
	u.s.c.Cursor = t.TempDir()
	u.s = newService(u.s.c)
	if len(u.s.present) != 0 {
		t.Fatalf("there before it was: %q", u.s.present)
	}
	writeFile(t, p, "", 0o600)
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	must(t, os.Remove(p))
	if _, causes := u.s.persistProofs("n"); !slices.Equal(causes, []string{"persistence rc 1 gone"}) || len(u.s.present) != 1 {
		t.Fatalf("causes %q, present %q", causes, u.s.present)
	}
}

// A cursor at its largest, every target remembered, still loads.
func TestTheLargestCursorLoads(t *testing.T) {
	u := newUnit(t)
	dir := t.TempDir()
	u.s.c.Cursor = dir
	for range maxPersistTargets {
		u.s.present = append(u.s.present, strings.Repeat("f", 12))
	}
	for cause := range gapReasons {
		u.s.gapWins = append(u.s.gapWins, &watched{label: gapLabel + cause})
	}
	for _, w := range u.s.watchedAll() {
		w.suppressed, w.owedLoud = 1<<30, true
	}
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema, Ino: 1 << 62, Offset: 1 << 62, Starts: []int64{1 << 40, 1 << 40, 1 << 40, 1 << 40, 1 << 40}})
	fi, err := os.Stat(filepath.Join(dir, cursorName))
	must(t, err)
	if c := cursorNow(t, dir); len(c.Present) != maxPersistTargets {
		t.Fatalf("%d of %d targets in %d bytes", len(c.Present), maxPersistTargets, fi.Size())
	}
	t.Logf("%d bytes of %d", fi.Size(), maxCursor)
}
