package decoy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A record written once the start has looked at Laurel's file is read, whether the first open then works or fails and
// only its retry works; a first open that failed is a gap all the same (the host's audit, Codex 2026-12-10, H2).
func TestARecordWrittenAroundTheFirstOpenIsRead(t *testing.T) {
	gap := "gap in laurel's file " + gapUnread
	grown := func(t *testing.T, f *fixture) {
		appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "before the start")+"\n")
	}
	for name, c := range map[string]struct {
		before, change func(t *testing.T, f *fixture)
		opened         bool // change comes after the first open, not before it
		want           []string
	}{
		"unreadable, then readable": {func(t *testing.T, f *fixture) { grown(t, f); must(t, os.Chmod(f.log, 0)) },
			func(t *testing.T, f *fixture) { must(t, os.Chmod(f.log, 0o640)) }, true, []string{gap}}, //nolint:gosec // Laurel's mode on the host
		"not there, then made": {func(t *testing.T, f *fixture) { must(t, os.Remove(f.log)) },
			func(t *testing.T, f *fixture) { writeFile(t, f.log, "", 0o640) }, true, []string{gap}},
		"readable": {grown, func(*testing.T, *fixture) {}, false, nil},
		"made just before the open": {func(t *testing.T, f *fixture) { must(t, os.Remove(f.log)) },
			func(t *testing.T, f *fixture) { writeFile(t, f.log, "", 0o640) }, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c.before(t, f)
			atFirstOpen = func(opening bool) {
				if opening == c.opened {
					c.change(t, f)
					appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
				}
			}
			defer func() { atFirstOpen = func(bool) {} }()
			msgs := make(chanSender, 64)
			stop := runWith(t, f, &clock{t: at(3, 9, 0, 0)}, msgs, "")
			defer stop()
			(&stint{t: t, msgs: msgs}).expect(f, 2, append([]string{"started, no cursor", "decoy 1 touched"}, c.want...)...)
		})
	}
}

// The first cursor already owes the gap of a first open that failed, and has the file's place: a run killed before it
// writes another loses nothing, and the next one does not read the old records again.
func TestTheFirstCursorOwesAFailedOpen(t *testing.T) {
	f, dir := newFixture(t), t.TempDir()
	appendTo(t, f.log, "{}\n")
	place := placeNow(f.log)
	must(t, os.Chmod(f.log, 0))
	atFirstOpen = func(opened bool) {
		if opened {
			must(t, os.Chmod(f.log, 0o640)) //nolint:gosec // Laurel's mode on the host
		}
	}
	defer func() { atFirstOpen = func(bool) {} }()
	msgs := make(chanSender, 64)
	stop := runWith(t, f, &clock{t: at(3, 9, 0, 0)}, msgs, dir) // the clock stands: no cursor but the first before the stop
	defer stop()
	for range 2 {
		select {
		case <-msgs:
		case <-time.After(5 * time.Second):
			t.Fatal("no start or no gap")
		}
	}
	if c := cursorNow(t, dir); c.Held[gapLabel+gapUnread] != 1 || !slices.Contains(c.Unsent, gapLabel+gapUnread) {
		t.Fatalf("the first cursor owes %v, %v", c.Held, c.Unsent)
	} else if c.Ino != place.Ino || c.Offset != place.Offset || c.Offset < 3 {
		t.Fatalf("the first cursor is at %d of %d, want %d of %d", c.Offset, c.Ino, place.Offset, place.Ino)
	}
}

// placeNow is where a file ends now, opened or not; a name that is no file has no place.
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
// it is back; so does one never there, as the installer took none missing (critic F4). A file never there does not
// (the host's audit, Codex 2026-12-10, H3; ADR 0097's moved ancestor).
func TestAGoneTargetFailsTheDailyTest(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	units, never := filepath.Join(home, "config", "user"), filepath.Join(home, "never")
	must(t, os.MkdirAll(units, 0o700))
	u.s.c.State.Persist = []PersistTarget{{Path: never, Technique: "rc", Kind: "path"}, {Path: units, Technique: "unit", Kind: "dir"}, {Path: never, Technique: "autostart", Kind: "dir"}}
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
	if got := verdict(2); !strings.HasPrefix(got, "test failed ") || !strings.Contains(got, "persistence unit 2 gone") ||
		!strings.Contains(got, "persistence autostart 3 gone") || strings.Contains(got, "persistence rc") {
		t.Fatalf("a moved tree: %q", got)
	}
	if want := ", first since restart. Not working: startup files.\nSee: journalctl -u balistid-decoy -n 50"; !strings.HasSuffix(u.out.last.Text, want) {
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
	if got := verdict(4); strings.Contains(got, "unit 2 gone") || !strings.Contains(got, "persistence unit 2 rule not seen") {
		t.Fatalf("back, its rule detached: %q", got)
	}
	u.s = newService(u.s.c)
	u.s.owe(c)
	if len(u.s.present) != 1 { // there now and in the cursor: once, or the cursor grows at every start
		t.Fatalf("there before and now: %q", u.s.present)
	}
}

// A target made after the start counts as there from the next cursor write on.
func TestATargetMadeLaterIsRemembered(t *testing.T) {
	u := newUnit(t)
	p := filepath.Join(filepath.Dir(u.f.st.Decoys[0].Path), ".zlogin")
	u.s.c.State.Persist = []PersistTarget{{Path: p, Technique: "rc", Kind: "path"}}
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

// Two runs of the service: a watched tree the first one saw, moved aside while it is stopped, fails the second's daily
// test by name. Nothing here is the change's own, so the test also runs on its parent, where that test passes.
func TestRunNamesATargetGoneSinceTheLastRun(t *testing.T) {
	f, dir, clk := newFixture(t), t.TempDir(), &clock{t: at(3, 9, 0, 0)}
	units := filepath.Join(filepath.Dir(f.st.Decoys[0].Path), "units")
	must(t, os.MkdirAll(units, 0o700))
	f.st.Persist = []PersistTarget{{Path: units, Technique: "unit", Kind: "dir"}}
	first := startStint(t, f, dir, clk)
	first.expect(f, 0, "started")
	first.stop()
	must(t, os.Rename(units, units+".moved"))
	msgs, test := make(chanSender, 64), statDecoy(t, 0, f.st.TestPath)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{State: f.st, Log: f.log, Bin: bin, UID: serviceUID, Now: clk.Now, Poll: 2 * time.Millisecond,
			Silence: 72 * time.Hour, Send: msgs, Cursor: dir, Exec: func(_ context.Context, _, n string) ([]int, error) {
				lines := rec(auditKey, f.st.TestPath, test.Ino, superDev, n) + "\n"
				for _, d := range f.st.Decoys {
					lines += proof(d, n, serviceUID) + "\n"
				}
				l, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					return nil, err
				}
				_, err = l.WriteString(lines)
				return nil, errors.Join(err, l.Close())
			}})
	}()
	defer func() { cancel(); must(t, <-done) }()
	for deadline := time.After(10 * time.Second); ; {
		select {
		case m := <-msgs:
			if m == "started" {
				clk.set(at(3, 11, 0, 0))
			}
			if strings.HasPrefix(m, "test ") {
				if !strings.HasPrefix(m, "test failed ") || !strings.Contains(m, "persistence unit 1 gone") {
					t.Fatalf("the daily test: %q", m)
				}
				return
			}
		case <-time.After(5 * time.Millisecond):
			if clk.Now().Hour() == 11 { // the test waits for its records
				clk.add(time.Second)
			}
		case <-deadline:
			t.Fatal("no daily test")
		}
	}
}

// A gap whose own message left before a restart still fails the next daily test, once.
func TestAGapOutlivesARestartUntilATestNamesIt(t *testing.T) {
	u := newUnit(t)
	u.s.c.Cursor = t.TempDir()
	u.s.gap(t.Context(), gapCut)
	u.deliver(t)
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	v := newUnit(t)
	v.s.gaps = []string{gapCut} // met again before the cursor was taken over: one cause, not two
	v.s.owe(cursorNow(t, u.s.c.Cursor))
	if !same(v.s.gaps, []string{gapCut}) {
		t.Fatalf("taken over: %q", v.s.gaps)
	}
	v.s.gaps = nil
	v.s.owe(cursorNow(t, u.s.c.Cursor))
	v.startTest(t)
	v.s.test.seen = true
	v.s.finish(t.Context())
	v.deliver(t)
	if got := v.out.take(); len(got) != 1 || !strings.Contains(got[0], "gap: "+gapCut) {
		t.Fatalf("the test after the restart: %q", got)
	}
	v.s.c.Cursor = u.s.c.Cursor
	v.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	if c := cursorNow(t, u.s.c.Cursor); len(c.Gaps) != 0 {
		t.Fatalf("named, and still owed: %q", c.Gaps)
	}
}

// A cursor never carries more causes than the follower names, and one it names no longer (renamed by a later version)
// is still a gap: the next test names it as the outage (critic F5).
func TestTheCursorsGapsAreTheFollowersCauses(t *testing.T) {
	dir := t.TempDir()
	c := &cursor{SchemaVersion: cursorSchema, Gaps: gapCauses[:]}
	must(t, c.save(dir))
	if _, err := loadCursor(dir); err != nil {
		t.Fatalf("every cause once: %v", err)
	}
	c.Gaps = append(c.Gaps, "one more")
	must(t, c.save(dir))
	if _, err := loadCursor(dir); err == nil {
		t.Fatal("more causes than the follower names, and taken")
	}
	u := newUnit(t)
	u.s.owe(&cursor{SchemaVersion: cursorSchema, Gaps: []string{"renamed cause", gapCut}})
	if !same(u.s.gaps, []string{gapOutage, gapCut}) {
		t.Fatalf("owed %q", u.s.gaps)
	}
}

// A watched tree swapped for another, by its own move or its ancestor's, fails the daily test as replaced even after a
// restart, when the boot's rule hangs on the new tree and its probe is proven (ADR 0097's open HIGH); the original moved
// back is not replaced. A tree whose identity the state lacks (a state before it) is a cause until a reinstall.
func TestASwappedTreeFailsTheDailyTest(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	units := filepath.Join(home, "config", "systemd")
	must(t, os.MkdirAll(units, 0o700))
	var st syscall.Stat_t
	must(t, syscall.Lstat(units, &st))
	u.s.c.State.Persist = []PersistTarget{{Path: units, Technique: "unit", Kind: "dir", Dev: st.Dev, Ino: st.Ino}}
	u.s = newService(u.s.c)
	if proofs, causes := u.s.persistProofs("n"); len(causes) != 0 || len(proofs) != 1 {
		t.Fatalf("the installed tree: causes %q, %d proofs", causes, len(proofs))
	}
	u.s.c.State.Persist[0].Dev++ // the same inode number on another device is another tree
	if _, causes := u.s.persistProofs("n"); !slices.Equal(causes, []string{"persistence unit 1 replaced"}) {
		t.Fatalf("another device: %q", causes)
	}
	u.s.c.State.Persist[0].Dev--
	must(t, os.Rename(filepath.Join(home, "config"), filepath.Join(home, "aside")))
	must(t, os.MkdirAll(units, 0o700))
	u.s = newService(u.s.c) // the reboot: its rule is on the new tree, so the probe would be proven
	if proofs, causes := u.s.persistProofs("n"); !slices.Equal(causes, []string{"persistence unit 1 replaced"}) || len(proofs) != 1 {
		t.Fatalf("a swapped ancestor: causes %q, %d proofs", causes, len(proofs))
	}
	u.clock.set(at(2, 11, 0, 0)) // the whole daily test: its message says so
	u.tick(t)
	u.clock.add(wantWait)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.HasPrefix(got[0], "test failed ") || !strings.Contains(got[0], "persistence unit 1 replaced") {
		t.Fatalf("the daily test: %q", got)
	}
	must(t, os.Remove(units))
	must(t, os.Rename(filepath.Join(home, "aside", "systemd"), units))
	if _, causes := u.s.persistProofs("n"); len(causes) != 0 {
		t.Fatalf("the original moved back: %q", causes)
	}
	u.s.c.State.Persist[0].Dev, u.s.c.State.Persist[0].Ino = 0, 0
	if _, causes := u.s.persistProofs("n"); !slices.Equal(causes, []string{"persistence unit 1 identity unknown, reinstall"}) {
		t.Fatalf("no identity in the state: %q", causes)
	}
}
