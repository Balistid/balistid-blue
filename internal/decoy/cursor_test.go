package decoy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// chanSender hands each message to a channel: Run sends from its own goroutine.
type chanSender chan string

func (c chanSender) Send(_ context.Context, m Message) error {
	for i, e := range strings.Split(m.Event, ", decoy ") { // a walk of several decoys is one message
		if i > 0 {
			e = "decoy " + e
		}
		c <- e
	}
	return nil
}

// stint is one run of the service with a cursor in dir, from its start until stop is called: what a restart is.
type stint struct {
	t      *testing.T
	msgs   chanSender
	cancel context.CancelFunc
	done   chan error
}

func startStint(t *testing.T, f *fixture, dir string, clk *clock) *stint {
	t.Helper()
	s := &stint{t: t, msgs: make(chanSender, 64), done: make(chan error, 1)}
	c := Config{State: f.st, Log: f.log, Bin: bin, UID: serviceUID, Now: clk.Now, Poll: 2 * time.Millisecond,
		Silence: 72 * time.Hour, Send: s.msgs, Cursor: dir,
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	s.cancel = cancel
	go func() { s.done <- Run(ctx, c) }()
	return s
}

// expect appends a read of decoy sentinel (an index into the fixture's decoys, not yet touched in this stint) and
// waits for its message and for want, in any order: the sentinel is loud and overtakes what is quiet. The service
// handles lines in order, so a message beyond want is already queued by then and comes within the short wait.
func (s *stint) expect(f *fixture, sentinel int, want ...string) {
	s.t.Helper()
	var got []string
	isStart := func(m string) bool { return strings.HasPrefix(m, "started") }
	next := func() {
		s.t.Helper()
		select {
		case m := <-s.msgs:
			got = append(got, m)
		case <-time.After(5 * time.Second):
			s.t.Fatalf("got %q, want %q and a sentinel", got, want)
		}
	}
	if slices.ContainsFunc(want, isStart) { // sent after the file is open: a sentinel before it could be before the start
		for !slices.ContainsFunc(got, isStart) {
			next()
		}
	}
	appendTo(s.t, f.log, opened(s.t, f.st.Decoys[sentinel].Path, "sentinel")+"\n")
	want = append(slices.Clone(want), fmt.Sprintf("decoy %d touched", f.st.Decoys[sentinel].Number))
	for len(got) < len(want) || !slices.Contains(got, want[len(want)-1]) {
		next()
	}
	for wait := time.After(20 * time.Millisecond); wait != nil; {
		select {
		case m := <-s.msgs:
			got = append(got, m)
		case <-wait:
			wait = nil
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !same(got, want) {
		s.t.Fatalf("got %q, want %q", got, want)
	}
}

// cursorNow is the cursor the running service wrote last.
func cursorNow(t *testing.T, dir string) *cursor {
	t.Helper()
	c, err := loadCursor(dir)
	if err != nil || c == nil {
		t.Fatalf("cursor %v %v", c, err)
	}
	return c
}

func (s *stint) stop() {
	s.t.Helper()
	s.cancel()
	if err := <-s.done; err != nil {
		s.t.Fatal(err)
	}
}

const gapOutageMsg = "gap in laurel's file " + gapOutage

func TestRunReadsBackWhatItMissedWhileStopped(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "before the first start")+"\n")
	s := startStint(t, f, dir, clk)
	s.expect(f, 2, "started") // the first start begins at the end: the read before it is not this service's
	s.stop()
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n") // while stopped
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect(f, 2, "started", "decoy 2 touched")
	s.stop()
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk) // nothing new: nothing read twice
	s.expect(f, 2, "started")
	s.stop()
}

func TestRunReadsBackAcrossARotationWhileStopped(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 1, "started")
	s.stop()
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, opened(t, f.st.Decoys[2].Path, "rg")+"\n")
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect(f, 1, "started", "decoy 1 touched", "decoy 3 touched")
	s.stop()
}

func TestRunWhoseGenerationIsGoneSaysSo(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 2, "started")
	s.stop()
	rename(t, f.log, f.log+".2") // two rotations while stopped: the cursor's file is neither audit.log nor .1
	appendTo(t, f.log+".1", "b\n")
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n") // before the start: unread, the gap says so
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect(f, 1, "started", gapOutageMsg) // followed from the end on
	s.stop()
}

func TestRunWithACursorPastTheEndOrUnreadableSaysSo(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, f *fixture, dir string){
		"past the end": func(t *testing.T, _ *fixture, dir string) {
			c := cursorNow(t, dir)
			c.Offset = 1 << 30
			must(t, c.save(dir))
		},
		"not json": func(t *testing.T, _ *fixture, dir string) { writeFile(t, filepath.Join(dir, cursorName), "{", 0o600) },
		"other schema": func(t *testing.T, _ *fixture, dir string) {
			writeFile(t, filepath.Join(dir, cursorName), `{"schema_version":2}`, 0o600)
		},
		"a symlink": func(t *testing.T, f *fixture, dir string) {
			must(t, os.Remove(filepath.Join(dir, cursorName)))
			must(t, os.Symlink(f.state, filepath.Join(dir, cursorName)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dir := t.TempDir()
			clk := &clock{t: at(3, 9, 0, 0)}
			s := startStint(t, f, dir, clk)
			s.expect(f, 2, "started")
			s.stop()
			spoil(t, f, dir)
			clk.add(time.Hour)
			s = startStint(t, f, dir, clk)
			s.expect(f, 2, "started", gapOutageMsg)
			s.stop()
		})
	}
}

// A cursor inside a line resumes past it: the line began before the service and is dropped whole, never decoded
// from its middle (which would be an undecodable line).
func TestRunResumingInsideALineDropsIt(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	c := &cursor{SchemaVersion: cursorSchema, Ino: statDecoy(t, 0, f.log).Ino, Offset: 1}
	must(t, c.save(dir))
	s := startStint(t, f, dir, &clock{t: at(3, 9, 0, 0)})
	s.expect(f, 1, "started")
	s.stop()
}

// The cursor is on disk from the start, before any exit, so a killed service still counts its starts and resumes;
// it moves on at most every 10 s while running.
func TestRunWritesTheCursorAtTheStartAndEveryTenSeconds(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started")
	c := cursorNow(t, dir)
	if len(c.Starts) != 1 || c.Starts[0] != at(3, 9, 0, 0).Unix() || c.Ino != statDecoy(t, 0, f.log).Ino || c.Offset != 0 {
		t.Fatalf("at the start: %+v", c)
	}
	s.expect(f, 1) // 0 s later: not written (the write follows the poll that sent the message)
	time.Sleep(100 * time.Millisecond)
	if got := cursorNow(t, dir); got.Offset != 0 {
		t.Fatalf("written before 10 s: %+v", got)
	}
	clk.add(cursorEvery)
	s.expect(f, 2)
	size := statSize(t, f.log)
	deadline := time.Now().Add(5 * time.Second)
	for got := cursorNow(t, dir); got.Offset != size; got = cursorNow(t, dir) {
		if time.Now().After(deadline) {
			t.Fatalf("after 10 s: offset %d, file %d", got.Offset, size)
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.stop()
}

// A restart storm resumes nothing and says so, so a line that crashes the service is not read on every start; a
// later start resumes again.
func TestRestartStormResumesNothing(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	for range 2 {
		s := startStint(t, f, dir, clk)
		s.expect(f, 0, "started")
		s.stop()
		clk.add(2 * time.Minute)
	}
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n") // while stopped, before the third start
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started", "gap in laurel's file "+gapStorm)
	s.stop()
	clk.add(time.Hour)
	appendTo(t, f.log, opened(t, f.st.Decoys[2].Path, "cat")+"\n")
	s = startStint(t, f, dir, clk)
	s.expect(f, 0, "started", "decoy 3 touched")
	s.stop()
}

// A read whose message ntfy did not take, then a restart: the cursor carries it and the next start sends it.
func TestRunSendsAfterARestartWhatItCouldNotSend(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	tries := make(chan string, 64)
	c := Config{State: f.st, Log: f.log, Bin: bin, UID: serviceUID, Now: clk.Now, Poll: 2 * time.Millisecond,
		Silence: 72 * time.Hour, Send: failing(tries), Cursor: dir,
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	waitFor(t, tries, "started")
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	waitFor(t, tries, "decoy 1 touched")
	cancel()
	must(t, <-done)
	if got := cursorNow(t, dir); got.Held["decoy 1 touched"] != 1 || !got.Failed {
		t.Fatalf("cursor %+v", got)
	}
	clk.add(time.Hour)
	s := startStint(t, f, dir, clk)
	s.expect(f, 1, "started", "decoy 1 touched 1 more time")
	s.stop()
}

// A read held back in its window, then a restart before the window ends: the next start sends it.
func TestRunSendsAfterARestartWhatItHeldBack(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started") // decoy 1's window is open from here
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "again")+"\n")
	s.expect(f, 1)
	s.stop()
	clk.add(time.Minute)
	s = startStint(t, f, dir, clk)
	s.expect(f, 2, "started", "decoy 1 touched 1 more time")
	s.stop()
}

// A start before Laurel's file keeps no place: the next start reads the file from its start, with no gap.
func TestRunStartedBeforeLaurelKeepsNoPlace(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	must(t, os.Remove(f.log))
	s := startStint(t, f, dir, clk)
	waitFor(t, s.msgs, "gap in laurel's file "+gapUnread) // louder than the start
	waitFor(t, s.msgs, "started")
	s.stop()
	if c := cursorNow(t, dir); c.Ino != 0 {
		t.Fatalf("a place without a file: %+v", c)
	}
	s = startStint(t, f, dir, clk)                        // again before the file: the same gap, no place
	waitFor(t, s.msgs, "gap in laurel's file "+gapUnread) // louder than the start
	waitFor(t, s.msgs, "started")
	s.stop()
	c := cursorNow(t, dir)
	if c.Held["gap in laurel's file "+gapUnread] == 0 && len(c.Unsent) == 0 {
		t.Fatalf("the polls without a file are not kept: %+v", c)
	}
	c.Held, c.Unsent = nil, nil // how many polls is the clock's, not this test's
	must(t, c.save(dir))
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n") // Laurel's first file, while stopped
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect(f, 0, "started", "decoy 2 touched")
	rename(t, f.log, f.log+".1") // and that follower follows Laurel's next rotation
	appendTo(t, f.log, opened(t, f.st.Decoys[2].Path, "cat")+"\n")
	waitFor(t, s.msgs, "decoy 3 touched")
	s.stop()
}

// A file unreadable at the start is that gap only, and the cursor is kept: once readable, the start reads back.
func TestRunUnreadableAtTheStartReadsBackLater(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started")
	s.stop()
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n")
	must(t, os.Chmod(f.log, 0))
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	waitFor(t, s.msgs, "gap in laurel's file "+gapUnread) // louder than the start
	waitFor(t, s.msgs, "started")
	must(t, os.Chmod(f.log, 0o640)) //nolint:gosec // Laurel's mode on the host
	s.expect(f, 2, "decoy 2 touched")
	s.stop()
}

// failing is a Sender that ntfy never answers; it hands each try to tries.
type failing chan string

func (c failing) Send(_ context.Context, m Message) error {
	c <- m.Event
	return errors.New("no answer")
}

// waitFor takes messages until want, failing on any other.
func waitFor[C ~chan string](t *testing.T, ch C, want string) {
	t.Helper()
	select {
	case m := <-ch:
		if m != want {
			t.Fatalf("got %q, want %q", m, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no %q", want)
	}
}

func statSize(t *testing.T, p string) int64 {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// The cursor is the end of the last whole line handed on, never a half line's middle; a rotation starts it again.
func TestFollowerCommitsOnlyWholeLines(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "old\n")
	fl := openAt(t, f.log)
	if _, off := fl.committed(); off != 4 {
		t.Fatalf("at the start: %d", off)
	}
	appendTo(t, f.log, "a\nhal")
	pollOnce(t, fl)
	if _, off := fl.committed(); off != 6 {
		t.Fatalf("after a whole line and a half: %d", off)
	}
	appendTo(t, f.log, "f")
	pollOnce(t, fl)
	appendTo(t, f.log, "\n") // the newline is the read's first byte
	pollOnce(t, fl)
	if _, off := fl.committed(); off != 11 {
		t.Fatalf("after the half's end: %d", off)
	}
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "ne")
	pollOnce(t, fl)
	if ino, off := fl.committed(); off != 0 || ino != statDecoy(t, 0, f.log).Ino {
		t.Fatalf("after the rotation, a half line only: %d %d", ino, off)
	}
	appendTo(t, f.log, "w\n")
	pollOnce(t, fl)
	if _, off := fl.committed(); off != 4 {
		t.Fatalf("after the rotation: %d", off)
	}
}

func TestCursorRoundTripAndCaps(t *testing.T) {
	dir := t.TempDir()
	if c, err := loadCursor(dir); c != nil || err != nil {
		t.Fatalf("no cursor: %v %v", c, err)
	}
	c := &cursor{SchemaVersion: cursorSchema, Ino: 7, Offset: 42, Held: map[string]int{"decoy 1 touched": 2}}
	for range keepStarts + 2 {
		c.started(at(3, 9, 0, 0))
	}
	if len(c.Starts) != keepStarts {
		t.Fatalf("starts kept: %d", len(c.Starts))
	}
	must(t, c.save(dir))
	if fi, err := os.Stat(filepath.Join(dir, cursorName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cursor mode %v %v", fi.Mode(), err)
	}
	got, err := loadCursor(dir)
	if err != nil || got.Ino != 7 || got.Offset != 42 || len(got.Starts) != keepStarts || got.Held["decoy 1 touched"] != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	writeFile(t, filepath.Join(dir, cursorName), `{"schema_version":1,"offset":`+strings.Repeat(" ", maxCursor)+`1}`, 0o600)
	if _, err := loadCursor(dir); err == nil {
		t.Fatal("a cursor over its cap read")
	}
	writeFile(t, filepath.Join(dir, cursorName), `{"schema_version":1,"offset":-1}`, 0o600)
	if _, err := loadCursor(dir); err == nil {
		t.Fatal("a negative offset read")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The cursor's limits, as numbers: they are decisions, not derived from anything a test could compute.
func TestCursorLimitsAreTheDecidedOnes(t *testing.T) {
	if keepStarts != 5 || stormStarts != 3 || stormWindow != 10*time.Minute || cursorEvery != 10*time.Second ||
		maxCursor != 8192 || maxVerdicts != 2 || maxVerdict != 400 || maxHeld != 64 || cursorSchema != 1 || cursorName != "cursor.json" {
		t.Fatal("a cursor limit moved without its test")
	}
}

// A storm counts the starts strictly inside the window: one exactly a window old is out.
func TestStartedCountsTheWindowStrictly(t *testing.T) {
	now := at(3, 9, 0, 0)
	for name, c := range map[string]struct {
		ago  []time.Duration
		want bool
	}{
		"two before":            {[]time.Duration{5 * time.Minute, time.Minute}, true},
		"one before":            {[]time.Duration{time.Minute}, false},
		"one exactly a window":  {[]time.Duration{10 * time.Minute, time.Minute}, false},
		"one a second inside":   {[]time.Duration{10*time.Minute - time.Second, time.Minute}, true},
		"old ones do not count": {[]time.Duration{time.Hour, 30 * time.Minute, 20 * time.Minute, time.Minute}, false},
	} {
		cur := &cursor{SchemaVersion: cursorSchema}
		for _, d := range c.ago {
			cur.Starts = append(cur.Starts, now.Add(-d).Unix())
		}
		if got := cur.started(now); got != c.want {
			t.Errorf("%s: storm %v, want %v", name, got, c.want)
		}
	}
}

func TestCursorRefusesWhatItDidNotWrite(t *testing.T) {
	dir := t.TempDir()
	held := func(n int) string {
		m := map[string]int{}
		for i := range n {
			m[fmt.Sprintf("gap %d", i)] = 1
		}
		b, err := json.Marshal(cursor{SchemaVersion: 1, Held: m})
		must(t, err)
		return string(b)
	}
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"64 held labels":     {held(64), true},
		"65 held labels":     {held(65), false},
		"a held count of 0":  {`{"schema_version":1,"held":{"decoy 1 touched":0}}`, false},
		"5 starts":           {`{"schema_version":1,"starts":[1,2,3,4,5]}`, true},
		"6 starts":           {`{"schema_version":1,"starts":[1,2,3,4,5,6]}`, false},
		"exactly the cap":    {`{"schema_version":1}` + strings.Repeat(" ", maxCursor-20), true},
		"one byte over":      {`{"schema_version":1}` + strings.Repeat(" ", maxCursor-19), false},
		"offset 0":           {`{"schema_version":1,"offset":0}`, true},
		"an unknown version": {`{"schema_version":0}`, false},
	} {
		writeFile(t, filepath.Join(dir, cursorName), c.text, 0o600)
		got, err := loadCursor(dir)
		if (err == nil && got != nil) != c.ok || (err == nil) != c.ok {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// A cursor that cannot be written leaves the last one in place and says why; the service runs on.
func TestCursorSaveFailsWithoutHarm(t *testing.T) {
	dir := t.TempDir()
	c := &cursor{SchemaVersion: cursorSchema, Ino: 7, Offset: 42}
	must(t, c.save(dir))
	must(t, os.Mkdir(filepath.Join(dir, cursorName+".new"), 0o700)) // a leftover the service cannot clear
	must(t, os.WriteFile(filepath.Join(dir, cursorName+".new", "x"), nil, 0o600))
	c.Offset = 99
	if err := c.save(dir); err == nil || !strings.HasPrefix(err.Error(), "decoy: cursor: ") {
		t.Fatalf("save over a leftover directory: %v", err)
	}
	if got := cursorNow(t, dir); got.Offset != 42 {
		t.Fatalf("the last cursor changed: %+v", got)
	}
	ro := t.TempDir()
	must(t, os.Chmod(ro, 0o500)) //nolint:gosec // a directory the test cannot write
	if err := c.save(ro); err == nil {
		t.Fatal("saved into a directory it cannot write")
	}
}

// keep writes what every message still owes, and owe gives it back to a fresh service: the decoys, the unmatched
// record, the gaps, a label the new state does not know, and a failed send.
func TestKeepAndOweCarryEveryMessage(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	c := Config{State: f.st, Log: f.log, Now: (&clock{t: at(3, 9, 0, 0)}).Now, Cursor: dir}
	s := newService(c)
	s.decoys[1].suppressed = 2
	s.unmatched.suppressed = 1
	s.gapWins = append(s.gapWins, &watched{label: "gap in laurel's file cut line", suppressed: 3}, &watched{label: "gap in laurel's file x"})
	s.fails = 1
	cur := &cursor{SchemaVersion: cursorSchema}
	s.keep(t.Context(), nil, cur)
	want := map[string]int{"decoy 2 touched": 2, "decoy record unmatched": 1, "gap in laurel's file cut line": 3}
	if !maps.Equal(cur.Held, want) || !cur.Failed {
		t.Fatalf("kept %+v", cur)
	}
	got := cursorNow(t, dir)
	if !maps.Equal(got.Held, want) || !got.Failed {
		t.Fatalf("written %+v", got)
	}
	got.Held["decoy 9 touched"] = 4 // a decoy the new state does not have
	got.Held["decoy 1 touched"] = 5 // the first message of all
	n := newService(c)
	n.owe(got)
	if n.decoys[1].suppressed != 2 || n.decoys[0].suppressed != 5 || n.unmatched.suppressed != 1 || n.fails != 1 {
		t.Fatalf("owed %+v %+v %v", n.decoys, n.unmatched, n.fails)
	}
	held := map[string]int{}
	for _, w := range n.gapWins {
		held[w.label] = w.suppressed
	}
	if !maps.Equal(held, map[string]int{"gap in laurel's file cut line": 3, "decoy 9 touched": 4}) {
		t.Fatalf("gaps owed %v", held)
	}
	n = newService(c)
	n.owe(&cursor{SchemaVersion: cursorSchema})
	if n.fails != 0 || len(n.gapWins) != 0 {
		t.Fatal("owed what nobody kept")
	}
}

// With no cursor the service writes nothing, not even beside itself.
func TestRunWithoutACursorWritesNothing(t *testing.T) {
	f := newFixture(t)
	t.Chdir(t.TempDir())
	s := startStint(t, f, "", &clock{t: at(3, 9, 0, 0)})
	s.expect(f, 0, "started, no cursor") // said, so a degraded run is never silent
	s.stop()
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("wrote %v %v", entries, err)
	}
}

// A cursor that cannot be written, or read, is logged with the caller's context, and the service runs on.
func TestRunLogsACursorItCannotWriteOrRead(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	f := newFixture(t)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o500)) //nolint:gosec // a directory the service cannot write
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started")
	clk.add(cursorEvery)
	s.expect(f, 1)
	// The 10 s write follows the sentinel's message, after the poll that read it: wait for it, or a stop in between
	// cancels that poll and only the exit writes (the race detector's timing hit that 1 run in 20).
	written := func() int { return strings.Count(logs.String(), `"msg":"decoy: cursor not written"`) }
	for deadline := time.Now().Add(5 * time.Second); written() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no 10 s write: %s", logs.String())
		}
	}
	s.stop()
	if n := written(); n < 3 { // start, 10 s, exit
		t.Fatalf("%d writes logged: %s", n, logs.String())
	}
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // the StateDirectory's mode
	writeFile(t, filepath.Join(dir, cursorName), "{", 0o600)
	s = startStint(t, f, dir, clk)
	s.expect(f, 2, "started", gapOutageMsg)
	s.stop()
	if !strings.Contains(logs.String(), `"msg":"decoy: cursor","rule_version":"decoy/2","err":"decoy: cursor: not this service's"`) {
		t.Fatalf("logs: %s", logs.String())
	}
}

// A cursor at the file's first byte resumes there: offset 0 is a place, not a missing one.
func TestRunResumesFromTheFirstByte(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	must(t, (&cursor{SchemaVersion: cursorSchema, Ino: statDecoy(t, 0, f.log).Ino}).save(dir))
	s := startStint(t, f, dir, &clock{t: at(3, 9, 0, 0)})
	s.expect(f, 1, "started", "decoy 1 touched")
	s.stop()
}

// A start that resumed and read nothing new keeps the place it resumed at.
func TestRunKeepsTheResumedPlace(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	line := "an ordinary record\n"
	appendTo(t, f.log, line+line)
	must(t, (&cursor{SchemaVersion: cursorSchema, Ino: statDecoy(t, 0, f.log).Ino, Offset: int64(len(line))}).save(dir))
	s := startStint(t, f, dir, &clock{t: at(3, 9, 0, 0)})
	waitFor(t, s.msgs, "started")
	if c := cursorNow(t, dir); c.Offset != int64(len(line)) {
		t.Fatalf("at the start: %+v", c)
	}
	s.stop()
}

// A file unreadable at the start whose generation rotates away meanwhile: once readable, that is the outage gap.
func TestRunRetryAfterUnreadableSaysWhatWasLost(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect(f, 0, "started")
	s.stop()
	rename(t, f.log, f.log+".2")
	appendTo(t, f.log, "new generation\n")
	must(t, os.Chmod(f.log, 0))
	s = startStint(t, f, dir, clk)
	waitFor(t, s.msgs, "gap in laurel's file "+gapUnread) // louder than the start
	waitFor(t, s.msgs, "started")
	must(t, os.Chmod(f.log, 0o640)) //nolint:gosec // Laurel's mode on the host
	waitFor(t, s.msgs, gapOutageMsg)
	s.stop()
}

// A cursor that cannot replace the old one fails its save and leaves the old one.
func TestCursorSaveWhoseRenameFails(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dir, cursorName), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, cursorName, "x"), nil, 0o600))
	if err := (&cursor{SchemaVersion: cursorSchema}).save(dir); err == nil || !strings.HasPrefix(err.Error(), "decoy: cursor: ") {
		t.Fatalf("saved over a directory: %v", err)
	}
}

// A follower opened at a cursor, called directly: its place is the cursor's, it reads on from there, and it follows
// Laurel's next rotation by its path.
func TestFollowerOpenedAtACursor(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "seen\n")
	ino := statDecoy(t, 0, f.log).Ino
	appendTo(t, f.log, "missed\n")
	fl, gap, err := openFollowerAt(f.log, &cursor{SchemaVersion: cursorSchema, Ino: ino, Offset: 5})
	if err != nil || gap != "" {
		t.Fatalf("%v %q", err, gap)
	}
	t.Cleanup(fl.close)
	if i, off := fl.committed(); i != ino || off != 5 {
		t.Fatalf("at the start: %d %d", i, off)
	}
	if s := pollOnce(t, fl); !slices.Equal(s.lines, []string{"missed"}) {
		t.Fatalf("read %q", s.lines)
	}
	if _, off := fl.committed(); off != 12 {
		t.Fatalf("after the line: %d", off)
	}
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "next\n")
	if s := pollOnce(t, fl); !slices.Equal(s.lines, []string{"next"}) {
		t.Fatalf("after the rotation %q", s.lines)
	}
}

// The file now at Laurel's path decides alone whether it can be read: unreadable is no lost generation, absent in the
// middle of a rotation goes on to the rotated one, and an unreadable rotated one is lost.
func TestOpenFollowerAtTellsUnreadableFromGone(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.log")
	writeFile(t, log+".1", "a line\n", 0o600)
	at := &cursor{SchemaVersion: cursorSchema, Ino: statDecoy(t, 0, log+".1").Ino, Offset: 7}
	if fl, gap, err := openFollowerAt(log, at); err != nil || gap != "" || fl == nil {
		t.Fatalf("between a rotation's steps: %v, gap %q, %v", fl, gap, err)
	} else {
		fl.close()
	}
	writeFile(t, log, "new\n", 0)
	if fl, gap, err := openFollowerAt(log, at); err == nil || gap != "" || fl != nil {
		t.Fatalf("unreadable: %v, gap %q, %v", fl, gap, err)
	}
	must(t, os.Chmod(log, 0o600))
	must(t, os.Chmod(log+".1", 0))
	fl, gap, err := openFollowerAt(log, at)
	if err != nil || gap != gapOutage {
		t.Fatalf("the rotated file unreadable: gap %q, %v", gap, err)
	}
	fl.close()
}

// Only a label that holds something can be unsent, once; a result is the daily test's and bounded.
func TestACursorThatDoesNotAddUpIsRefused(t *testing.T) {
	dir := t.TempDir()
	must(t, (&cursor{SchemaVersion: cursorSchema, Held: map[string]int{"a": 1}, Unsent: []string{"a"}}).save(dir))
	if _, err := loadCursor(dir); err != nil {
		t.Fatal(err)
	}
	good := verdict{Event: "test passed ab", Text: "x"}
	for name, c := range map[string]*cursor{
		"a label it does not hold":  {Held: map[string]int{"a": 1}, Unsent: []string{"b"}},
		"a label twice":             {Held: map[string]int{"a": 1, "b": 1}, Unsent: []string{"a", "a"}},
		"three results":             {Verdicts: []verdict{good, good, good}},
		"a result of nothing":       {Verdicts: []verdict{{Event: "test passed ab"}}},
		"a result that is no test":  {Verdicts: []verdict{{Event: "decoy 1 touched", Text: "x"}}},
		"a result's event too long": {Verdicts: []verdict{{Event: "test " + strings.Repeat("x", 396), Text: "x"}}},
		"a result's text too long":  {Verdicts: []verdict{{Event: "test passed", Text: strings.Repeat("x", 401)}}},
	} {
		c.SchemaVersion = cursorSchema
		must(t, c.save(dir))
		if _, err := loadCursor(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	must(t, (&cursor{SchemaVersion: cursorSchema, Verdicts: []verdict{good, {Event: "test " + strings.Repeat("x", 395), Text: strings.Repeat("x", 400)}}}).save(dir))
	if _, err := loadCursor(dir); err != nil {
		t.Errorf("results at their caps: %v", err)
	}
}
