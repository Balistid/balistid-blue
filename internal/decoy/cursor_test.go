package decoy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// chanSender hands each message to a channel: Run sends from its own goroutine.
type chanSender chan string

func (c chanSender) Send(_ context.Context, text string) error {
	c <- text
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

// expect waits for exactly want, in any order, and then for nothing more within a short while.
func (s *stint) expect(want ...string) {
	s.t.Helper()
	var got []string
	for range want {
		select {
		case m := <-s.msgs:
			got = append(got, m)
		case <-time.After(5 * time.Second):
			s.t.Fatalf("got %q, want %q", got, want)
		}
	}
	select {
	case m := <-s.msgs:
		got = append(got, m)
	case <-time.After(50 * time.Millisecond):
	}
	slices.Sort(got)
	w := slices.Clone(want)
	slices.Sort(w)
	if !same(got, w) {
		s.t.Fatalf("got %q, want %q", got, w)
	}
}

func (s *stint) stop() {
	s.t.Helper()
	s.cancel()
	if err := <-s.done; err != nil {
		s.t.Fatal(err)
	}
}

// settle waits until the service has read the file to its end: a stint stopped before that would leave its own
// unread lines to the next one.
func settle() { time.Sleep(30 * time.Millisecond) }

const gapOutageMsg = "shadow: gap in laurel's file " + gapOutage

func TestRunReadsBackWhatItMissedWhileStopped(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "before the first start")+"\n")
	s := startStint(t, f, dir, clk)
	s.expect("shadow: started") // the first start begins at the end: the read before it is not this service's
	appendTo(t, f.log, "an ordinary record\n")
	settle()
	s.stop()
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n") // while stopped
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect("shadow: started", "shadow: decoy 2 touched")
	settle()
	s.stop()
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk) // nothing new: nothing read twice
	s.expect("shadow: started")
	s.stop()
}

func TestRunReadsBackAcrossARotationWhileStopped(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect("shadow: started")
	appendTo(t, f.log, "a\n")
	settle()
	s.stop()
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, opened(t, f.st.Decoys[2].Path, "rg")+"\n")
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect("shadow: started", "shadow: decoy 1 touched", "shadow: decoy 3 touched")
	s.stop()
}

func TestRunWhoseGenerationIsGoneSaysSo(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect("shadow: started")
	appendTo(t, f.log, "a\n")
	settle()
	s.stop()
	rename(t, f.log, f.log+".2") // two rotations while stopped: the cursor's file is neither audit.log nor .1
	appendTo(t, f.log+".1", "b\n")
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	clk.add(time.Hour)
	s = startStint(t, f, dir, clk)
	s.expect("shadow: started", gapOutageMsg)
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n") // followed from the end on
	s.expect("shadow: decoy 2 touched")
	s.stop()
}

func TestRunWithACursorPastTheEndOrUnreadableSaysSo(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, f *fixture, dir string){
		"past the end": func(t *testing.T, f *fixture, dir string) {
			c, err := loadCursor(dir)
			if err != nil || c == nil {
				t.Fatalf("cursor %v %v", c, err)
			}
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
			s.expect("shadow: started")
			appendTo(t, f.log, "a\n")
			settle()
			s.stop()
			spoil(t, f, dir)
			clk.add(time.Hour)
			s = startStint(t, f, dir, clk)
			s.expect("shadow: started", gapOutageMsg)
			s.stop()
		})
	}
}

// A cursor inside a line resumes past it: the line began before the service and is dropped whole, never decoded
// from its middle.
func TestRunResumingInsideALineDropsIt(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	line := opened(t, f.st.Decoys[0].Path, "cat")
	appendTo(t, f.log, line+"\n")
	ino := statDecoy(t, 0, f.log).Ino
	c := &cursor{SchemaVersion: cursorSchema, Ino: ino, Offset: int64(len(line) / 2)}
	must(t, c.save(dir))
	clk := &clock{t: at(3, 9, 0, 0)}
	s := startStint(t, f, dir, clk)
	s.expect("shadow: started")
	appendTo(t, f.log, opened(t, f.st.Decoys[1].Path, "cat")+"\n")
	s.expect("shadow: decoy 2 touched")
	s.stop()
}

func TestRestartStormIsSentOncePerWindow(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	clk := &clock{t: at(3, 9, 0, 0)}
	for i, want := range [][]string{
		{"shadow: started"},
		{"shadow: started"},
		{"shadow: started", "shadow: restart storm, 3 starts in 10 min"},
		{"shadow: started"}, // the same storm
	} {
		s := startStint(t, f, dir, clk)
		s.expect(want...)
		s.stop()
		if i < 3 {
			clk.add(2 * time.Minute)
		}
	}
	clk.add(time.Hour)
	s := startStint(t, f, dir, clk)
	s.expect("shadow: started")
	s.stop()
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
	appendTo(t, f.log, "f\n")
	pollOnce(t, fl)
	if _, off := fl.committed(); off != 11 {
		t.Fatalf("after the half's end: %d", off)
	}
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "new\n")
	pollOnce(t, fl)
	if ino, off := fl.committed(); off != 4 || ino != statDecoy(t, 0, f.log).Ino {
		t.Fatalf("after the rotation: %d %d", ino, off)
	}
}

func TestCursorRoundTripAndCaps(t *testing.T) {
	dir := t.TempDir()
	if c, err := loadCursor(dir); c != nil || err != nil {
		t.Fatalf("no cursor: %v %v", c, err)
	}
	c := &cursor{SchemaVersion: cursorSchema, Ino: 7, Offset: 42}
	for range keepStarts + 2 {
		c.started(at(3, 9, 0, 0))
	}
	if len(c.Starts) != keepStarts {
		t.Fatalf("starts kept: %d", len(c.Starts))
	}
	must(t, c.save(dir))
	got, err := loadCursor(dir)
	if err != nil || got.Ino != 7 || got.Offset != 42 || len(got.Starts) != keepStarts {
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
