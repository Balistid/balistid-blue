package decoy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const bin = "/usr/local/lib/balistid/balistid-decoy"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type outbox struct{ texts []string }

func (o *outbox) Send(_ context.Context, text string) error {
	o.texts = append(o.texts, text)
	return nil
}

func (o *outbox) take() []string {
	t := o.texts
	o.texts = nil
	return t
}

// rec is Laurel's record of an open under key: the name as the process passed it, the opened file's inode and
// device as Laurel writes them, and a process title that carries title.
func rec(key, name string, ino uint64, dev, title string) string {
	return fmt.Sprintf(`{"ID":"1794933833.971:186","SYSCALL":{"syscall":257,"key":%q,"SYSCALL":"openat"},`+
		`"CWD":{"cwd":"/"},"PATH":[{"item":0,"name":"/","inode":2,"dev":"00:01","nametype":"PARENT"},`+
		`{"item":1,"name":%q,"inode":%d,"dev":%q,"nametype":"NORMAL"}],`+
		`"PROCTITLE":{"ARGV":[%q,"probe",%q]}}`, key, name, ino, dev, bin, title)
}

// opened is rec of the file at p, named p, under the decoy key.
func opened(t *testing.T, p, title string) string {
	t.Helper()
	d := statDecoy(t, 0, p)
	return rec(auditKey, p, d.Ino, devString(d.Dev), title)
}

// unit is a service of the fixture driven by hand: record and tick, a fake clock and an outbox.
type unit struct {
	f      *fixture
	s      *service
	clock  *clock
	out    *outbox
	execs  []string
	onExec func(nonce string) error
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	u := &unit{f: newFixture(t), clock: &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}, out: &outbox{}}
	u.onExec = func(nonce string) error { // Laurel's record of the child's read
		u.s.record(t.Context(), []byte(opened(t, u.f.st.TestPath, nonce)))
		return nil
	}
	u.s = newService(Config{State: u.f.st, Log: u.f.log, Bin: bin, Now: u.clock.Now, Poll: time.Millisecond, Send: u.out,
		Exec: func(ctx context.Context, b, nonce string) error {
			if b != bin || ctx.Err() != nil {
				t.Errorf("exec %s, ctx %v", b, ctx.Err())
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Error("the probe runs without a deadline")
			}
			u.execs = append(u.execs, nonce)
			return u.onExec(nonce)
		}})
	return u
}

func (u *unit) record(t *testing.T, line string) { u.s.record(t.Context(), []byte(line)) }
func (u *unit) tick(t *testing.T)                { u.s.tick(t.Context()) }

func TestDecoyTouchedAtMostEveryTenMinutes(t *testing.T) {
	u := newUnit(t)
	two, one := u.f.st.Decoys[1].Path, u.f.st.Decoys[0].Path
	u.record(t, opened(t, two, "cat"))
	u.record(t, opened(t, two, "cat"))
	u.clock.add(spacing - time.Second)
	u.record(t, opened(t, two, "rg"))
	u.record(t, opened(t, one, "rg"))
	if got := u.out.take(); !same(got, []string{"shadow: decoy 2 touched", "shadow: decoy 1 touched"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(time.Second)
	u.record(t, opened(t, two, "cat"))
	u.record(t, opened(t, two, "cat"))
	u.clock.add(spacing)
	u.record(t, opened(t, two, "cat"))
	want := []string{"shadow: decoy 2 touched, 2 more since the last message", "shadow: decoy 2 touched, 1 more since the last message"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestADecoyIsMatchedByItsInodeAndDevice(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1]
	dev := devString(two.Dev)
	u.record(t, rec(auditKey, filepath.Base(two.Path), two.Ino, dev, "cat")) // cd ~; cat .x
	if got := u.out.take(); !same(got, []string{"shadow: decoy 2 touched"}) {
		t.Fatalf("a relative open: %q", got)
	}
	for _, line := range []string{
		rec("balistid-exec", two.Path, two.Ino, dev, "balistid-decoy"),                   // another rule's record
		strings.ReplaceAll(opened(t, two.Path, "cat"), auditKey, "balistid-decoz"),       // no marker: never decoded
		opened(t, two.Path, "cat")[:40],                                                  // no marker either
		strings.Replace(rec(auditKey, "x", two.Ino, dev, "cat"), `"key":`, `"keys":`, 1), // the marker, not the key
	} {
		u.record(t, line)
	}
	if got := u.out.take(); got != nil || u.s.gaps != nil {
		t.Fatalf("got %q, gaps %q", got, u.s.gaps)
	}
}

func TestADecoyRecordOfNoDecoyIsUnmatched(t *testing.T) {
	for name, line := range map[string]func(t *testing.T, u *unit) string{
		"the decoy's name, another inode": func(_ *testing.T, u *unit) string {
			return rec(auditKey, u.f.st.Decoys[1].Path, 99, devString(u.f.st.Decoys[1].Dev), "cat")
		},
		"the decoy's inode, another device": func(_ *testing.T, u *unit) string {
			d := u.f.st.Decoys[1]
			return rec(auditKey, d.Path, d.Ino, devString(d.Dev+1), "cat")
		},
		"the test decoy outside a test": func(t *testing.T, u *unit) string { return opened(t, u.f.st.TestPath, "cat") },
		"no path at all":                func(*testing.T, *unit) string { return `{"SYSCALL":{"key":"balistid-decoy"}}` },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			u.record(t, line(t, u))
			u.record(t, line(t, u))
			if got := u.out.take(); !same(got, []string{"shadow: decoy record unmatched"}) {
				t.Fatalf("got %q", got)
			}
			u.clock.add(spacing)
			u.record(t, line(t, u))
			if got := u.out.take(); len(got) != 1 || !strings.HasPrefix(got[0], "shadow: decoy record unmatched") {
				t.Fatalf("after the spacing: %q", got)
			}
		})
	}
}

func TestDevStringIsLaurels(t *testing.T) {
	for dev, want := range map[uint64]string{
		unix.Mkdev(0xfe, 2): "fe:02", unix.Mkdev(8, 1): "08:01", unix.Mkdev(259, 5): "103:05",
		unix.Mkdev(0, 0x2a): "00:2a", unix.Mkdev(0x1234, 0x12345): "1234:12345",
	} {
		if got := devString(dev); got != want {
			t.Errorf("devString(%#x) = %q, want %q", dev, got, want)
		}
	}
}

func TestOnlyADecoyRecordIsAMatch(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1].Path
	u.record(t, strings.Replace(opened(t, two, "cat"), `"name":"/"`, `"name":"/","name":"/x"`, 1))
	u.record(t, `{"balistid-decoy":`)
	if !same(u.s.gaps, []string{gapDecode}) || u.out.take() != nil {
		t.Fatalf("an undecodable decoy line: gaps %q", u.s.gaps)
	}
}

func TestDailyTestPasses(t *testing.T) {
	u := newUnit(t)
	u.tick(t)
	if len(u.execs) != 1 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(u.execs[0]) || u.out.take() != nil {
		t.Fatalf("the test due at start: execs %q", u.execs)
	}
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: test passed " + u.execs[0]}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(day - time.Second)
	u.tick(t)
	if len(u.execs) != 1 {
		t.Fatal("a test before a day passed")
	}
	u.clock.add(time.Second)
	u.tick(t)
	u.tick(t)
	if len(u.execs) != 2 || u.execs[1] == u.execs[0] {
		t.Fatalf("the next day's test: %q", u.execs)
	}
	if got := u.out.take(); !same(got, []string{"shadow: test passed " + u.execs[1]}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(-time.Minute) // the wall clock set back
	u.tick(t)
	if len(u.execs) != 3 {
		t.Fatal("no test after the wall clock went back")
	}
}

func TestDailyTestWaitsSixtySecondsForItsRecord(t *testing.T) {
	u := newUnit(t)
	var late string
	u.onExec = func(nonce string) error { late = nonce; return nil }
	u.tick(t)
	u.clock.add(testWait - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("finished early: %q", got)
	}
	u.record(t, opened(t, u.f.st.TestPath, late))
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: test passed " + late}) {
		t.Fatalf("got %q", got)
	}
}

func TestDailyTestFails(t *testing.T) {
	for _, c := range []struct {
		name  string
		cause string
		setup func(t *testing.T, u *unit)
	}{
		{"no record", "no record", func(_ *testing.T, u *unit) { u.onExec = func(string) error { return nil } }},
		{"a record of another nonce", "no record", func(t *testing.T, u *unit) {
			u.onExec = func(string) error {
				u.record(t, opened(t, u.f.st.TestPath, strings.Repeat("0", 32)))
				if got := u.out.take(); !same(got, []string{"shadow: decoy record unmatched"}) {
					t.Errorf("got %q", got)
				}
				return nil
			}
		}},
		{"no test decoy", "no test decoy, no record", func(t *testing.T, u *unit) {
			remove(t, u.f.st.TestPath)
			u.onExec = func(string) error { return nil }
		}},
		{"the nonce on a real decoy", "no record", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.Decoys[0].Path, n))
				if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched"}) {
					t.Errorf("got %q", got)
				}
				return nil
			}
		}},
		{"the probe failed", "probe failed", func(_ *testing.T, u *unit) {
			next := u.onExec
			u.onExec = func(n string) error { _ = next(n); return errors.New("exit status 1") }
		}},
		{"a deleted decoy", "decoy 2 changed", func(t *testing.T, u *unit) { remove(t, u.f.st.Decoys[1].Path) }},
		{"a swapped decoy", "decoy 3 changed", func(t *testing.T, u *unit) {
			p := u.f.st.Decoys[2].Path
			writeFile(t, p+".new", "not a key\n", 0o600)
			rename(t, p+".new", p)
		}},
		{"a decoy made a link", "decoy 1 changed", func(t *testing.T, u *unit) {
			p := u.f.st.Decoys[0].Path
			rename(t, p, p+".old")
			if err := os.Symlink(p+".old", p); err != nil {
				t.Fatal(err)
			}
		}},
		{"a decoy that is a directory", "decoy 1 changed", func(t *testing.T, u *unit) {
			u.s.c.State.Decoys[0] = statDecoy(t, 1, filepath.Join(u.f.dir, "home"))
		}},
		{"a decoy of another device", "decoy 1 changed", func(_ *testing.T, u *unit) { u.s.c.State.Decoys[0].Dev++ }},
		{"a decoy of another owner", "decoy 2 changed", func(_ *testing.T, u *unit) { u.s.c.State.Decoys[1].UID++ }},
		{"a gap before the test", "gap: overlong line", func(_ *testing.T, u *unit) { u.s.gap(gapOverlong) }},
		{"a gap during the test", "gap: skipped generation", func(_ *testing.T, u *unit) {
			next := u.onExec
			u.onExec = func(n string) error { u.s.gap(gapSkipped); u.s.gap(gapSkipped); return next(n) }
		}},
		{"everything", "decoy 2 changed, probe failed, no record, gap: cut line, gap: undecodable line", func(t *testing.T, u *unit) {
			remove(t, u.f.st.Decoys[1].Path)
			u.s.gap(gapCut)
			u.onExec = func(string) error { u.s.gap(gapDecode); return errors.New("signal: killed") }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			c.setup(t, u)
			u.tick(t)
			u.clock.add(testWait)
			u.tick(t)
			if got := u.out.take(); !same(got, []string{"shadow: test failed " + u.execs[0] + " " + c.cause}) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestAGapCountsForOneTestOnly(t *testing.T) {
	u := newUnit(t)
	u.s.gap(gapOverlong)
	u.tick(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.HasSuffix(got[0], " gap: overlong line") {
		t.Fatalf("got %q", got)
	}
	u.clock.add(day)
	u.tick(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: test passed " + u.execs[1]}) {
		t.Fatalf("got %q", got)
	}
}

func remove(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

func TestRunEndToEnd(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	f := newFixture(t)
	p := newPhone(t, 500) // the first message is tried again
	clk := &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	nonces := make(chan string, 4)
	td := statDecoy(t, 0, f.st.TestPath)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: clk.Now, Poll: 2 * time.Millisecond, Send: p.sender(t),
		Exec: func(_ context.Context, _, n string) error { // Laurel writes the child's read
			nonces <- n
			l, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return err
			}
			defer l.Close() //nolint:errcheck // checked by the write
			_, err = l.WriteString(rec(auditKey, f.st.TestPath, td.Ino, devString(td.Dev), n) + "\n")
			return err
		}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	expect := func(want ...string) {
		t.Helper()
		var got []string
		for range want {
			select {
			case m := <-p.ch:
				got = append(got, m)
			case <-time.After(5 * time.Second):
				t.Fatalf("got %q, want %q", got, want)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !same(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	expect("shadow: started")
	expect("shadow: test passed " + <-nonces)
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	expect("shadow: decoy 1 touched")
	old, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close() //nolint:errcheck // test file
	rename(t, f.log, f.log+".1")
	if _, err := old.WriteString(opened(t, f.st.Decoys[1].Path, "rg") + "\n"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, f.log, opened(t, f.st.Decoys[2].Path, "rg")+"\n")
	expect("shadow: decoy 2 touched", "shadow: decoy 3 touched")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, m := range p.posts() {
		if strings.Contains(m, f.dir) {
			t.Errorf("a message names a path: %q", m)
		}
	}
	out := logs.String()
	if strings.Contains(out, f.dir) || strings.Contains(out, testTopic) || strings.Contains(out, p.srv.URL) ||
		!strings.Contains(out, `"decoy":3`) || !strings.Contains(out, `"try":1`) {
		t.Fatalf("logs: %s", out)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestRunStopsWithoutLaurelsFile(t *testing.T) {
	f := newFixture(t)
	err := Run(t.Context(), Config{State: f.st, Log: f.log + ".missing", Bin: bin, Now: time.Now, Poll: time.Millisecond, Send: &outbox{}})
	if err == nil || strings.Contains(err.Error(), f.dir) {
		t.Fatalf("err %v", err)
	}
}

func TestProbe(t *testing.T) {
	f := newFixture(t)
	nonce := strings.Repeat("ab", 16)
	if err := Probe(t.Context(), f.state, os.Getuid(), nonce); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", nonce[:31], nonce + "a", strings.ToUpper(nonce), nonce[:30] + "-x"} {
		if err := Probe(t.Context(), f.state, os.Getuid(), n); err == nil {
			t.Errorf("nonce %q accepted", n)
		}
	}
	if err := Probe(t.Context(), f.state, os.Getuid()+1, nonce); err == nil {
		t.Error("a state of another uid read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Probe(ctx, f.state, os.Getuid(), nonce); err == nil {
		t.Error("probed after its context ended")
	}
	rename(t, f.st.TestPath, f.st.TestPath+".old")
	if err := os.Symlink(f.st.TestPath+".old", f.st.TestPath); err != nil {
		t.Fatal(err)
	}
	if err := Probe(t.Context(), f.state, os.Getuid(), nonce); err == nil || strings.Contains(err.Error(), f.dir) {
		t.Errorf("a test decoy through a link: %v", err)
	}
}

func TestRunProbe(t *testing.T) {
	nonce := strings.Repeat("ab", 16)
	yes, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1)")
	}
	no, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1)")
	}
	if err := RunProbe(t.Context(), yes, nonce); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "balistid-decoy")
	for name, c := range map[string]struct{ bin, nonce string }{
		"a failing child":   {no, nonce},
		"a missing binary":  {missing, nonce},
		"a relative binary": {"true", nonce},
		"a bad nonce":       {yes, "x"},
	} {
		if err := RunProbe(t.Context(), c.bin, c.nonce); err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), missing) {
			t.Errorf("%s: the error names a path: %v", name, err)
		}
	}
}
