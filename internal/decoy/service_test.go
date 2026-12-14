package decoy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	bin = "/usr/local/lib/balistid/balistid-decoy"
	// serviceUID is the service's uid in the units' records.
	serviceUID = 970
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// at is 2026-12-<day> h:m:s UTC; the units start at(1, 9, 0, 0).
func at(day, h, m, s int) time.Time { return time.Date(2026, 12, day, h, m, s, 0, time.UTC) }

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// outbox keeps the events sent, and the last whole message; while fail is set, every send fails as after the
// sender's last try.
type outbox struct {
	texts []string
	prios []Priority
	last  Message
	fail  bool
	tries int
}

func (o *outbox) Send(ctx context.Context, m Message) error {
	if ctx == nil {
		lostCtx.Store(true)
	}
	o.tries++
	if o.fail {
		return errors.New("no answer")
	}
	o.texts, o.prios, o.last = append(o.texts, m.Event), append(o.prios, m.Priority), m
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
	return rec(auditKey, p, d.Ino, superDev, title)
}

// proof is Laurel's record of the probe's refused attempt to open d: its inode, nonce in the title, uid in SYSCALL.
func proof(d Decoy, nonce string, uid int) string {
	return opening(d, nonce, uid, "no")
}

// opening is Laurel's record of an open of d with nonce in the title, by uid, whose success is success.
func opening(d Decoy, nonce string, uid int, success string) string {
	return strings.Replace(rec(auditKey, d.Path, d.Ino, superDev, nonce), `"syscall":257,`,
		fmt.Sprintf(`"syscall":257,"success":%q,"uid":%d,`, success, uid), 1)
}

// superDev is the device a btrfs kernel records for every file of the filesystem, which no stat returns.
const superDev = "00:1f"

// The service's timings and its decode cap, written here apart from its constants, so a changed constant fails a test.
const (
	wantSpacing   = 10 * time.Minute // between two messages of one decoy
	wantWait      = 60 * time.Second // the daily test's wait for its record
	wantSilence   = 60 * time.Second // Laurel's longest silence
	wantDecodeCap = 256 << 10        // the longest decoy line that is decoded
	wantMaxNamed  = 3                // pairs a persistence window names after its first
)

// startedSays and decoySays are the phone's words, spelled out apart from the code.
const startedSays = startedTitle + "\n" + startedText

func decoySays(title string) string {
	return title + "\nBy an unknown program.\nNot you? Stop your agent (Ctrl+C)."
}

// unit is a service of the fixture driven by hand: record and tick, a fake clock and an outbox.
type unit struct {
	f      *fixture
	s      *service
	clock  *clock
	out    *outbox
	execs  []string
	onExec func(nonce string) error
	// readable is what the child reports it could open.
	readable []int
	decoys   []Decoy // as installed: a case may change the state the service checks
}

func newUnit(t *testing.T) *unit {
	t.Helper()
	u := &unit{f: newFixture(t), clock: &clock{t: at(1, 9, 0, 0)}, out: &outbox{}}
	u.decoys = slices.Clone(u.f.st.Decoys)
	u.onExec = func(nonce string) error { // Laurel's records of the child's read and its attempts
		u.record(t, opened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce)
		return nil
	}
	u.s = newService(Config{State: u.f.st, Log: u.f.log, Bin: bin, UID: serviceUID, Now: u.clock.Now, Poll: time.Millisecond, Silence: 365 * day, Send: u.out,
		Exec: func(ctx context.Context, b, nonce string) ([]int, error) {
			if b != bin || ctx.Err() != nil {
				t.Errorf("exec %s, ctx %v", b, ctx.Err())
			}
			if d, ok := ctx.Deadline(); !ok || time.Until(d) > 10*time.Second || time.Until(d) < 9*time.Second {
				t.Error("the probe runs without its deadline of 10 s")
			}
			u.execs = append(u.execs, nonce)
			return u.readable, u.onExec(nonce)
		}})
	return u
}

func (u *unit) record(t *testing.T, line string) { u.s.record(t.Context(), []byte(line)); u.deliver(t) }
func (u *unit) tick(t *testing.T)                { u.s.tick(t.Context()); u.deliver(t) }

// deliver sends all that waits, one after the other, as Run does between its polls.
func (u *unit) deliver(t *testing.T) {
	t.Helper()
	for u.s.pump(t.Context()); u.s.flight != nil; u.s.pump(t.Context()) {
		u.s.landed(t.Context(), <-u.s.sent)
	}
}

// proofs records the probe's attempt on each decoy but those numbered in skip.
func (u *unit) proofs(t *testing.T, nonce string, skip ...int) {
	t.Helper()
	for _, d := range u.decoys {
		if !slices.Contains(skip, d.Number) {
			u.record(t, proof(d, nonce, serviceUID))
		}
	}
}

// gap reports one gap of cause and checks the message it sends.
func (u *unit) gap(t *testing.T, cause string, sent bool) {
	t.Helper()
	u.s.gap(t.Context(), cause)
	u.deliver(t)
	want := []string{"gap in laurel's file " + cause}
	if !sent {
		want = nil
	}
	if got := u.out.take(); !same(got, want) {
		t.Errorf("a gap of %s: %q, want %q", cause, got, want)
	}
}

// startTest moves the clock to the first test's time and starts it.
func (u *unit) startTest(t *testing.T) {
	t.Helper()
	u.clock.set(at(1, 11, 0, 0))
	u.tick(t)
}

func TestDecoyTouchedAtMostEveryTenMinutes(t *testing.T) {
	u := newUnit(t)
	two, one := u.f.st.Decoys[1].Path, u.f.st.Decoys[0].Path
	u.record(t, opened(t, two, "cat"))
	u.record(t, opened(t, two, "cat"))
	u.clock.add(wantSpacing - time.Second)
	u.record(t, opened(t, two, "rg"))
	u.record(t, opened(t, one, "rg"))
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"decoy 2 touched", "decoy 1 touched"}) {
		t.Fatalf("got %q", got)
	}
	expect := func(why string, want ...string) {
		t.Helper()
		if got := u.out.take(); !same(got, want) {
			t.Fatalf("%s: got %q, want %q", why, got, want)
		}
	}
	u.clock.add(time.Second) // decoy 2's window ends with two reads held back; decoy 1's holds none
	u.tick(t)
	expect("the window's end", "decoy 2 touched 2 more times")
	u.record(t, opened(t, two, "cat"))
	u.clock.add(wantSpacing - time.Second)
	u.tick(t)
	expect("a read after the count", "decoy 2 touched") // a count opens no window
	u.record(t, opened(t, two, "cat"))
	u.clock.add(time.Second)
	u.tick(t)
	u.tick(t)
	expect("the next window's end", "decoy 2 touched 1 more time")
	u.clock.add(wantSpacing)
	u.tick(t)
	u.record(t, opened(t, two, "cat"))
	expect("a read after a quiet window", "decoy 2 touched")
	u.record(t, opened(t, two, "cat"))
	u.record(t, opened(t, two, "cat"))
	u.clock.add(wantSpacing)
	u.record(t, opened(t, two, "cat")) // the window ended, but no tick ran before this read
	expect("a read before the window's end was sent", "decoy 2 touched", "decoy 2 touched 2 more times")
}

// byExe is rec with the process's executable in SYSCALL, as Laurel writes it.
func byExe(r, exe string) string {
	return strings.Replace(r, `"syscall":257,`, fmt.Sprintf(`"syscall":257,"exe":%q,`, exe), 1)
}

// A write to a shell startup file under the persistence rule's key, as Laurel writes it, is a message on the phone
// naming the technique, the program and its parent; the key and the record are spelled out, not taken from the code.
func TestAPersistenceRecordIsAPhoneMessage(t *testing.T) {
	u := newUnit(t)
	u.record(t, `{"ID":"1796555312.136:433","SYSCALL":{"syscall":257,"key":"balistid-decoy-persist-rc",`+
		`"exe":"/usr/bin/dash","SPAWNED_BY":{"pid":7,"exe":"/usr/bin/python3.12"}},`+
		`"PATH":[{"item":0,"name":".zshrc","nametype":"NORMAL"}]}`)
	want := []string{"shadow: persistence rc by /usr/bin/dash (from /usr/bin/python3.12)"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("phone messages %q, want %q", got, want)
	}
}

// A labelled reader has a window of its own for each decoy, so a dialog open over one decoy hides neither its first
// read of another nor a program's read of the same one, which rings (Codex on #371, H1).
func TestALabelledReaderHidesNoOtherRead(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	portal := "/usr/lib/xdg-desktop-portal-gtk"
	u.record(t, byExe(opened(t, one, "x"), portal))
	u.record(t, byExe(opened(t, two, "x"), portal))
	u.record(t, byExe(opened(t, one, "x"), portal))
	if got := u.out.take(); !same(got, []string{"file dialog read decoy 1", "file dialog read decoy 2"}) {
		t.Fatalf("the dialog's reads: %q", got)
	}
	u.record(t, opened(t, one, "cat"))
	u.record(t, opened(t, two, "cat"))
	if got := u.out.take(); !same(got, []string{"decoy 1 touched", "decoy 2 touched"}) {
		t.Fatalf("unlabelled reads: %q", got)
	}
	if p := u.out.prios; !slices.Equal(p, []Priority{PriorityDefault, PriorityDefault, PriorityHigh, PriorityHigh}) {
		t.Fatalf("priorities %v", p)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"file dialog read decoy 1 1 more time"}) {
		t.Fatalf("the window's end: %q", got)
	}
	u.record(t, byExe(opened(t, two, "x"), "/usr/bin/nautilus"))
	if got := u.out.take(); !same(got, []string{"file manager read decoy 2"}) {
		t.Fatalf("the file manager, a window of its own: %q", got)
	}
}

// A file dialog's read of a decoy alarms like any other, labelled, in the dialog's own window; only the exact portal
// executables get the label, and a window's count of held reads carries none.
func TestAFileDialogsReadIsLabelledNotPassed(t *testing.T) {
	const labelled = "file dialog read decoy 1"
	for _, tc := range []struct{ exe, want string }{
		{"/usr/lib/xdg-desktop-portal-gtk", labelled},
		{"/usr/lib/xdg-desktop-portal-gnome", labelled},
		{"/usr/lib/xdg-desktop-portal-kde", labelled},
		{"/usr/lib/xdg-desktop-portal-gtk (deleted)", labelled},
		{"/usr/lib/xdg-desktop-portal-gtk (deleted)x", "decoy 1 touched"},
		{"/tmp/xdg-desktop-portal-gtk", "decoy 1 touched"},
		{"/usr/lib/xdg-desktop-portal-gtk2", "decoy 1 touched"},
		{"/usr/lib/xdg-desktop-portal", "decoy 1 touched"},
		{"", "decoy 1 touched"},
	} {
		t.Run(tc.exe, func(t *testing.T) {
			u := newUnit(t)
			one := u.f.st.Decoys[0].Path
			r := opened(t, one, "cat")
			if tc.exe != "" {
				r = byExe(r, tc.exe)
			}
			u.record(t, r)
			got := u.out.take()
			if !same(got, []string{tc.want}) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.Contains(got[0], "/") {
				t.Fatalf("message carries a path: %q", got[0])
			}
		})
	}
	t.Run("in a window", func(t *testing.T) {
		u := newUnit(t)
		one := u.f.st.Decoys[0].Path
		u.record(t, opened(t, one, "rg"))
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk"))
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk"))
		if got := u.out.take(); !same(got, []string{"decoy 1 touched", labelled}) {
			t.Fatalf("within the window: got %q", got)
		}
		u.clock.add(wantSpacing)
		u.tick(t)
		if got := u.out.take(); !same(got, []string{"file dialog read decoy 1 1 more time"}) {
			t.Fatalf("the window's end: got %q", got)
		}
		u.clock.add(wantSpacing)
		u.tick(t)
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk"))
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk"))
		u.clock.add(wantSpacing)
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk")) // ended, no tick ran: named, louder than the count
		if got := u.out.take(); !same(got, []string{labelled, labelled, labelled + " 1 more time"}) {
			t.Fatalf("a count after a labelled read: got %q", got)
		}
	})
}

// A reader window's held reads come back after a restart in that window, not as a message of their own: the next
// labelled read sends their count, then itself.
func TestAReaderWindowsHeldReadsSurviveARestart(t *testing.T) {
	const portal = "/usr/lib/xdg-desktop-portal-gtk"
	u := newUnit(t)
	one := u.f.st.Decoys[0].Path
	u.record(t, byExe(opened(t, one, "x"), portal))
	u.record(t, byExe(opened(t, one, "x"), portal))
	u.out.take()
	dir := t.TempDir()
	u.s.c.Cursor = dir
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	c, err := loadCursor(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := newUnit(t)
	v.s.owe(c)
	if len(v.s.gapWins) != 0 {
		t.Fatalf("a reader window came back as its own message: %+v", v.s.gapWins)
	}
	v.record(t, byExe(opened(t, v.f.st.Decoys[0].Path, "x"), portal))
	want := []string{"file dialog read decoy 1", "file dialog read decoy 1 1 more time"}
	if got := v.out.take(); !same(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestUnmatchedRecordsHeldBackAreSent(t *testing.T) {
	u := newUnit(t)
	line := rec(auditKey, "x", 99, "00:01", "cat")
	u.record(t, line)
	u.record(t, line)
	u.record(t, line)
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"decoy record unmatched", "decoy record unmatched 2 more times"}) {
		t.Fatalf("got %q", got)
	}
}

func TestADecoyIsMatchedByItsInode(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1]
	u.record(t, rec(auditKey, filepath.Base(two.Path), two.Ino, superDev, "cat")) // cd ~; cat .x
	if got := u.out.take(); !same(got, []string{"decoy 2 touched"}) {
		t.Fatalf("a relative open: %q", got)
	}
	u.clock.add(wantSpacing)
	u.record(t, rec(auditKey, two.Path, two.Ino, "00:36", "cat")) // the subvolume's device stat gives, as another kernel
	if got := u.out.take(); !same(got, []string{"decoy 2 touched"}) {
		t.Fatalf("another device: %q", got)
	}
	for _, line := range []string{
		rec("balistid-exec", two.Path, two.Ino, superDev, "balistid-decoy"),                   // another rule's record
		strings.ReplaceAll(opened(t, two.Path, "cat"), auditKey, "balistid-decoz"),            // no marker: never decoded
		opened(t, two.Path, "cat")[:40],                                                       // no marker either
		strings.Replace(rec(auditKey, "x", two.Ino, superDev, "cat"), `"key":`, `"keys":`, 1), // the marker, not the key
	} {
		u.record(t, line)
	}
	if got := u.out.take(); got != nil || u.s.gaps != nil {
		t.Fatalf("got %q, gaps %q", got, u.s.gaps)
	}
}

// bigExec is Laurel's record of an exec by the service's unit with argc short arguments: the unit's name is in every
// record of its processes (enrich.systemd), and an argument may be the word itself.
func bigExec(argc int) string {
	args := make([]string, argc)
	for i := range args {
		args[i] = strconv.Quote("a" + strconv.Itoa(i%1000))
	}
	args[argc/2] = strconv.Quote(auditKey)
	return `{"ID":"1794933833.971:186","SYSCALL":{"syscall":59,"success":"yes","exe":"/usr/bin/xargs","key":"balistid-exec",` +
		`"PID":{"EVENT_ID":"1794933833.971:186","systemd_service":["` + auditKey + `"]}},` +
		`"EXECVE":{"argc":` + strconv.Itoa(argc) + `,"ARGV":[` + strings.Join(args, ",") + `]},"CWD":{"cwd":"/"}}`
}

// A record of another rule that carries the word balistid-decoy is never decoded: decoding a near 2 MiB exec record
// took the service past its MemoryMax on the host, which killed it every few seconds.
func TestOnlyTheDecoyKeyIsDecoded(t *testing.T) {
	u := newUnit(t)
	line := []byte(bigExec(250_000))
	if len(line) > maxLine || len(line) < maxLine*3/4 {
		t.Fatalf("the line is %d bytes, want just under maxLine", len(line))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	u.s.record(t.Context(), line)
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 64<<10 {
		t.Fatalf("a record of another rule allocated %d bytes", got)
	}
	if got := u.out.take(); got != nil || u.s.gaps != nil {
		t.Fatalf("got %q, gaps %q", got, u.s.gaps)
	}
}

// laurelOpen and laurelTwoKeys are Laurel 0.8.2's records of a refused open under the decoy key, alone and with a
// second key, from raw audit lines fed to the released binary; the name, inode and UID_GROUPS are replaced.
const (
	laurelOpen = `{"ID":"1764700000.001:1001","SYSCALL":{"arch":"0xc000003e","syscall":257,"success":"no","exit":-13,"items":1,` +
		`"ppid":4200,"pid":4242,"auid":1000,"uid":1000,"gid":1000,"euid":1000,"suid":1000,"fsuid":1000,"egid":1000,"sgid":1000,` +
		`"fsgid":1000,"tty":"pts0","ses":1,"comm":"cat","exe":"/usr/bin/cat","key":"balistid-decoy",` +
		`"ARGV":["0xffffff9c","0x7ffd1","0x0","0x0"],"PID":{"EVENT_ID":"1764700000.001:1001"},"UID_GROUPS":["user"]},` +
		`"CWD":{"cwd":"/home/user"},"PATH":[{"item":0,"name":"NAME","inode":INODE,"dev":"00:1f","mode":"0o100400","ouid":0,` +
		`"ogid":0,"rdev":"00:00","nametype":"NORMAL","cap_fp":"0x0","cap_fi":"0x0","cap_fe":0,"cap_fver":"0x0",` +
		`"cap_frootid":"0"}],"PROCTITLE":{"ARGV":["cat","NAME"]}}`
	laurelTwoKeys = `"key":"balistid-decoy%01other",`
)

// The marker holds in Laurel's own records under one key and under two, and Laurel's record of a decoy's open
// alerts that decoy.
func TestLaurelsRecordsHoldTheMarker(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1]
	line := strings.NewReplacer("NAME", two.Path, "INODE", strconv.FormatUint(two.Ino, 10)).Replace(laurelOpen)
	if !bytes.Contains([]byte(line), marker) || !bytes.Contains([]byte(laurelTwoKeys), marker) {
		t.Fatalf("the marker %s misses Laurel's key field", marker)
	}
	u.record(t, line)
	if got := u.out.take(); !same(got, []string{"decoy 2 touched"}) {
		t.Fatalf("Laurel's record of an open: %q", got)
	}
}

// A decoy's record too long to decode is never silent: its gap goes out at once and fails the next test.
func TestADecoyRecordOverTheDecodeCapIsAGap(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1]
	line := rec(auditKey, two.Path, two.Ino, superDev, strings.Repeat("a", wantDecodeCap))
	if len(line) <= wantDecodeCap || len(line) > wantDecodeCap+1024 {
		t.Fatalf("the line is %d bytes", len(line))
	}
	u.record(t, line)
	if got := u.out.take(); !same(got, []string{"gap in laurel's file overlong line"}) || !same(u.s.gaps, []string{gapOverlong}) {
		t.Fatalf("got %q, gaps %q", got, u.s.gaps)
	}
	u.record(t, line[:wantDecodeCap]) // the cap's own length is decoded: cut short here, so undecodable
	if got := u.out.take(); !same(got, []string{"gap in laurel's file undecodable line"}) || !same(u.s.gaps, []string{gapOverlong, gapDecode}) {
		t.Fatalf("a line of exactly the cap: %q, gaps %q", got, u.s.gaps)
	}
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], "test failed") || !strings.Contains(got[0], "gap: overlong line") {
		t.Fatalf("the next test: %q", got)
	}
}

// A decoy's inode alerts whatever name the record carries: a user namespace can bind-mount a decoy at the test
// path. The test's own record cannot hit a decoy rule, as test_ino is no decoy's and a read makes no PARENT item.
func TestADecoysInodeUnderTheTestPathAlerts(t *testing.T) {
	u := newUnit(t)
	one := u.f.st.Decoys[0]
	u.record(t, rec(auditKey, u.f.st.TestPath, one.Ino, superDev, "cat"))
	if got := u.out.take(); !same(got, []string{"decoy 1 touched"}) {
		t.Fatalf("a decoy bound at the test path: %q", got)
	}
	u.record(t, rec(auditKey, u.f.st.TestPath, 99, superDev, "cat"))
	if got := u.out.take(); got != nil {
		t.Fatalf("a read of the test path outside a test, on no decoy's inode: %q", got)
	}
	u.clock.add(wantSpacing)
	u.onExec = func(nonce string) error {
		u.record(t, rec(auditKey, u.f.st.TestPath, u.f.st.TestIno, superDev, nonce))
		if got := u.out.take(); got != nil {
			t.Errorf("the test's own record: %q", got)
		}
		u.record(t, rec(auditKey, u.f.st.TestPath, one.Ino, superDev, nonce))
		u.proofs(t, nonce)
		return nil
	}
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"decoy 1 touched", "test passed " + u.execs[0] + " (restarted)"}) {
		t.Fatalf("a decoy bound at the test path during the test: %q", got)
	}
}

func TestADecoyRecordOfNoDecoyIsUnmatched(t *testing.T) {
	for name, line := range map[string]func(u *unit) string{
		"the decoy's name, another inode": func(u *unit) string { return rec(auditKey, u.f.st.Decoys[1].Path, 99, superDev, "cat") },
		"the test path, relative":         func(u *unit) string { return rec(auditKey, filepath.Base(u.f.st.TestPath), 99, superDev, "cat") },
		"no path at all":                  func(*unit) string { return `{"SYSCALL":{"key":"balistid-decoy"}}` },
	} {
		t.Run(name, func(t *testing.T) {
			u := newUnit(t)
			u.record(t, line(u))
			u.record(t, line(u))
			if got := u.out.take(); !same(got, []string{"decoy record unmatched"}) {
				t.Fatalf("got %q", got)
			}
			u.clock.add(wantSpacing)
			u.record(t, line(u))
			if got := u.out.take(); !same(got, []string{"decoy record unmatched", "decoy record unmatched 1 more time"}) {
				t.Fatalf("after the spacing: %q", got)
			}
		})
	}
}

func TestOnlyADecoyRecordIsAMatch(t *testing.T) {
	u := newUnit(t)
	two := u.f.st.Decoys[1].Path
	u.record(t, strings.Replace(opened(t, two, "cat"), `"name":"/"`, `"name":"/","name":"/x"`, 1))
	u.record(t, `{"SYSCALL":{"key":"balistid-decoy"`)
	if !same(u.s.gaps, []string{gapDecode}) || !same(u.out.take(), []string{"gap in laurel's file undecodable line"}) {
		t.Fatalf("an undecodable decoy line: gaps %q", u.s.gaps)
	}
}

func TestDailyTestAtElevenUTC(t *testing.T) {
	u := newUnit(t)
	runs := func(n int, why string) {
		t.Helper()
		u.tick(t)
		u.tick(t)
		if len(u.execs) != n {
			t.Fatalf("%s: %d tests, want %d", why, len(u.execs), n)
		}
	}
	passed := func(suffix string) {
		t.Helper()
		if got := u.out.take(); !same(got, []string{"test passed " + u.execs[len(u.execs)-1] + suffix}) {
			t.Fatalf("got %q", got)
		}
	}
	runs(0, "at start")
	u.clock.set(at(1, 10, 59, 59))
	runs(0, "before 11:00")
	u.clock.set(at(1, 11, 0, 0))
	runs(1, "at 11:00")
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(u.execs[0]) {
		t.Fatalf("nonce %q", u.execs[0])
	}
	passed(" (restarted)")
	u.clock.set(at(2, 10, 59, 59))
	runs(1, "before the next 11:00")
	u.clock.set(at(2, 11, 0, 0))
	runs(2, "the next day")
	passed("")
	u.clock.set(at(4, 15, 0, 0)) // a suspend over two 11:00s
	runs(3, "on resume")
	passed("")
	u.clock.set(at(5, 10, 59, 59))
	runs(3, "after the resume's test")
	u.clock.set(at(5, 11, 0, 0))
	runs(4, "at 11:00 after the resume")
	passed("")
	u.clock.set(at(1, 12, 0, 0)) // the wall clock set back by days
	runs(4, "after the clock went back")
	u.clock.set(at(2, 11, 0, 0))
	runs(5, "at the set-back clock's next 11:00")
	passed("")
	u.clock.set(at(2, 10, 59, 59)) // set back by a second more than a day before the next test
	runs(5, "after the clock went back by a day")
	u.clock.set(at(2, 11, 0, 0))
	runs(6, "at the set-back clock's 11:00 again")
	passed("")
}

func TestNextTest(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	for from, want := range map[time.Time]time.Time{
		at(1, 9, 0, 0):                            at(1, 11, 0, 0),
		at(1, 10, 59, 59):                         at(1, 11, 0, 0),
		at(1, 11, 0, 0):                           at(2, 11, 0, 0),
		at(1, 11, 0, 0).Add(time.Nanosecond):      at(2, 11, 0, 0),
		at(1, 23, 59, 0):                          at(2, 11, 0, 0),
		at(31, 12, 0, 0):                          time.Date(2027, 1, 1, 11, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 1, 11, 30, 0, 0, cet): at(1, 11, 0, 0),
		time.Date(2026, 12, 1, 12, 30, 0, 0, cet): at(2, 11, 0, 0),
		time.Date(2026, 12, 2, 0, 30, 0, 0, time.FixedZone("+14", 14*3600)): at(1, 11, 0, 0), // the local date ahead of UTC's
	} {
		if got := nextTest(from); !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("nextTest(%v) = %v, want %v", from, got, want)
		}
	}
}

func TestDailyTestWaitsSixtySecondsForItsRecord(t *testing.T) {
	u := newUnit(t)
	var late string
	u.onExec = func(nonce string) error { late = nonce; return nil }
	u.startTest(t)
	u.clock.add(wantWait - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("finished early: %q", got)
	}
	u.record(t, opened(t, u.f.st.TestPath, late))
	u.proofs(t, late, 3)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("finished before decoy 3's rule was seen: %q", got)
	}
	u.proofs(t, late, 1, 2)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + late + " (restarted)"}) {
		t.Fatalf("got %q", got)
	}
}

// The probe's attempt on a decoy is proof only during its test; Laurel may deliver it after the test's wait, and a
// record of the service's own uid is then logged, never an alert. Another uid's record on a decoy alerts.
func TestALateProofIsNoAlert(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	u.record(t, proof(u.f.st.Decoys[0], strings.Repeat("ab", 16), serviceUID))
	u.record(t, opening(u.f.st.Decoys[1], strings.Repeat("ab", 16), serviceUID, "yes"))
	if got := u.out.take(); got != nil {
		t.Fatalf("the service's own records: %q", got)
	}
	if !strings.Contains(logs.String(), "decoy: a record of the service's own uid outside its test") {
		t.Fatalf("not logged: %s", logs.String())
	}
	u.record(t, proof(u.f.st.Decoys[0], strings.Repeat("ab", 16), serviceUID+1))
	if got := u.out.take(); !same(got, []string{"decoy 1 touched"}) {
		t.Fatalf("another uid: %q", got)
	}
}

// During a test the probe's proofs are its own and logged as seen, and another record of the service's uid is the
// check's own look, below Info: neither is logged as outside its test (mutation on 562acea: service.go:437, 439).
func TestOwnRecordsDuringATestAreTheChecks(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	var proofs, look string
	u.onExec = func(nonce string) error {
		// the child reads the test path as the service's uid, as on the host
		u.record(t, strings.Replace(opened(t, u.f.st.TestPath, nonce), `"syscall":257,`,
			fmt.Sprintf(`"syscall":257,"success":"yes","uid":%d,`, serviceUID), 1))
		u.proofs(t, nonce)
		proofs = logs.String()
		u.record(t, opening(u.f.st.Decoys[0], strings.Repeat("cd", 16), serviceUID, "yes"))
		look = strings.TrimPrefix(logs.String(), proofs)
		return nil
	}
	u.startTest(t)
	u.clock.add(wantWait)
	u.tick(t)
	if strings.Contains(proofs, "a record of the service's own") || !strings.Contains(proofs, `"msg":"decoy: rule seen"`) {
		t.Errorf("the proofs logged:\n%s", proofs)
	}
	if !strings.Contains(look, `"level":"DEBUG","msg":"decoy: a record of the service's own check"`) ||
		strings.Contains(look, "outside its test") {
		t.Errorf("the check's own look logged:\n%s", look)
	}
	if got := u.out.take(); !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "test passed") }) {
		t.Errorf("the test: %q", got)
	}
}

// A silence limit of 0 never reports a silent file; any other limit does once it has passed (mutation on 562acea:
// service.go:910).
func TestSilenceZeroIsOff(t *testing.T) {
	for _, c := range []struct {
		silence time.Duration
		want    bool
	}{{0, false}, {time.Nanosecond, true}} {
		u := newUnit(t)
		u.s.c.Silence = c.silence
		u.clock.add(time.Second)
		u.tick(t)
		got := u.out.take()
		if sent := slices.Contains(got, "gap in laurel's file "+gapSilent); sent != c.want {
			t.Errorf("silence %v: %q", c.silence, got)
		}
	}
}

func TestDailyTestFails(t *testing.T) {
	for _, c := range []struct {
		name  string
		cause string
		setup func(t *testing.T, u *unit)
	}{
		{"no record", "no record", func(t *testing.T, u *unit) { u.onExec = func(n string) error { u.proofs(t, n); return nil } }},
		{"a record of another nonce", "no record", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.TestPath, strings.Repeat("0", 32)))
				u.proofs(t, n)
				return nil
			}
		}},
		{"the test's path and nonce on another inode", "no record", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, rec(auditKey, u.f.st.TestPath, 99, superDev, n))
				u.proofs(t, n)
				return nil
			}
		}},
		{"the nonce on a real decoy", "no record", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.Decoys[0].Path, n))
				if got := u.out.take(); !same(got, []string{"decoy 1 touched"}) {
					t.Errorf("got %q", got)
				}
				u.proofs(t, n)
				return nil
			}
		}},
		{"no decoy's rule seen", "decoy 1 rule not seen, decoy 2 rule not seen, decoy 3 rule not seen", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error { u.record(t, opened(t, u.f.st.TestPath, n)); return nil }
		}},
		// Only the probe's own refused attempt is proof: another uid on a decoy's inode is a touch, as at any time; a
		// record of the service's uid with another nonce is no alert, as only the probe runs as that uid.
		{"decoy 2's attempt by another uid", "decoy 2 rule not seen", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.TestPath, n))
				u.proofs(t, n, 2)
				u.record(t, proof(u.f.st.Decoys[1], n, serviceUID+1))
				if got := u.out.take(); !same(got, []string{"decoy 2 touched"}) {
					t.Errorf("another uid: %q", got)
				}
				return nil
			}
		}},
		{"decoy 3's attempt with another nonce", "decoy 3 rule not seen", func(t *testing.T, u *unit) {
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.TestPath, n))
				u.proofs(t, n, 3)
				u.record(t, proof(u.f.st.Decoys[2], strings.Repeat("0", 32), serviceUID))
				if got := u.out.take(); got != nil {
					t.Errorf("another nonce: %q", got)
				}
				return nil
			}
		}},
		// The child could open decoy 2: its record of a successful open proves the rule, not the decoy.
		{"a readable decoy", "decoy 2 readable, decoy 2 rule not seen", func(t *testing.T, u *unit) {
			u.readable = []int{2}
			u.onExec = func(n string) error {
				u.record(t, opened(t, u.f.st.TestPath, n))
				u.proofs(t, n, 2)
				u.record(t, opening(u.f.st.Decoys[1], n, serviceUID, "yes"))
				if got := u.out.take(); got != nil {
					t.Errorf("the service's own open: %q", got)
				}
				return nil
			}
		}},
		{"the probe failed", "probe failed", func(_ *testing.T, u *unit) {
			next := u.onExec
			u.onExec = func(n string) error { _ = next(n); return errors.New("exit status 1") }
		}},
		{"a deleted decoy", "decoy 2 changed", func(t *testing.T, u *unit) { remove(t, u.f.st.Decoys[1].Path) }},
		{"the home closed to the service", "decoy 1 unreachable (acl), decoy 2 unreachable (acl), decoy 3 unreachable (acl)",
			func(t *testing.T, u *unit) {
				if os.Geteuid() == 0 {
					t.Skip("root passes any mode")
				}
				home := filepath.Join(u.f.dir, "home")
				if err := os.Chmod(home, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(home, 0o700) }) //nolint:gosec // the test's own directory, opened again for its removal
			}},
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
		// The test decoy's directory, on another subvolume, on a decoy's inode: decoy 1 is that directory here.
		{"the test directory on a decoy's inode", "decoy 1 changed, test directory collides", func(t *testing.T, u *unit) {
			u.s.c.State.Decoys[0].Ino = statDecoy(t, 1, filepath.Dir(u.f.st.TestPath)).Ino
		}},
		{"a decoy of another owner", "decoy 2 changed", func(_ *testing.T, u *unit) { u.s.c.State.Decoys[1].UID++ }},
		// A write, a chmod, a link or an xattr changes the ctime, which no user can set back: so is a change made while
		// no rule was loaded, between the install and the reboot.
		{"a decoy whose ctime moved", "decoy 3 changed", func(_ *testing.T, u *unit) { u.s.c.State.Decoys[2].CtimeNsec++ }},
		{"a decoy whose ctime moved a second", "decoy 2 changed", func(_ *testing.T, u *unit) { u.s.c.State.Decoys[1].CtimeSec++ }},
		{"a gap before the test", "gap: overlong line", func(t *testing.T, u *unit) { u.gap(t, gapOverlong, true) }},
		{"a gap during the test", "gap: skipped generation", func(_ *testing.T, u *unit) {
			next := u.onExec
			u.onExec = func(n string) error { u.gap(t, gapSkipped, true); u.gap(t, gapSkipped, false); return next(n) }
		}},
		{"everything", "decoy 2 changed, probe failed, no record, decoy 1 rule not seen, decoy 2 rule not seen, " +
			"decoy 3 rule not seen, gap: cut line, gap: undecodable line", func(t *testing.T, u *unit) {
			remove(t, u.f.st.Decoys[1].Path)
			u.gap(t, gapCut, true)
			u.onExec = func(string) error { u.gap(t, gapDecode, true); return errors.New("signal: killed") }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			c.setup(t, u)
			u.startTest(t)
			u.clock.add(wantWait)
			u.tick(t)
			if got := u.out.take(); !same(got, []string{"test failed " + u.execs[0] + " " + c.cause + " (restarted)"}) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestAGapIsSentSpacedPerCause(t *testing.T) {
	u := newUnit(t)
	u.gap(t, gapOverlong, true)
	u.gap(t, gapOverlong, false)
	u.gap(t, gapSkipped, true)
	u.clock.add(wantSpacing - time.Second)
	u.gap(t, gapOverlong, false)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("within the spacing: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"gap in laurel's file overlong line 2 more times"}) {
		t.Fatalf("the window's end: %q", got)
	}
	if !same(u.s.gaps, []string{gapOverlong, gapSkipped}) {
		t.Fatalf("the next test's gaps: %q", u.s.gaps)
	}
}

func TestAGapCountsForOneTestOnly(t *testing.T) {
	u := newUnit(t)
	u.gap(t, gapOverlong, true)
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.HasSuffix(got[0], " gap: overlong line (restarted)") {
		t.Fatalf("got %q", got)
	}
	u.clock.add(day)
	u.tick(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + u.execs[1]}) {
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
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})}))
	defer slog.SetDefault(prev)
	f := newFixture(t)
	p := newPhone(t, 500) // the first message is tried again
	clk := &clock{t: at(1, 9, 0, 0)}
	nonces := make(chan string, 4)
	td := statDecoy(t, 0, f.st.TestPath)
	c := Config{State: f.st, Log: f.log, Bin: bin, UID: serviceUID, Now: clk.Now, Poll: 2 * time.Millisecond, Silence: 72 * time.Hour,
		Send: p.sender(t), Exec: func(_ context.Context, _, n string) ([]int, error) { // Laurel writes the child's read and attempts
			nonces <- n
			l, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				return nil, err
			}
			defer l.Close() //nolint:errcheck // checked by the write
			lines := rec(auditKey, f.st.TestPath, td.Ino, superDev, n) + "\n"
			for _, d := range f.st.Decoys {
				lines += proof(d, n, serviceUID) + "\n"
			}
			_, err = l.WriteString(lines)
			return nil, err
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
	expect(startedSays)
	clk.set(at(1, 11, 0, 0))
	var nonce string
	select {
	case nonce = <-nonces:
	case <-time.After(5 * time.Second):
		t.Fatal("no test at 11:00")
	}
	expect("Daily check passed\nCheck " + nonce[:8] + ", first since restart: all watched.")
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	expect(decoySays("Fake key 1 was touched"))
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
	for seen := ""; !strings.Contains(seen, "2") || !strings.Contains(seen, "3"); { // one poll may read both: one message
		select {
		case m := <-p.ch:
			seen += m
		case <-time.After(5 * time.Second):
			t.Fatalf("after the rotation: %q", seen)
		}
	}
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

// A read while "started" is on its way is after the start: Laurel's file is opened before the send.
func TestRunReadsWhatArrivesDuringStarted(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	line := opened(t, f.st.Decoys[0].Path, "cat") + "\n"
	p.mu.Lock()
	p.hook = func(body string) {
		if body != startedSays {
			return
		}
		l, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
		if err == nil {
			_, err = l.WriteString(line)
			_ = l.Close()
		}
		if err != nil {
			t.Error(err)
		}
	}
	p.mu.Unlock()
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: time.Hour, Send: p.sender(t),
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	for _, want := range []string{startedSays, decoySays("Fake key 1 was touched")} {
		select {
		case m := <-p.ch:
			if m != want {
				t.Fatalf("got %q, want %q", m, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q", want)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunWaitsForLaurelsFile(t *testing.T) {
	f := newFixture(t)
	remove(t, f.log)
	p := newPhone(t)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: time.Hour, Send: p.sender(t),
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	next := func() string {
		t.Helper()
		select {
		case m := <-p.ch:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
		}
		return ""
	}
	if m := next(); !strings.HasPrefix(m, "Watch gap: records unread\nSystem records cannot be opened;") { // louder than the start
		t.Fatalf("first %q", m)
	}
	if m := next(); m != startedSays {
		t.Fatalf("then %q", m)
	}
	writeFile(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n", 0o640) // all of it came after the start
	got := next()
	if got != decoySays("Fake key 1 was touched") {
		t.Fatalf("once the file appeared: %q", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunResetsTheSilenceOnEveryByte(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: 400 * time.Millisecond,
		Send: p.sender(t), Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	if m := <-p.ch; m != startedSays {
		t.Fatalf("first %q", m)
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		appendTo(t, f.log, "\n") // one byte
		select {
		case m := <-p.ch:
			t.Fatalf("a byte every 50 ms, yet %q", m)
		default:
		}
	}
	select {
	case m := <-p.ch:
		if !strings.HasPrefix(m, "Watch gap: records unread\nSystem records stopped arriving;") {
			t.Fatalf("after the bytes stopped: %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no silence after the bytes stopped")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A send that failed fails the next test even once the alert went out late; only an accepted test message clears it,
// and a pass whose own send failed is never sent again as a pass.
func TestAFailedSendFailsTheNextTest(t *testing.T) {
	u := newUnit(t)
	take := func(why string, want ...string) {
		t.Helper()
		if got := u.out.take(); !same(got, want) {
			t.Fatalf("%s: %q, want %q", why, got, want)
		}
	}
	u.out.fail = true
	u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	take("the touch at its window's end", "decoy 1 touched")
	u.startTest(t)
	u.tick(t)
	take("the test after a recovered failure", "test failed "+u.execs[0]+" unsent message (restarted)")
	u.clock.set(at(2, 11, 0, 0))
	u.tick(t)
	u.tick(t)
	take("the next test", "test passed "+u.execs[1])
	u.clock.set(at(3, 11, 0, 0))
	u.tick(t)
	u.out.fail = true
	u.tick(t)
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	take("a pass whose send failed")
	u.clock.set(at(4, 11, 0, 0))
	u.tick(t)
	u.tick(t)
	take("the test after it", "test failed "+u.execs[3]+" unsent message")
	u.clock.set(at(5, 11, 0, 0))
	u.tick(t)
	u.tick(t)
	take("then", "test passed "+u.execs[4])
}

// Each watched keeps its own count through failed sends and posts at most once a tick, at its window's end.
func TestFailedAlertsKeepTheirCountsAndPostOnceEachPerTick(t *testing.T) {
	u := newUnit(t)
	u.out.fail = true
	for range 5 {
		u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	}
	for range 3 {
		u.record(t, opened(t, u.f.st.Decoys[1].Path, "cat"))
	}
	u.s.gap(t.Context(), gapCut)
	u.deliver(t)
	if u.out.tries != 3 {
		t.Fatalf("%d tries for three alerts", u.out.tries)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if u.out.tries != 6 {
		t.Fatalf("%d tries after one tick at the windows' end, want one more each", u.out.tries)
	}
	u.out.fail = false
	u.clock.add(wantSpacing - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("retried within the window: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	want := []string{"decoy 1 touched 4 more times", "decoy 2 touched 2 more times", "gap in laurel's file cut line"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("after the outage: %q, want %q", got, want)
	}
}

func TestEveryDecisionIsLoggedWithTheRuleVersion(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	u.s.c.State.Decoys[1].UID++ // decoy 2 of another owner for the first test only
	u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	u.record(t, rec(auditKey, "x", 99, superDev, "cat"))
	u.out.fail = true
	u.s.gap(t.Context(), gapCut)
	u.deliver(t)
	u.out.fail = false
	u.startTest(t)
	u.tick(t)
	u.s.c.State.Decoys[1].UID--
	u.clock.set(at(2, 11, 0, 0))
	u.tick(t)
	u.tick(t)
	want := map[string]bool{"decoy: touched": false, "decoy: a record of the decoy rules names no decoy": false,
		"decoy: gap in laurel's file": false, "decoy: message not sent": false, "decoy: test failed": false,
		"decoy: test passed": false, "decoy: changed": false, "decoy: test started": false}
	sent := map[string]bool{}
	for line := range strings.Lines(logs.String()) {
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		msg, _ := raw["msg"].(string)
		if rule, _ := raw["rule_version"].(string); rule != ruleVersion {
			t.Errorf("%q has rule_version %q", msg, rule)
		}
		if _, ok := want[msg]; ok {
			want[msg] = true
		}
		if restarted, ok := raw["restarted"].(bool); ok && restarted != (msg == "decoy: test failed") { // the first test failed
			t.Errorf("%q has restarted %v", msg, restarted)
		}
		if msg == "decoy: a read of the test decoy outside its test" {
			t.Errorf("the test's own record logged as outside it")
		}
		if msg == "decoy: message sent" {
			text, _ := raw["event"].(string)
			sent[text] = true
		}
	}
	for msg, seen := range want {
		if !seen {
			t.Errorf("no %q line", msg)
		}
	}
	for _, text := range []string{"decoy 1 touched", "decoy record unmatched",
		"gap in laurel's file cut line", "test passed " + u.execs[1]} {
		if !sent[text] {
			t.Errorf("no sent line for %q", text)
		}
	}
}

func TestSilenceIsAGap(t *testing.T) {
	u := newUnit(t)
	u.s.c.Silence = SilenceLimit
	u.clock.add(wantSilence - time.Second)
	u.s.heard()
	u.clock.add(wantSilence - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("a byte came within the limit: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"gap in laurel's file record silent"}) || !same(u.s.gaps, []string{gapSilent}) {
		t.Fatalf("no byte for the limit: %q, gaps %q", got, u.s.gaps)
	}
	u.clock.add(wantSilence - time.Second)
	u.tick(t)
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("the next silence within the spacing: %q", got)
	}
	u.clock.add(wantSpacing - wantSilence) // one silence held back, and one more as the window ends
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"gap in laurel's file record silent", "gap in laurel's file record silent 1 more time"}) {
		t.Fatalf("the window's end: %q", got)
	}
}

func TestProbe(t *testing.T) {
	f := newFixture(t)
	nonce := strings.Repeat("ab", 16)
	if err := Probe(t.Context(), f.state, mine(), nonce, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", nonce[:31], nonce + "a", strings.ToUpper(nonce), nonce[:30] + "-x"} {
		if err := Probe(t.Context(), f.state, mine(), n, io.Discard); err == nil {
			t.Errorf("nonce %q accepted", n)
		}
	}
	if err := Probe(t.Context(), f.state, Owner{UID: os.Getuid() + 1, GID: os.Getgid()}, nonce, io.Discard); err == nil {
		t.Error("a state of another uid read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Probe(ctx, f.state, mine(), nonce, io.Discard); err == nil {
		t.Error("probed after its context ended")
	}
	rename(t, f.st.TestPath, f.st.TestPath+".old")
	if err := os.Symlink(f.st.TestPath+".old", f.st.TestPath); err != nil {
		t.Fatal(err)
	}
	if err := Probe(t.Context(), f.state, mine(), nonce, io.Discard); err == nil || strings.Contains(err.Error(), f.dir) {
		t.Errorf("a test decoy through a link: %v", err)
	}
}

// The child tries to open every decoy, after the test decoy, so each rule's record can prove the rule loaded.
func TestProbeTriesEveryDecoy(t *testing.T) {
	f := newFixture(t)
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Skip("no inotify:", err)
	}
	defer syscall.Close(fd) //nolint:errcheck // test descriptor
	watches := map[int32]int{}
	for _, d := range f.st.Decoys {
		wd, err := syscall.InotifyAddWatch(fd, d.Path, syscall.IN_OPEN)
		if err != nil {
			t.Fatal(err)
		}
		watches[int32(wd)] = d.Number //nolint:gosec // a watch descriptor is a small int
	}
	var report bytes.Buffer
	if err := Probe(t.Context(), f.state, mine(), strings.Repeat("ab", 16), &report); err != nil {
		t.Fatal(err)
	}
	if report.String() != "probed 1 2 3\n" { // the test's own files: it may open them all
		t.Fatalf("report %q", report.String())
	}
	buf := make([]byte, 4096)
	n, err := syscall.Read(fd, buf)
	if err != nil {
		t.Fatalf("no open seen: %v", err)
	}
	opened := map[int]bool{}
	for off := 0; off+syscall.SizeofInotifyEvent <= n; { // struct inotify_event: wd, mask, cookie, len, name
		wd := int32(binary.NativeEndian.Uint32(buf[off:])) //nolint:gosec // the kernel's int32
		opened[watches[wd]] = true
		off += syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[off+12:]))
	}
	if len(opened) != len(f.st.Decoys) || opened[0] {
		t.Fatalf("decoys opened: %v", opened)
	}
}

// An open the decoy's mode refuses with EACCES is not reported; one that succeeds is.
func TestProbeReportsAnOpenThatWasNotRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root passes any mode")
	}
	f := newFixture(t)
	for _, d := range f.st.Decoys[1:] {
		if err := os.Chmod(d.Path, 0); err != nil {
			t.Fatal(err)
		}
	}
	var report bytes.Buffer
	if err := Probe(t.Context(), f.state, mine(), strings.Repeat("ab", 16), &report); err != nil {
		t.Fatal(err)
	}
	if report.String() != "probed 1\n" {
		t.Fatalf("report %q", report.String())
	}
}

// child writes a stand-in for the probe's binary that prints out and exits with status.
func child(t *testing.T, out string, status int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "balistid-decoy")
	writeFile(t, p, fmt.Sprintf("#!/bin/sh\nprintf '%s'\nexit %d\n", out, status), 0o700)
	return p
}

func TestRunProbe(t *testing.T) {
	nonce := strings.Repeat("ab", 16)
	for out, want := range map[string][]int{`probed\n`: nil, `probed 2\n`: {2}, `probed 1 3 5\n`: {1, 3, 5}} {
		got, err := RunProbe(t.Context(), child(t, out, 0), nonce)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", out, got, err)
		}
	}
	yes := child(t, `probed\n`, 0)
	missing := filepath.Join(t.TempDir(), "balistid-decoy")
	for name, c := range map[string]struct{ bin, nonce string }{
		"a failing child":   {child(t, `probed\n`, 1), nonce},
		"no report":         {child(t, ``, 0), nonce},
		"another report":    {child(t, `probed 6\n`, 0), nonce},
		"two lines":         {child(t, `probed\nprobed\n`, 0), nonce},
		"a long report":     {child(t, `probed`+strings.Repeat(" 1", 40)+`\n`, 0), nonce},
		"a missing binary":  {missing, nonce},
		"a relative binary": {"balistid-decoy", nonce},
		"a bad nonce":       {yes, "x"},
	} {
		if _, err := RunProbe(t.Context(), c.bin, c.nonce); err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), missing) {
			t.Errorf("%s: the error names a path: %v", name, err)
		}
	}
}

// captureLogs sends the default logger's records to the returned buffer, as JSON, for the rest of the test.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	logs := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(logs, nil)}))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return logs
}

func TestATestDecoyReadOutsideItsTestIsLogged(t *testing.T) {
	logs := captureLogs(t)
	u := newUnit(t)
	u.record(t, opened(t, u.f.st.TestPath, "cat"))
	if got := u.out.take(); got != nil || !strings.Contains(logs.String(), `"msg":"decoy: a read of the test decoy outside its test"`) {
		t.Fatalf("sent %q, logs %s", got, logs.String())
	}
}

func TestATestsFailedStepsAreLogged(t *testing.T) {
	logs := captureLogs(t)
	u := newUnit(t)
	u.s.c.State.Decoys[0].Ino = statDecoy(t, 1, filepath.Dir(u.f.st.TestPath)).Ino
	u.onExec = func(string) error { return errors.New("exit status 1") }
	u.startTest(t)
	for _, msg := range []string{"decoy: test started", "decoy: test directory collides", "decoy: probe failed"} {
		if !strings.Contains(logs.String(), `"msg":"`+msg+`"`) {
			t.Errorf("no %q line: %s", msg, logs.String())
		}
	}
}

// records is each JSON log record of logs whose msg is msg, without its time.
func records(t *testing.T, logs *syncBuffer, msg string) []map[string]any {
	t.Helper()
	var got []map[string]any
	for line := range strings.Lines(logs.String()) {
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if raw["msg"] == msg {
			delete(raw, "time")
			got = append(got, raw)
		}
	}
	return got
}

// ownOpened is the probe's child's read of the test decoy as Laurel writes it: by the service's uid, succeeded.
func ownOpened(t *testing.T, p, nonce string) string {
	t.Helper()
	return strings.Replace(opened(t, p, nonce), `"syscall":257,`, fmt.Sprintf(`"syscall":257,"success":"yes","uid":%d,`, serviceUID), 1)
}

// During a test the service's own records are its proof, each decoy's rule logged as seen once, and neither the
// child's read of the test decoy nor its refused attempts are logged as records outside the test.
func TestATestsOwnRecordsAreProofNotStrays(t *testing.T) {
	logs := captureLogs(t)
	u := newUnit(t)
	u.onExec = func(nonce string) error {
		u.record(t, ownOpened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce)
		return nil
	}
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + u.execs[0] + " (restarted)"}) {
		t.Fatalf("got %q", got)
	}
	var want []map[string]any
	for _, d := range u.f.st.Decoys {
		want = append(want, map[string]any{"level": "INFO", "msg": "decoy: rule seen", "rule_version": ruleVersion, "decoy": float64(d.Number)})
	}
	if got := records(t, logs, "decoy: rule seen"); !reflect.DeepEqual(got, want) {
		t.Errorf("rule seen %v, want %v", got, want)
	}
	if got := records(t, logs, "decoy: a record of the service's own uid outside its test"); got != nil {
		t.Errorf("the test's own records logged as outside it: %v", got)
	}
}

// A test ends when its record and every decoy's proof came, in either order, not before.
func TestATestWaitsForItsRecordAfterTheProofs(t *testing.T) {
	u := newUnit(t)
	var nonce string
	u.onExec = func(n string) error { nonce = n; u.proofs(t, n); return nil }
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("finished before its record: %q", got)
	}
	u.record(t, opened(t, u.f.st.TestPath, nonce))
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + nonce + " (restarted)"}) {
		t.Fatalf("got %q", got)
	}
}

// A decoy the child could open fails the test and is logged with its number.
func TestADecoyReadableByTheServiceIsLogged(t *testing.T) {
	logs := captureLogs(t)
	u := newUnit(t)
	u.readable = []int{2}
	u.startTest(t)
	want := []map[string]any{{"level": "WARN", "msg": "decoy: readable by the service", "rule_version": ruleVersion, "decoy": float64(2)}}
	if got := records(t, logs, "decoy: readable by the service"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// openFDs counts this process's descriptors open on path.
func openFDs(t *testing.T, path string) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fd := range fds {
		if l, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && l == path {
			n++
		}
	}
	return n
}

// Run stops at once when its context ends, whatever its poll interval, and closes Laurel's file; a context that
// ended before it began stops it too, without an error.
func TestRunStopsWithItsContextAndClosesLaurelsFile(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: time.Hour, Silence: time.Hour, Send: p.sender(t),
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	if m := <-p.ch; m != startedSays {
		t.Fatalf("first %q", m)
	}
	time.Sleep(50 * time.Millisecond) // into the wait for the next poll
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run waited for its next poll")
	}
	if n := openFDs(t, f.log); n != 0 {
		t.Fatalf("Laurel's file still open %d times", n)
	}
	if err := Run(ctx, c); err != nil {
		t.Fatalf("a context ended before Run: %v", err)
	}
}

func TestRunSendsTheFollowersGaps(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: time.Hour, Send: p.sender(t),
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	for _, want := range []string{startedSays,
		"Watch gap: records unread\nA record was too long; anything then may be unseen.\nIf it repeats, see: journalctl -u balistid-decoy -n 50"} {
		select {
		case m := <-p.ch:
			if m != want {
				t.Fatalf("got %q, want %q", m, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q", want)
		}
		if want == startedSays {
			appendTo(t, f.log, string(marker)+strings.Repeat("x", maxLine)+"\n")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A file in Laurel's place that the service cannot follow stops it with the cause: systemd starts it again.
func TestRunStopsOnAFileItCannotFollow(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: time.Hour, Send: p.sender(t),
		Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), c) }()
	if m := <-p.ch; m != startedSays {
		t.Fatalf("first %q", m)
	}
	rename(t, f.log, f.log+".1")
	if err := os.Symlink(f.log+".1", f.log); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, syscall.ELOOP) {
			t.Fatalf("stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on past a symlink in Laurel's place")
	}
}

// Live, a decoy's read, the start, a gap and the daily test speak without "shadow"; persistence (ADR 0097) keeps it
// until its own week ends (ADR 0094 point 1, amended 2026-12-08).
func TestDecoysLivePersistenceInShadow(t *testing.T) {
	u := newUnit(t)
	u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	u.s.persisted(t.Context(), map[string]any{}, "rc")
	u.deliver(t)
	got := u.out.take()
	if len(got) != 2 || got[0] != "decoy 1 touched" || !strings.HasPrefix(got[1], "shadow: persistence rc") {
		t.Fatalf("got %q", got)
	}
}

// A gap the phone hears of reaches the cursor at once, though no record comes: an abrupt stop then leaves it for the next
// daily test to name (Codex MED 8 on 5b20ceb).
func TestAGapReachesTheCursorWithoutRecords(t *testing.T) {
	f := newFixture(t)
	p := newPhone(t)
	dir := t.TempDir()
	c := Config{State: f.st, Log: f.log, Bin: bin, Now: time.Now, Poll: 2 * time.Millisecond, Silence: 300 * time.Millisecond, Send: p.sender(t),
		Cursor: dir, Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c) }()
	var gaps []string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && len(gaps) == 0; time.Sleep(10 * time.Millisecond) {
		if cur, err := loadCursor(dir); err == nil && cur != nil {
			gaps = cur.Gaps
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(gaps) == 0 {
		t.Fatal("the gap never reached the cursor")
	}
}

// A cursor save that fails leaves the gap unsaved, so the loop tries again until a cursor holds it (Codex on #387, H1).
func TestAGapStaysUnsavedUntilACursorHoldsIt(t *testing.T) {
	u := newUnit(t)
	dir := t.TempDir()
	u.s.c.Cursor = dir
	must(t, os.Chmod(dir, 0o500))                  //nolint:gosec // a directory the service cannot write
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // back, for the test's cleanup
	u.s.gap(t.Context(), gapSilent)
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	if !u.s.gapUnsaved || !u.s.saveFailed {
		t.Fatal("a failed save took the gap for saved")
	}
	must(t, os.Chmod(dir, 0o700)) //nolint:gosec // writable again
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	c, err := loadCursor(dir)
	if err != nil || c == nil || len(c.Gaps) == 0 || u.s.gapUnsaved || u.s.saveFailed {
		t.Fatalf("after a save that worked: %+v, %v, unsaved %v", c, err, u.s.gapUnsaved)
	}
}

// An unsaved gap is written at once, and after a failed save again once a cursorEvery has passed.
func TestAnUnsavedGapIsDueAtOnceThenEveryCursorPeriod(t *testing.T) {
	u := newUnit(t)
	for label, c := range map[string]struct {
		unsaved, failed bool
		since           time.Duration
		want            bool
	}{
		"nothing unsaved":             {false, false, time.Hour, false},
		"a new gap":                   {true, false, 0, true},
		"a failed save, just now":     {true, true, cursorEvery - time.Nanosecond, false},
		"a failed save, a period ago": {true, true, cursorEvery, true},
		"a failed save, long ago":     {true, true, time.Hour, true},
	} {
		u.s.gapUnsaved, u.s.saveFailed, u.s.saved = c.unsaved, c.failed, u.clock.Now().Add(-c.since)
		if got := u.s.gapDue(); got != c.want {
			t.Errorf("%s: due %v", label, got)
		}
	}
}

// A new gap gets a save at once even after an earlier save failed: the retry period is for the same evidence, not for
// new evidence (Codex on a3dceda, MED).
func TestANewGapIsDueAtOnceAfterAnEarlierFailure(t *testing.T) {
	u := newUnit(t)
	u.s.gapUnsaved, u.s.saveFailed, u.s.saved = false, true, u.clock.Now()
	u.s.gap(t.Context(), gapSilent)
	if !u.s.gapDue() {
		t.Fatal("a new gap waits for the retry period of an older failure")
	}
}

// Over the sensor no exec is recorded, so a quiet Laurel file is no gap: Silence 0 never sounds (ADR 0104).
func TestNoSilenceOverTheSensor(t *testing.T) {
	u := newUnit(t)
	u.s.c.Silence = 0
	u.clock.add(24 * time.Hour)
	u.tick(t)
	if got := u.out.take(); got != nil || len(u.s.gaps) != 0 {
		t.Fatalf("a day of quiet over the sensor: %q, gaps %q", got, u.s.gaps)
	}
}

// The check's identity look at each decoy opens it by O_PATH, which the decoy's rule records under the service's uid:
// during the check that is the check's own, not a record outside it (Product's gate on c77ace2, 5 such lines a check).
func TestTheChecksIdentityLookIsNoStray(t *testing.T) {
	logs := captureLogs(t)
	u := newUnit(t)
	u.onExec = func(nonce string) error {
		for _, d := range u.f.st.Decoys {
			u.record(t, ownOpened(t, d.Path, "balistid-decoy"))
		}
		u.record(t, ownOpened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce)
		return nil
	}
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + u.execs[0] + " (restarted)"}) {
		t.Fatalf("got %q", got)
	}
	if got := records(t, logs, "decoy: a record of the service's own uid outside its test"); got != nil {
		t.Errorf("the check's own look logged as outside it: %v", got)
	}
}
