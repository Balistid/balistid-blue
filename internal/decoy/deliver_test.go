package decoy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// stuck is a phone whose quiet messages never get through: ntfy answers none of them until the send is stopped. A
// loud one arrives at once.
type stuck struct {
	tried, loud chan Message
}

func (s stuck) Send(ctx context.Context, m Message) error {
	if m.Priority == PriorityHigh {
		s.loud <- m
		return nil
	}
	s.tried <- m
	<-ctx.Done()
	return ctx.Err()
}

func runWith(t *testing.T, f *fixture, clk *clock, send Sender, dir string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{State: f.st, Log: f.log, Bin: bin, UID: serviceUID, Now: clk.Now, Poll: 2 * time.Millisecond,
			Silence: 72 * time.Hour, Send: send, Cursor: dir,
			Exec: func(context.Context, string, string) ([]int, error) { return nil, nil }})
	}()
	return func() {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not stop")
		}
	}
}

func recv(t *testing.T, ch chan Message, why string) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatalf("nothing: %s", why)
	}
	return Message{}
}

// However long ntfy takes over a quiet message, a read of a decoy or of the key goes out: the reader reads on and the
// loud message takes the quiet one's place, which waits again (Codex on #374 H1, #378 H1: 63 to 72 s behind a burst).
func TestAStuckMessageDelaysNoAlert(t *testing.T) {
	f := newFixture(t)
	s := stuck{make(chan Message, 64), make(chan Message, 64)}
	stop := runWith(t, f, &clock{t: at(3, 9, 0, 0)}, s, "")
	defer stop()
	if m := recv(t, s.tried, "the start"); m.Event != "started, no cursor" {
		t.Fatalf("first %q", m.Event)
	}
	for i := range 8 { // a burst of writes whose messages queue behind it
		appendTo(t, f.log, persistRec("rc", fmt.Sprintf("/usr/bin/w%d", i), "")+"\n")
	}
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n")
	if m := recv(t, s.loud, "the decoy behind the burst"); m.Event != "decoy 1 touched" {
		t.Fatalf("loud %q", m.Event)
	}
	appendTo(t, f.log, persistRec("key-read", "/usr/bin/cat", "/usr/bin/bash")+"\n")
	if m := recv(t, s.loud, "the key behind the burst"); m.Event != "shadow: persistence key-read by /usr/bin/cat (from /usr/bin/bash)" {
		t.Fatalf("loud %q", m.Event)
	}
	if m := recv(t, s.tried, "the stopped message again"); m.Event != "started, no cursor" {
		t.Fatalf("after the alerts %q", m.Event)
	}
}

// A dialog open over a decoy, which any process can ask for, does not make a program's read of it a silent count; nor
// does a program's window hide the dialog's.
func TestADialogFirstDoesNotSilenceAProgram(t *testing.T) {
	u := newUnit(t)
	one := u.f.st.Decoys[0].Path
	for range 5 {
		u.record(t, byExe(opened(t, one, "x"), "/usr/lib/xdg-desktop-portal-gtk"))
	}
	u.out.take()
	u.record(t, byExe(opened(t, one, "x"), "/tmp/x"))
	if got := u.out.take(); !same(got, []string{"decoy 1 touched"}) || u.out.last.Priority != PriorityHigh {
		t.Fatalf("got %q at %d", got, u.out.last.Priority)
	}
}

// Reads of the key by SSH's own programs, however many parents start them, use up no name of the window that another
// program's read of the key opens: that one rings.
func TestSSHsOwnReadsDoNotSilenceAnothersRead(t *testing.T) {
	u := newUnit(t)
	for i := range 10 {
		u.record(t, persistRec("key-read", "/usr/bin/ssh", fmt.Sprintf("/tmp/p%d", i)))
	}
	if got := u.out.take(); len(got) != 1+wantMaxNamed || slices.Max(u.out.prios) != PriorityDefault || slices.Min(u.out.prios) != PriorityDefault {
		t.Fatalf("ssh: %q at %v", got, u.out.prios)
	}
	u.record(t, persistRec("rc", "/usr/bin/ssh", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/ssh (from ?)"}) {
		t.Fatalf("ssh writing a startup file: %q", got)
	}
	w := newUnit(t) // an agent that runs on after its package was upgraded
	w.record(t, persistRec("key-read", "/usr/bin/ssh-agent (deleted)", ""))
	if w.out.last.Priority != PriorityDefault || !strings.HasPrefix(w.out.last.Text, "Trial alert. By ssh-agent.\n") {
		t.Fatalf("an upgraded ssh-agent: %+v", w.out.last)
	}
	u.record(t, persistRec("key-read", "/usr/bin/cat", "/usr/bin/bash"))
	if got := u.out.take(); len(got) != 1 || u.out.last.Priority != PriorityHigh {
		t.Fatalf("cat after ssh: %q at %d", got, u.out.last.Priority)
	}
	for _, exe := range []string{"/tmp/ssh", "/home/u/usr/bin/ssh", "/usr/bin/ssh2", "/usr/bin/ssh (deleted)x", "ssh", ""} {
		v := newUnit(t) // only the packaged path is SSH's
		v.record(t, persistRec("key-read", exe, ""))
		if v.out.last.Priority != PriorityHigh {
			t.Errorf("%q reads the key at %d", exe, v.out.last.Priority)
		}
	}
}

// One walk over the decoys that still waits is one message naming each; another program's read stays its own.
func TestAWalkIsOneMessage(t *testing.T) {
	u := newUnit(t)
	read := func(i int, exe string, pid int) {
		r := byExe(opened(t, u.f.st.Decoys[i].Path, "x"), exe)
		if pid > 0 {
			r = strings.Replace(r, `"exe":`, fmt.Sprintf(`"pid":%d,"exe":`, pid), 1)
		}
		u.s.record(t.Context(), []byte(r))
	}
	read(0, "/usr/bin/rg", 7)
	read(1, "/usr/bin/rg", 7)
	read(2, "/tmp/x", 7)
	u.deliver(t)
	if got := u.out.take(); !same(got, []string{"decoy 1 touched, decoy 2 touched", "decoy 3 touched"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(2 * wantSpacing)
	read(1, "/usr/bin/rg", 9)
	read(0, "/usr/bin/rg", 9)
	u.deliver(t)
	if got := u.out.last.Text; !strings.HasPrefix(got, "By rg.") || u.out.last.Title != "Fake keys 1 and 2 were touched" {
		t.Fatalf("a walk reads %s", got)
	}
	u.out.take()
	for why, pid := range map[string]int{"another process": 8, "no process": 0} {
		u.clock.add(2 * wantSpacing)
		read(0, "/usr/lib/xdg-desktop-portal-gtk", min(pid, 7))
		read(1, "/usr/lib/xdg-desktop-portal-gtk", pid)
		u.deliver(t)
		if got := u.out.take(); len(got) != 2 {
			t.Fatalf("%s: %q", why, got)
		}
	}
	u.out.fail = true // a walk not sent is owed by each decoy's own window
	u.clock.add(2 * wantSpacing)
	read(0, "/usr/bin/rg", 7)
	read(1, "/usr/bin/rg", 7)
	u.deliver(t)
	if a, b := u.s.decoys[0], u.s.decoys[1]; a.suppressed != 1 || b.suppressed != 1 || a.unsent == nil || b.unsent == nil {
		t.Fatalf("owed %+v, %+v", a, b)
	}
}

// Repeats of one program while its message waits are counted, not tried again (Codex on #378, MED 2).
func TestRepeatsOfAWaitingNameAreOneTry(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/vim", ""))
	u.out.take()
	u.out.fail = true
	before := u.out.tries
	for range 20 {
		u.s.record(t.Context(), []byte(persistRec("rc", "/tmp/a", "")))
	}
	u.deliver(t)
	if n := u.out.tries - before; n != 1 {
		t.Fatalf("%d tries for one program", n)
	}
	u.out.fail = false
	u.record(t, persistRec("rc", "/tmp/b", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/b (from ?)"}) {
		t.Fatalf("the next program: %q", got)
	}
}

// A second program's read of the key whose message fails inside the first's window is named, loud, at the window's
// end; one that fails behind it may be named by its program's next read.
func TestALoudReadNotSentStaysLoud(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("key-read", "/tmp/a", ""))
	u.out.take()
	u.out.fail = true
	u.record(t, persistRec("key-read", "/tmp/b", ""))
	u.record(t, persistRec("key-read", "/tmp/c", ""))
	u.out.fail = false
	u.record(t, persistRec("key-read", "/tmp/c", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence key-read by /tmp/c (from ?)"}) {
		t.Fatalf("the third program's next read: %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence key-read by /tmp/b (from ?) 1 more time"}) ||
		u.out.last.Priority != PriorityHigh {
		t.Fatalf("the window's end: %q at %d", got, u.out.last.Priority)
	}
}

// A late failure of a closed window's message is owed by the window open now and forgets none of its names.
func TestALateFailureIsOwedByTheOpenWindow(t *testing.T) {
	d := &watched{opened: 1}
	first, second := d.owedBy(1, &said{exe: "/1"}, true), d.owedBy(2, &said{exe: "/2"}, true)
	kept := []string{"x", said{exe: "/3"}.pair()}
	d.opened, d.named = 2, slices.Clone(kept)
	first(false)
	second(false)
	if d.suppressed != 3 || d.unsent == nil || d.unsent.exe != "/1" || !slices.Equal(d.named, kept) {
		t.Fatalf("owed %+v", d)
	}
	d.owedBy(1, nil, false)(false)
	if d.suppressed != 4 || !slices.Equal(d.named, kept) {
		t.Fatalf("a count not sent: %+v", d)
	}
	d.suppressed = 3
	third := d.owedBy(4, &said{exe: "/3"}, false)
	third(true)
	if d.suppressed != 3 || !slices.Equal(d.named, kept) {
		t.Fatalf("a sent message is owed: %+v", d)
	}
	third(false)
	if d.suppressed != 7 || !slices.Equal(d.named, []string{"x"}) || d.unsent.exe != "/1" {
		t.Fatalf("owed %+v", d)
	}
}

// Only an occurrence that waits, of the same walk, takes another decoy in.
func TestJoins(t *testing.T) {
	walk := outgoing{about: said{kind: kindDecoy, decoys: []int{1}, exe: "/e", comm: "c", parent: "/p", process: "7"}}
	reader := outgoing{about: said{kind: kindReader, decoys: []int{1}, exe: "/r", process: "7"}}
	next := func(m *outgoing) { m.about.decoys = []int{2} }
	with := func(m outgoing, f func(*outgoing)) *outgoing { f(&m); return &m }
	if !walk.joins(with(walk, next)) || !reader.joins(with(reader, next)) {
		t.Fatal("one walk is two messages")
	}
	for name, o := range map[string]*outgoing{
		"another program": with(walk, func(m *outgoing) { m.about.exe = "/x" }),
		"another process": with(walk, func(m *outgoing) { m.about.process = "8" }),
		"another parent":  with(walk, func(m *outgoing) { m.about.parent = "/x" }),
		"a count":         with(walk, func(m *outgoing) { m.count = true }),
		"with repeats":    with(walk, func(m *outgoing) { m.n = 1 }),
		"the same decoy":  with(walk, func(*outgoing) {}),
		"the service's":   with(walk, func(m *outgoing) { m.event = "started" }),
		"a reader":        &reader,
	} {
		if name != "the same decoy" {
			next(o)
		}
		if walk.joins(o) || o.joins(&walk) {
			t.Errorf("%s joined", name)
		}
	}
	if nobody := with(walk, func(m *outgoing) { m.about.process = "" }); nobody.joins(with(*nobody, next)) {
		t.Error("two records without a process joined")
	}
	key := outgoing{about: said{kind: kindKeyRead, exe: "/e", process: "7"}}
	if key.joins(with(key, next)) {
		t.Error("two key reads joined")
	}
}

// The loudest message leaves first, the oldest of its priority; one stopped for a louder one is the next of its own.
func TestTheLoudestThenTheOldestLeaves(t *testing.T) {
	u := newUnit(t)
	ctx := t.Context()
	for _, m := range []struct {
		event string
		p     Priority
	}{{"low 1", 2}, {"default 1", 3}, {"high 1", 4}, {"low 2", 2}, {"default 2", 3}, {"high 2", 4}} {
		u.s.say(m.event, "t", "", m.p)
	}
	u.deliver(t)
	if got := u.out.take(); !same(got, []string{"high 1", "high 2", "default 1", "default 2", "low 1", "low 2"}) {
		t.Fatalf("order %q", got)
	}
	s := stuck{make(chan Message, 8), make(chan Message, 8)}
	u.s.c.Send = s
	u.s.say("low 3", "t", "", PriorityLow)
	u.s.say("low 4", "t", "", PriorityLow)
	u.s.pump(ctx)
	recv(t, s.tried, "low 3")
	u.s.pump(ctx) // nothing louder waits: it stays under way
	if u.s.flight.preempted || len(u.s.waiting()) != 2 || u.s.waiting()[0].event != "low 3" {
		t.Fatalf("stopped for an equal: %+v", u.s.flight)
	}
	u.s.say("high 3", "t", "", PriorityHigh)
	u.s.pump(ctx)
	u.s.landed(ctx, <-u.s.sent)
	if u.s.fails != 0 || u.s.flight != nil || len(u.s.queue) != 3 || u.s.queue[0].event != "low 3" {
		t.Fatalf("the stopped message: %d fails, %d waiting", u.s.fails, len(u.s.queue))
	}
	u.s.pump(ctx)
	if m := recv(t, s.loud, "high 3"); m.Event != "high 3" {
		t.Fatalf("loud %q", m.Event)
	}
}

// Each window's count says what it counts, in the window's own words.
func TestAWindowsCountSaysWhatItCounts(t *testing.T) {
	u := newUnit(t)
	one := u.f.st.Decoys[0].Path
	for range 2 {
		u.record(t, byExe(opened(t, one, "x"), "/usr/bin/nautilus"))
		u.record(t, persistRec("key-read", "/usr/bin/ssh", ""))
		u.record(t, persistRec("key-read", "/tmp/x", ""))
		u.record(t, persistRec("unit", "/tmp/x", ""))
		u.record(t, `{"ID":"1.2:3","CONFIG_CHANGE":[{"op":"remove_rule","key":"`+PersistPrefix+`rc"}]}`)
		u.record(t, rec(auditKey, "x", 99, superDev, "cat"))
		u.s.gap(t.Context(), gapDecode)
		u.deliver(t)
	}
	u.clock.add(wantSpacing)
	u.s.flush(u.clock.Now())
	got := map[string]bool{}
	for _, m := range u.s.queue {
		got[m.message().Title+" | "+m.message().Text] = true
	}
	const more = " | 1 more time in the last 10 minutes."
	for _, want := range []string{"The file manager showed fake key 1" + more, "SSH used your key" + more, "Your SSH key was read" + more,
		"Background service changed" + more, "Stopped watching: shell startup file" + more, "Fake keys' folder was touched" + more,
		"Watch gap: records unread | A record could not be decoded: 1 more time in the last 10 minutes."} {
		if !got[want] {
			t.Errorf("no %q in %v", want, got)
		}
	}
	if len(got) != 7 {
		t.Errorf("%d counts", len(got))
	}
}

// What an older cursor owes comes back in the gap's own words, or as an event without a name, as loud as it was.
func TestAnUnknownLabelIsOwedInWords(t *testing.T) {
	u := newUnit(t)
	u.s.owe(&cursor{Held: map[string]int{gapLabel + gapCut: 2, "file dialog read": 3, gapLabel + "x": 1},
		Unsent: []string{gapLabel + gapCut, gapLabel + "x"}})
	u.s.flush(u.clock.Now())
	got := map[string]Priority{}
	for _, m := range u.s.queue {
		got[m.message().Title+" | "+m.message().Text] = m.prio
	}
	for want, p := range map[string]Priority{
		"Watch gap: records unread | A record was cut off: 2 times before the restart, sent only now.": 3,
		"Unnamed event from before restart | 1 time before the restart, sent only now.":                3,
		"Unnamed event from before restart | 3 more times since the last message.":                     2,
	} {
		if got[want] != p {
			t.Errorf("%q at %d in %v", want, got[want], got)
		}
	}
	dir := t.TempDir()
	u.s.c.Cursor = dir
	loud := []string{gapLabel + gapCut, gapLabel + "x"}
	kept := func(why string) {
		t.Helper()
		u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
		c := cursorNow(t, dir)
		slices.Sort(c.Unsent)
		if !slices.Equal(c.Unsent, loud) || c.Held["file dialog read"] != 3 || c.Held[gapLabel+gapCut] != 2 {
			t.Errorf("%s: kept %+v", why, c)
		}
	}
	kept("waiting")
	u.out.fail = true // not sent again: still as loud
	u.deliver(t)
	kept("not sent")
	for _, w := range u.s.gapWins {
		if w.owedLoud != (w.label != "file dialog read") {
			t.Errorf("a count not sent changed its loudness: %+v", w)
		}
	}
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	for _, w := range u.s.gapWins {
		if w.owedLoud || w.suppressed != 0 {
			t.Errorf("sent and still owed: %+v", w)
		}
	}
}

// The cursor counts a window's held reads and its waiting message together, and a waiting message of the service
// itself as a failed send.
func TestTheCursorCountsWhatWaits(t *testing.T) {
	u := newUnit(t)
	dir := t.TempDir()
	u.s.c.Cursor = dir
	ctx := t.Context()
	for range 3 {
		u.s.record(ctx, []byte(opened(t, u.f.st.Decoys[0].Path, "cat")))
	}
	u.s.keep(ctx, nil, &cursor{SchemaVersion: cursorSchema})
	if c := cursorNow(t, dir); c.Held["decoy 1 touched"] != 3 || !slices.Equal(c.Unsent, []string{"decoy 1 touched"}) || c.Failed {
		t.Fatalf("kept %+v", c)
	}
	v := newUnit(t) // not sent: no longer waiting, still owed as loud
	v.s.c.Cursor = dir
	v.out.fail = true
	v.record(t, opened(t, v.f.st.Decoys[1].Path, "cat"))
	v.s.keep(ctx, nil, &cursor{SchemaVersion: cursorSchema})
	if c := cursorNow(t, dir); c.Held["decoy 2 touched"] != 1 || !slices.Equal(c.Unsent, []string{"decoy 2 touched"}) || !c.Failed {
		t.Fatalf("kept %+v", c)
	}
	w := newUnit(t) // one read of the key not sent, another's message waiting: one label, named once
	w.s.c.Cursor = dir
	w.out.fail = true
	w.record(t, persistRec("key-read", "/tmp/a", ""))
	w.s.record(ctx, []byte(persistRec("key-read", "/tmp/b", "")))
	w.s.keep(ctx, nil, &cursor{SchemaVersion: cursorSchema})
	if c := cursorNow(t, dir); c.Held["persistence key-read"] != 2 || !slices.Equal(c.Unsent, []string{"persistence key-read"}) {
		t.Fatalf("kept %+v", c)
	}
	u.s.say("started", startedTitle, startedText, PriorityLow)
	u.s.keep(ctx, nil, &cursor{SchemaVersion: cursorSchema})
	if c := cursorNow(t, dir); c.Failed {
		t.Fatalf("a waiting start, which the next start tells: %+v", c)
	}
}

// A full queue gives up its quietest, newest message, never an alert, and says so in the journal and the next test.
func TestAFullQueueGivesUpTheQuietest(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	lost := 0
	u.s.say("loud", "t", "", PriorityHigh)
	const most = 64
	for i := range most {
		u.s.say(fmt.Sprintf("quiet %d", i), "t", "", PriorityLow, func(ok bool) {
			if !ok {
				lost = i
			}
		})
	}
	u.s.say("the newest is loud", "t", "", PriorityDefault)
	u.s.pump(t.Context())
	if len(u.s.queue) != most-1 || u.s.flight.event != "loud" || u.s.queue[most-2].event != "the newest is loud" || lost != most-2 || u.s.fails != 2 {
		t.Fatalf("%d waiting behind %q, the oldest lost %d, %d fails", len(u.s.queue), u.s.flight.event, lost, u.s.fails)
	}
	if !strings.Contains(logs.String(), `"msg":"decoy: message not sent"`) || !strings.Contains(logs.String(), "the queue is full") {
		t.Fatalf("not in the journal: %s", logs.String())
	}
}

// deaf takes nothing, loud or not, until its send is stopped.
type deaf chan Message

func (d deaf) Send(ctx context.Context, m Message) error {
	d <- m
	<-ctx.Done()
	return errors.New("stopped")
}

// A service stopped while alerts wait writes them down; the next start sends them as loud as they were, and a quiet
// count as quiet.
func TestAStopLosesNoWaitingAlert(t *testing.T) {
	f := newFixture(t)
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	dir, clk := t.TempDir(), &clock{t: at(3, 9, 0, 0)}
	d := make(deaf, 64)
	stop := runWith(t, f, clk, d, dir)
	recv(t, d, "the start")
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n"+persistRec("rc", "/usr/bin/vim", "")+"\n")
	if m := recv(t, d, "the alert under way"); m.Event != "decoy 1 touched" {
		t.Fatalf("under way %q", m.Event)
	}
	stop()
	c := cursorNow(t, dir)
	for _, want := range []string{`"msg":"decoy: message not sent before the stop","rule_version":"decoy/2","event":"started","priority":2`,
		`"msg":"decoy: message waits again","rule_version":"decoy/2","event":"started"`,
		`"msg":"decoy: message not sent before the stop","rule_version":"decoy/2","event":"decoy 1 touched"`,
		`"msg":"decoy: message not sent before the stop","rule_version":"decoy/2","event":"shadow: persistence rc by /usr/bin/vim (from ?)"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %s in %s", want, logs.String())
		}
	}
	if c.Held["decoy 1 touched"] != 1 || c.Held["persistence rc"] != 1 || !slices.Contains(c.Unsent, "decoy 1 touched") || c.Failed {
		t.Fatalf("kept %+v", c)
	}
	clk.add(time.Hour)
	s := stuck{make(chan Message, 64), make(chan Message, 64)}
	stop = runWith(t, f, clk, s, dir)
	defer stop()
	m := recv(t, s.loud, "the alert after the restart")
	want := "1 time before the restart, sent only now.\nNot you? Stop your agent (Ctrl+C)."
	if m.Event != "decoy 1 touched 1 more time" || m.Title != "Fake key 1 was touched" || m.Text != want {
		t.Fatalf("after the restart %+v", m)
	}
}

// A count that was only held back stays quiet after a restart: its first read was told before.
func TestAHeldCountStaysQuietAfterARestart(t *testing.T) {
	u := newUnit(t)
	u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	u.record(t, opened(t, u.f.st.Decoys[0].Path, "cat"))
	dir := t.TempDir()
	u.s.c.Cursor = dir
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	v := newUnit(t)
	v.s.owe(cursorNow(t, dir))
	v.tick(t)
	if got := v.out.take(); !same(got, []string{"decoy 1 touched 1 more time"}) || v.out.last.Priority != PriorityLow ||
		v.out.last.Title != "Fake key 1 was touched" || v.out.last.Text != "1 more time since the last message." {
		t.Fatalf("got %q, %+v", got, v.out.last)
	}
}

// The journal says who read a decoy and whether the read was told or counted, though not its path.
func TestATouchIsLoggedWithItsReader(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	r := strings.Replace(opened(t, u.f.st.Decoys[0].Path, "x"), `"syscall":257,`,
		`"syscall":257,"success":"no","exe":"/usr/bin/nautilus","comm":"pool-1","pid":7,"ppid":6,"uid":1000,"auid":1000,"SPAWNED_BY":{"exe":"/usr/bin/zsh"},`, 1)
	u.record(t, r)
	u.record(t, r)
	for _, counted := range []string{"false", "true"} {
		want := `"msg":"decoy: touched","rule_version":"decoy/2","decoy":1,"reader":"file manager read","counted":` + counted +
			`,"exe":"/usr/bin/nautilus","comm":"pool-1","parent":"/usr/bin/zsh","refused":true,"ids":{"auid":"1000","pid":"7","ppid":"6","uid":"1000"}`
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %s in %s", want, logs.String())
		}
	}
	if !strings.Contains(logs.String(), `"event":"file manager read decoy 1","priority":3,"waited_ms":0`) {
		t.Errorf("no priority in %s", logs.String())
	}
}

// holder keeps the context of each send and answers as told.
type holder struct {
	ctx chan context.Context
	err chan error
}

func (h holder) Send(ctx context.Context, _ Message) error {
	h.ctx <- ctx
	return <-h.err
}

// What becomes of a message under way: one that arrived is done even when it was stopped, one stopped by a louder
// message or by the service's end waits again, any other failure is owed. Its context ends with it.
func TestLanded(t *testing.T) {
	for label, c := range map[string]struct {
		err                error
		preempted, stopped bool
		waits, fails       int
	}{
		"arrived":                  {nil, false, false, 0, 0},
		"arrived though stopped":   {nil, true, true, 0, 0},
		"stopped for a louder":     {context.Canceled, true, false, 1, 0},
		"stopped with the service": {context.Canceled, false, true, 1, 0},
		"refused":                  {errors.New("x"), false, false, 0, 1},
	} {
		u := newUnit(t)
		h := holder{make(chan context.Context, 1), make(chan error, 1)}
		u.s.c.Send = h
		u.s.say("x", "t", "", PriorityLow)
		u.s.pump(t.Context())
		sctx := <-h.ctx
		u.s.flight.preempted = c.preempted
		ctx, cancel := context.WithCancel(t.Context())
		if c.stopped {
			cancel()
		}
		h.err <- c.err
		u.s.landed(ctx, <-u.s.sent)
		cancel()
		if len(u.s.queue) != c.waits || u.s.fails != c.fails || u.s.flight != nil || sctx.Err() == nil {
			t.Errorf("%s: %d waiting, %d fails, send's context %v", label, len(u.s.queue), u.s.fails, sctx.Err())
		}
	}
}

// Run can end with its context alive, on a file it cannot follow: the message under way is stopped and waits.
func TestStopEndsTheSendUnderWay(t *testing.T) {
	u := newUnit(t)
	d := make(deaf, 1)
	u.s.c.Send = d
	u.s.say("x", "t", "", PriorityLow)
	u.s.pump(t.Context())
	recv(t, d, "x")
	u.s.stop(t.Context())
	if u.s.flight != nil || len(u.s.queue) != 1 || u.s.fails != 0 {
		t.Fatalf("%d waiting, %d fails", len(u.s.queue), u.s.fails)
	}
}

// A window's count says ten minutes only when its window ended within the next ten; another program inside a window
// sounds as it would alone, and the journal says which writes were counted.
func TestAWindowInside(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	for late, want := range map[time.Duration]string{0: "in the last 10 minutes", wantSpacing - 1: "in the last 10 minutes", wantSpacing: "since the last message"} {
		u := newUnit(t)
		for _, exe := range []string{"/tmp/a", "/tmp/a", "/tmp/b"} {
			u.record(t, persistRec("key-read", exe, ""))
		}
		if got := u.out.take(); len(got) != 2 || u.out.last.Priority != PriorityHigh {
			t.Fatalf("%q, the last at %d", got, u.out.last.Priority)
		}
		u.clock.add(wantSpacing + late)
		u.tick(t)
		if got := u.out.last.Text; got != "1 more time "+want+"." {
			t.Errorf("%s late: %s", late, got)
		}
	}
	for _, counted := range []string{`"counted":false,"exe":"/tmp/a"`, `"counted":true,"exe":"/tmp/a"`, `"counted":false,"exe":"/tmp/b"`} {
		if !strings.Contains(logs.String(), counted) {
			t.Errorf("no %s in the journal", counted)
		}
	}
	if strings.Contains(logs.String(), `"counted":true,"exe":"/tmp/b"`) {
		t.Error("a named write logged as counted")
	}
}

// A count opens no window: another program's read after it has its own, loud message, window after window (Codex on
// #379, H2), for a decoy, a labelled reader, the key and a startup file alike.
func TestACountHidesNoLaterRead(t *testing.T) {
	u := newUnit(t)
	one := u.f.st.Decoys[0].Path
	for name, read := range map[string]func(exe string) string{
		"decoy 1 touched":              func(exe string) string { return byExe(opened(t, one, "x"), exe) },
		"shadow: persistence key-read": func(exe string) string { return persistRec("key-read", exe, "") },
		"shadow: persistence rc":       func(exe string) string { return persistRec("rc", exe, "") },
		"decoy record unmatched":       func(exe string) string { return byExe(rec(auditKey, "x", 99, superDev, "x"), exe) },
	} {
		for i := range 3 {
			u.record(t, read(fmt.Sprintf("/tmp/a%d", i)))
			u.record(t, read(fmt.Sprintf("/tmp/a%d", i)))
			first := u.out.last.Priority
			if got := u.out.take(); len(got) != 1 || !strings.HasPrefix(got[0], name) || strings.Contains(got[0], "more") {
				t.Fatalf("%s, window %d: %q", name, i, got)
			}
			u.clock.add(wantSpacing)
			u.tick(t)
			if got := u.out.take(); !same(got, []string{name + " 1 more time"}) || u.out.last.Priority != PriorityLow {
				t.Fatalf("%s, window %d's end: %q at %d, after %d", name, i, got, u.out.last.Priority, first)
			}
			u.clock.add(time.Second)
		}
	}
}

// A count ntfy did not take is tried again after another ten minutes, not at every tick, and a later read meanwhile
// has its own message.
func TestACountNotSentWaitsItsSpacing(t *testing.T) {
	u := newUnit(t)
	read := func() { u.record(t, opened(t, u.f.st.Decoys[0].Path, "x")) }
	read()
	read()
	u.out.take()
	u.clock.add(wantSpacing)
	u.out.fail = true
	before := u.out.tries
	u.tick(t)
	u.clock.add(wantSpacing - 1)
	u.tick(t)
	if n := u.out.tries - before; n != 1 {
		t.Fatalf("%d tries", n)
	}
	u.out.fail = false
	read()
	if got := u.out.take(); !same(got, []string{"decoy 1 touched"}) {
		t.Fatalf("a read meanwhile: %q", got)
	}
	u.clock.add(1)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("inside the new window: %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"decoy 1 touched 1 more time"}) {
		t.Fatalf("both windows' end: %q", got)
	}
}

// A message that fails frees its own program's name and no other: the one before it is not named twice, and the window
// still names maxNamed programs after its first (Codex on #379, H3).
func TestAFailedNameFreesItsOwn(t *testing.T) {
	u := newUnit(t)
	write := func(exe string) { u.record(t, persistRec("rc", exe, "")) }
	write("/tmp/first")
	write("/tmp/a")
	u.out.fail = true
	write("/tmp/b")
	u.out.fail = false
	write("/tmp/first")
	write("/tmp/a")
	write("/tmp/c")
	write("/tmp/d")
	want := []string{"shadow: persistence rc by /tmp/first (from ?)", "shadow: persistence rc by /tmp/a (from ?)",
		"shadow: persistence rc by /tmp/c (from ?)"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A stop sends what waits for Drain more, the loudest first.
func TestAStopSendsWhatWaits(t *testing.T) {
	u := newUnit(t)
	u.s.c.Drain = time.Minute
	u.s.say("quiet", "t", "", PriorityLow)
	u.s.say("loud", "t", "", PriorityHigh)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	u.s.stop(ctx)
	if got := u.out.take(); !same(got, []string{"loud", "quiet"}) || len(u.s.queue) != 0 {
		t.Fatalf("sent %q, %d waiting", got, len(u.s.queue))
	}
	d := make(deaf, 8) // and no longer than that
	u.s.c.Send, u.s.c.Drain = d, 20*time.Millisecond
	u.s.say("x", "t", "", PriorityLow)
	u.s.stop(ctx)
	if len(u.s.queue) != 1 || u.s.flight != nil || u.s.fails != 0 {
		t.Fatalf("%d waiting, %d fails", len(u.s.queue), u.s.fails)
	}
}

// A daily test's result that did not go out before a stop fails the next start's test, whether it still waited, as
// with no network, or ntfy refused it while the stop drained.
func TestAResultNotSentFailsTheNextTest(t *testing.T) {
	for name, drain := range map[string]time.Duration{"waiting": 0, "refused": time.Minute} {
		u := newUnit(t)
		u.s.c.Cursor, u.s.c.Drain, u.out.fail = t.TempDir(), drain, true
		u.s.test = &pending{nonce: "0123456789abcdef", seen: true}
		u.s.finish(t.Context())
		u.s.stop(t.Context())
		u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
		v := newUnit(t)
		v.s.owe(cursorNow(t, u.s.c.Cursor))
		v.startTest(t)
		v.tick(t)
		if got := v.out.take(); len(got) != 1 || !strings.HasPrefix(got[0], "test failed ") || !strings.Contains(got[0], " unsent message") {
			t.Errorf("%s: the next test: %q", name, got)
		}
		if want := "Not working: sending messages.\nSee: journalctl -u balistid-decoy -n 50"; !strings.HasSuffix(v.out.last.Text, want) || v.out.last.Priority != PriorityDefault {
			t.Errorf("%s: %+v", name, v.out.last)
		}
	}
}

// A named retry takes one of the next window's names: ten minutes carry the first and maxNamed more, never five (Codex
// on #379's reply, New 3); once ten minutes passed it takes none.
func TestANamedRetryCountsForTheNextWindow(t *testing.T) {
	for late, want := range map[time.Duration]int{0: 1 + wantMaxNamed, wantSpacing - 1: 1 + wantMaxNamed, wantSpacing: 2 + wantMaxNamed} {
		u := newUnit(t)
		u.out.fail = true
		u.record(t, persistRec("rc", "/tmp/first", ""))
		u.out.fail = false
		u.clock.add(wantSpacing)
		u.tick(t) // the retry, named
		u.clock.add(late)
		for i := range 6 {
			u.record(t, persistRec("rc", fmt.Sprintf("/tmp/w%d", i), ""))
		}
		if got := u.out.take(); len(got) != want || got[0] != "shadow: persistence rc by /tmp/first (from ?)" {
			t.Errorf("%s after the retry: %d messages, want %d: %q", late, len(got), want, got)
		}
	}
}

// A read of a decoy whose earlier read still waits is its own message, behind the count between them.
func TestAWalkNamesADecoyOnce(t *testing.T) {
	u := newUnit(t)
	read := strings.Replace(byExe(opened(t, u.f.st.Decoys[0].Path, "x"), "/usr/bin/rg"), `"exe":`, `"pid":7,"exe":`, 1)
	for range 2 {
		u.s.record(t.Context(), []byte(read))
	}
	u.clock.add(wantSpacing)
	u.s.record(t.Context(), []byte(read))
	u.deliver(t)
	if got := u.out.take(); !same(got, []string{"decoy 1 touched", "decoy 1 touched", "decoy 1 touched 1 more time"}) {
		t.Fatalf("got %q", got)
	}
}

// While one poll reads a long stretch, an alert already read leaves: between its lines a result is taken and the next
// message sent, once a second, and the queue never passes its cap (Codex on #379, M5).
func TestAnAlertLeavesDuringALongPoll(t *testing.T) {
	u := newUnit(t)
	s := stuck{make(chan Message, 8), make(chan Message, 8)}
	u.s.c.Send = s
	ctx := t.Context()
	u.s.say("started", "t", "", PriorityLow)
	u.s.pump(ctx)
	recv(t, s.tried, "the start")
	u.s.record(ctx, []byte(opened(t, u.f.st.Decoys[0].Path, "x")))
	u.s.between(ctx) // within the second: it waits for what one walk still brings
	if u.s.flight.preempted {
		t.Fatal("stopped at once")
	}
	u.clock.add(time.Second)
	u.s.between(ctx)
	if !u.s.flight.preempted {
		t.Fatal("a second later the start is still under way")
	}
	for deadline := time.Now().Add(5 * time.Second); len(s.loud) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the alert waits for the poll's end")
		}
		u.clock.add(time.Second)
		u.s.between(ctx)
	}
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)})) // it catches a lost context
	defer slog.SetDefault(prev)
	for i := range 100 {
		u.s.say(fmt.Sprint(i), "t", "", PriorityLow)
		u.s.between(ctx)
		if len(u.s.queue) > 64 {
			t.Fatalf("%d waiting", len(u.s.queue))
		}
	}
	for u.s.flight != nil && len(u.s.queue) < 64 {
		u.s.say("x", "t", "", PriorityLow)
	}
	if u.s.flight == nil {
		u.s.pump(ctx)
		u.s.say("x", "t", "", PriorityLow)
	}
	u.s.flight.preempted = true // put back over a full queue
	u.s.flight.cancel()
	u.s.landed(ctx, <-u.s.sent)
	if len(u.s.queue) != 64 {
		t.Fatalf("%d waiting after one was put back", len(u.s.queue))
	}
}

// The journal says a message's priority at each step of its way.
func TestEveryStepNamesThePriority(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	u.s.c.Send = make(deaf, 1)
	u.s.say("x", "t", "", PriorityDefault)
	u.s.pump(t.Context())
	u.s.stop(t.Context())
	for _, msg := range []string{"waits again", "not sent before the stop"} {
		if want := `"msg":"decoy: message ` + msg + `","rule_version":"decoy/2","event":"x","priority":3,"waited_ms":0`; !strings.Contains(logs.String(), want) {
			t.Errorf("no %s in %s", want, logs.String())
		}
	}
	if !strings.Contains(logs.String(), `"for_a_louder":false`) {
		t.Errorf("the stop is told as a louder message: %s", logs.String())
	}
}

// Of equally quiet messages a full queue gives up the newest.
func TestAFullQueueKeepsTheOldest(t *testing.T) {
	u := newUnit(t)
	for i := range 65 {
		u.s.say(fmt.Sprint(i), "t", "", PriorityLow)
	}
	u.s.trim(t.Context())
	if n := len(u.s.queue); n != 64 || u.s.queue[0].event != "0" || u.s.queue[63].event != "63" {
		t.Fatalf("%d waiting, from %q to %q", n, u.s.queue[0].event, u.s.queue[n-1].event)
	}
}

// Each named message opens a window of its own number, which a late result is told apart by.
func TestEachNamedMessageOpensAWindow(t *testing.T) {
	u := newUnit(t)
	for range 3 {
		u.record(t, opened(t, u.f.st.Decoys[0].Path, "x"))
		u.record(t, opened(t, u.f.st.Decoys[0].Path, "x"))
		u.clock.add(wantSpacing)
		u.tick(t)
	}
	if n := u.s.decoys[0].opened; n != 3 {
		t.Fatalf("%d windows", n)
	}
}

// A record that names no decoy rings as a read of one, in its own words.
func TestAnUnmatchedRecordRings(t *testing.T) {
	u := newUnit(t)
	u.record(t, byExe(rec(auditKey, "x", 99, superDev, "x"), "/tmp/x"))
	want := "By /tmp/x; which key is unknown.\nNot you? Stop your agent (Ctrl+C)."
	if u.out.last.Text != want || u.out.last.Title != "Fake keys' folder was touched" || u.out.last.Priority != PriorityHigh {
		t.Fatalf("%+v", u.out.last)
	}
}

// A message put back over a full queue does not take it past its cap.
func TestAMessagePutBackKeepsTheCap(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)})) // it catches a lost context
	defer slog.SetDefault(prev)
	u := newUnit(t)
	u.s.c.Send = make(deaf, 1)
	u.s.say("first", "t", "", PriorityLow)
	u.s.pump(t.Context())
	for range 64 {
		u.s.say("x", "t", "", PriorityLow)
	}
	u.s.flight.preempted = true
	u.s.flight.cancel()
	u.s.landed(t.Context(), <-u.s.sent)
	if n := len(u.s.queue); n != 64 || u.s.queue[0].event != "first" || u.s.fails != 1 {
		t.Fatalf("%d waiting, first %q, %d fails", n, u.s.queue[0].event, u.s.fails)
	}
}

// onLog calls f with each record before the next handler has it.
type onLog struct {
	slog.Handler
	f func(slog.Record)
}

func (h onLog) Handle(ctx context.Context, r slog.Record) error {
	h.f(r)
	return h.Handler.Handle(ctx, r)
}

// The service itself lets an alert leave between two lines of one poll: the second line waits here until it has.
func TestRunSendsBetweenTheLinesOfOnePoll(t *testing.T) {
	f, clk := newFixture(t), &clock{t: at(3, 9, 0, 0)}
	alert, started, late := make(chan struct{}), make(chan struct{}), make(chan struct{})
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{onLog{slog.NewTextHandler(io.Discard, nil), func(r slog.Record) {
		n, event := int64(0), ""
		r.Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "decoy":
				n = a.Value.Int64()
			case "event":
				event = a.Value.String()
			}
			return true
		})
		switch {
		case r.Message == "decoy: message sent" && event == "started, no cursor":
			close(started)
		case r.Message == "decoy: touched" && n == 1:
			clk.add(time.Second)
		case r.Message == "decoy: touched" && n == 2:
			select {
			case <-alert:
			case <-time.After(5 * time.Second):
				close(late)
			}
		}
	}}}))
	defer slog.SetDefault(prev)
	stop := runWith(t, f, clk, sendFunc(func(m Message) {
		if m.Event == "decoy 1 touched" {
			close(alert)
		}
	}), "")
	defer stop()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no start")
	}
	appendTo(t, f.log, opened(t, f.st.Decoys[0].Path, "cat")+"\n"+opened(t, f.st.Decoys[1].Path, "vim")+"\n")
	select {
	case <-alert:
	case <-late:
		t.Fatal("the alert waited for the poll's end")
	case <-time.After(10 * time.Second):
		t.Fatal("no alert")
	}
	select {
	case <-late:
		t.Fatal("the alert waited for the poll's end")
	default:
	}
}

type sendFunc func(Message)

func (f sendFunc) Send(_ context.Context, m Message) error { f(m); return nil }

// What a window of SSH's own programs still owes speaks of them and sounds as they do.
func TestWhatSSHsOwnWindowOwesSounds(t *testing.T) {
	u := newUnit(t)
	label := persistLabel + "key-read-ssh"
	u.s.owe(&cursor{Held: map[string]int{label: 2}, Unsent: []string{label}})
	u.clock.add(wantSpacing)
	u.tick(t)
	want := said{kind: kindKeyRead, tool: true}.count(2, false, true)
	if got := u.out.last; got.Text != want || got.Priority != PriorityDefault || strings.Contains(want, "zastav agenty") {
		t.Fatalf("%+v, want %q", got, want)
	}
}

// A count that was not sent stays quiet when it is tried again: each read in it was told once.
func TestAFailedCountStaysQuiet(t *testing.T) {
	u := newUnit(t)
	for range 2 {
		u.record(t, opened(t, u.f.st.Decoys[0].Path, "x"))
	}
	u.out.take()
	u.out.fail = true
	u.clock.add(wantSpacing)
	u.tick(t)
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"decoy 1 touched 1 more time"}) || u.out.last.Priority != PriorityLow {
		t.Fatalf("got %q at %d", got, u.out.last.Priority)
	}
}

// A failed send is in the cursor whatever else still waits; a start that waits is none.
func TestAFailureOutlivesAWaitingStart(t *testing.T) {
	for fails, want := range map[int]bool{0: false, 1: true} {
		u := newUnit(t)
		u.s.c.Cursor, u.s.fails = t.TempDir(), fails
		u.s.say("started", "t", "", PriorityLow)
		u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
		if got := cursorNow(t, u.s.c.Cursor).Failed; got != want {
			t.Errorf("%d failed: the cursor says %v", fails, got)
		}
	}
}

// The name a retry took is free again once ten minutes passed since it, in the same window (Codex's last round on #379).
func TestARetrysNameComesBack(t *testing.T) {
	u := newUnit(t)
	u.out.fail = true
	u.record(t, persistRec("rc", "/tmp/first", ""))
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t) // the retry, named
	u.clock.add(wantSpacing / 2)
	for i := range 3 {
		u.record(t, persistRec("rc", fmt.Sprintf("/tmp/a%d", i), "")) // opens the window, then names two more
	}
	if got := u.out.take(); len(got) != 4 {
		t.Fatalf("before the ten minutes passed: %q", got)
	}
	u.record(t, persistRec("rc", "/tmp/held", ""))
	if got := u.out.take(); len(got) != 0 {
		t.Fatalf("a fifth name within ten minutes: %q", got)
	}
	u.clock.add(wantSpacing / 2)
	u.record(t, persistRec("rc", "/tmp/last", ""))
	u.record(t, persistRec("rc", "/tmp/over", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/last (from ?)"}) {
		t.Fatalf("after them: %q", got)
	}
}

// A program the retry named is not named again behind the window's first, nor one the window named: each would take
// another program's place.
func TestARetrysProgramTakesNoSecondName(t *testing.T) {
	u := newUnit(t)
	u.out.fail = true
	u.record(t, persistRec("rc", "/tmp/first", ""))
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t) // the retry names /tmp/first
	for _, exe := range []string{"/tmp/a", "/tmp/first", "/tmp/b", "/tmp/b", "/tmp/c", "/tmp/d"} {
		u.record(t, persistRec("rc", exe, ""))
	}
	by := func(exe string) string { return "shadow: persistence rc by " + exe + " (from ?)" }
	if got := u.out.take(); !same(got, []string{by("/tmp/first"), by("/tmp/a"), by("/tmp/b"), by("/tmp/c")}) {
		t.Fatalf("got %q", got)
	}
}
