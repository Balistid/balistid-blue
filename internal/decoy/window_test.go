package decoy

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// by is r read by the process pid, exe and uid; any of them empty is left out of the record.
func by(r string, pid int, exe string, uid int) string {
	var f []string
	if pid != 0 {
		f = append(f, fmt.Sprintf(`"pid":%d`, pid))
	}
	if exe != "" {
		f = append(f, fmt.Sprintf(`"exe":%q`, exe))
	}
	if uid != 0 {
		f = append(f, fmt.Sprintf(`"uid":%d`, uid))
	}
	return strings.Replace(r, `"syscall":257,`, `"syscall":257,`+strings.Join(append(f, ""), ","), 1)
}

const portal = "/usr/lib/xdg-desktop-portal-gtk"

// plain is the messages without the shadow prefix: these tests judge the window, not the prefix, so they hold before
// and after the go-live (ADR 0094), whose own tests pin the prefix.
func plain(msgs []string) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = strings.TrimPrefix(m, "shadow: ")
	}
	return out
}

// A file dialog's episode, decoys 1 and 2 read twice each by one process, is one message at once and one at the
// window's end, naming the other decoy (4 messages before).
func TestOneReadersEpisodeIsOneWindow(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	for range 2 {
		u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
		u.record(t, by(opened(t, two, "x"), 4242, portal, 1000))
	}
	if got := u.out.take(); !same(plain(got), []string{"decoy 1 touched" + dialogNote}) {
		t.Fatalf("at once: got %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(plain(got), []string{"decoy 1 touched 3 more times, also decoy 2"}) {
		t.Fatalf("the window's end: got %q", got)
	}
}

// Only the same process joins: another pid, exe or uid, a record without them, or the same reader after the window,
// sends at once (the architect's test: reader B inside A's window).
func TestAnotherReaderSendsAtOnce(t *testing.T) {
	for label, second := range map[string]func(string) string{
		"another pid": func(r string) string { return by(r, 4243, portal, 1000) },
		"another exe": func(r string) string { return by(r, 4242, "/usr/bin/cat", 1000) },
		"another uid": func(r string) string { return by(r, 4242, portal, 1001) },
		"no pid":      func(r string) string { return by(r, 0, portal, 1000) },
		"no uid":      func(r string) string { return by(r, 4242, portal, 0) },
	} {
		t.Run(label, func(t *testing.T) {
			u := newUnit(t)
			one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
			u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
			u.record(t, second(opened(t, two, "x")))
			if got := u.out.take(); len(got) != 2 || !strings.HasPrefix(plain(got)[1], "decoy 2 touched") {
				t.Fatalf("got %q, want decoy 2's own message at once", got)
			}
		})
	}
	t.Run("no reader opens no window", func(t *testing.T) {
		u := newUnit(t)
		one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
		u.record(t, opened(t, one, "x"))
		u.record(t, opened(t, two, "x"))
		if got := u.out.take(); len(got) != 2 {
			t.Fatalf("got %q, want two messages", got)
		}
	})
	t.Run("after the window", func(t *testing.T) {
		u := newUnit(t)
		one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
		u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
		u.clock.add(wantSpacing)
		u.record(t, by(opened(t, two, "x"), 4242, portal, 1000))
		if got := u.out.take(); len(got) != 2 || !strings.HasPrefix(plain(got)[1], "decoy 2 touched") {
			t.Fatalf("got %q", got)
		}
	})
}

// A joined count whose send fails is sent again at the next tick, still naming the other decoy.
func TestAJoinedCountIsResent(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	u.record(t, by(opened(t, one, "x"), 7, portal, 1000))
	u.record(t, by(opened(t, two, "x"), 7, portal, 1000))
	u.out.take()
	u.clock.add(wantSpacing)
	u.out.fail = true
	u.tick(t)
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(plain(got), []string{"decoy 1 touched 1 more time, also decoy 2"}) {
		t.Fatalf("got %q", got)
	}
}

// One process that is no file dialog, a script or a thief's sweep, reading every decoy sends a message for each at
// once: only a dialog's reads join (the review's finding on the first draft).
func TestAnotherProcessesSweepSendsEachAtOnce(t *testing.T) {
	u := newUnit(t)
	for _, d := range u.f.st.Decoys {
		u.record(t, by(opened(t, d.Path, "x"), 4242, "/usr/bin/cat", 1000))
	}
	if got := u.out.take(); len(got) != len(u.f.st.Decoys) {
		t.Fatalf("got %q, want one message per decoy at once", got)
	}
}

// The decoys a dialog's window names survive a restart with its held count.
func TestKeepAndOweCarryTheJoinedDecoys(t *testing.T) {
	f := newFixture(t)
	c := Config{State: f.st, Log: f.log, Now: (&clock{t: at(3, 9, 0, 0)}).Now, Cursor: t.TempDir()}
	s := newService(c)
	s.decoys[0].suppressed, s.decoys[0].also = 3, []int{2}
	cur := &cursor{SchemaVersion: cursorSchema}
	s.keep(t.Context(), nil, cur)
	got := cursorNow(t, c.Cursor)
	if !maps.EqualFunc(got.Also, map[string][]int{"decoy 1 touched": {2}}, slices.Equal) {
		t.Fatalf("written %+v", got)
	}
	n := newService(c)
	n.owe(got)
	if n.decoys[0].suppressed != 3 || !slices.Equal(n.decoys[0].also, []int{2}) {
		t.Fatalf("owed %+v", n.decoys[0])
	}
}

// The file manager's reads are labelled and join like a dialog's: Nautilus read decoys 1 and 2 twice each on
// 2026-12-04 23:15 (gate S2), 4 messages then, 2 now. A process merely named like it elsewhere gets nothing.
func TestTheFileManagersEpisodeIsOneWindow(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	for range 2 {
		u.record(t, by(opened(t, one, "x"), 392256, "/usr/bin/nautilus", 1000))
		u.record(t, by(opened(t, two, "x"), 392256, "/usr/bin/nautilus", 1000))
	}
	if got := u.out.take(); !same(plain(got), []string{"decoy 1 touched" + managerNote}) {
		t.Fatalf("at once: got %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(plain(got), []string{"decoy 1 touched 3 more times, also decoy 2"}) {
		t.Fatalf("the window's end: got %q", got)
	}
	v := newUnit(t)
	v.record(t, by(opened(t, v.f.st.Decoys[0].Path, "x"), 7, "/tmp/nautilus", 1000))
	v.record(t, by(opened(t, v.f.st.Decoys[1].Path, "x"), 7, "/tmp/nautilus", 1000))
	if got := v.out.take(); !same(plain(got), []string{"decoy 1 touched", "decoy 2 touched"}) {
		t.Fatalf("not the file manager: got %q", got)
	}
}

// A first message that fails to send opens no reader window: the same reader's read of another decoy still sends at
// once (critic F1). A record without exe is no labelled reader and sends at once.
func TestOnlyASentMessageOpensAReaderWindow(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	u.out.fail = true
	u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
	u.out.fail = false
	u.record(t, by(opened(t, two, "x"), 4242, portal, 1000))
	if got := u.out.take(); !same(plain(got), []string{"decoy 2 touched" + dialogNote}) {
		t.Fatalf("got %q, want decoy 2 at once", got)
	}
	v := newUnit(t)
	v.record(t, by(opened(t, v.f.st.Decoys[0].Path, "x"), 4242, "", 1000))
	v.record(t, by(opened(t, v.f.st.Decoys[1].Path, "x"), 4242, "", 1000))
	if got := v.out.take(); len(got) != 2 {
		t.Fatalf("no exe: got %q", got)
	}
}

// Laurel's process event id, when present, is part of the reader: another exec of the portal with a recycled pid
// does not join (critic F3).
func TestTheEventIDSeparatesProcesses(t *testing.T) {
	withID := func(r, id string) string {
		return strings.Replace(r, `"syscall":257,`, `"syscall":257,"PID":{"EVENT_ID":"`+id+`"},`, 1)
	}
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	u.record(t, withID(by(opened(t, one, "x"), 4242, portal, 1000), "1794933833.971:186"))
	u.record(t, withID(by(opened(t, two, "x"), 4242, portal, 1000), "1794934000.001:999"))
	if got := u.out.take(); len(got) != 2 {
		t.Fatalf("another exec joined: got %q", got)
	}
}

// Only a labelled reader with a full identity opens the reader window: an unlabelled reader's message, or a labelled
// record without pid, in between leaves the dialog's window open (the mutants of #358's first CI run).
func TestOtherMessagesLeaveTheReaderWindowOpen(t *testing.T) {
	for label, between := range map[string]func(string) string{
		"an unlabelled reader":          func(r string) string { return by(r, 7, "/usr/bin/cat", 1000) },
		"a labelled record without pid": func(r string) string { return by(r, 0, portal, 1000) },
	} {
		t.Run(label, func(t *testing.T) {
			u := newUnit(t)
			d := u.f.st.Decoys
			u.record(t, by(opened(t, d[0].Path, "x"), 4242, portal, 1000))
			u.record(t, between(opened(t, d[2].Path, "x")))
			u.record(t, by(opened(t, d[1].Path, "x"), 4242, portal, 1000))
			if got := u.out.take(); len(got) != 2 {
				t.Fatalf("got %q, want decoy 1's and decoy 3's messages only", got)
			}
		})
	}
}

// A null or empty pid, exe or uid is no reader.
func TestAnEmptyFieldIsNoReader(t *testing.T) {
	for _, field := range []string{`"pid":null,"exe":"/usr/lib/xdg-desktop-portal-gtk","uid":1000`,
		`"pid":4242,"exe":"","uid":1000`, `"pid":4242,"exe":"/usr/lib/xdg-desktop-portal-gtk","uid":null`} {
		ev := map[string]any{}
		must(t, json.Unmarshal([]byte(`{"SYSCALL":{`+field+`}}`), &ev))
		if got := reader(ev); got != "" {
			t.Errorf("%s: reader %q", field, got)
		}
	}
}

// The window belongs to the decoy whose read opened it, whichever that is (decoy 2 here).
func TestTheWindowIsTheOpeningDecoys(t *testing.T) {
	u := newUnit(t)
	d := u.f.st.Decoys
	u.record(t, by(opened(t, d[1].Path, "x"), 4242, portal, 1000))
	u.record(t, by(opened(t, d[0].Path, "x"), 4242, portal, 1000))
	u.out.take()
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(plain(got), []string{"decoy 2 touched 1 more time, also decoy 1"}) {
		t.Fatalf("got %q", got)
	}
}

// A decoy whose own window ended exactly now joins the open reader window.
func TestADecoyWhoseWindowJustEndedJoins(t *testing.T) {
	u := newUnit(t)
	d := u.f.st.Decoys
	u.record(t, by(opened(t, d[1].Path, "x"), 7, "/usr/bin/cat", 1000)) // decoy 2's own window opens
	u.clock.add(wantSpacing / 2)
	u.record(t, by(opened(t, d[0].Path, "x"), 4242, portal, 1000)) // the dialog's window opens
	u.clock.add(wantSpacing / 2)
	u.record(t, by(opened(t, d[1].Path, "x"), 4242, portal, 1000)) // decoy 2's window ended this instant
	if got := u.out.take(); len(got) != 2 {
		t.Fatalf("got %q, want only the two first messages", got)
	}
}

// The reader is pid, exe and uid, and the event id only when there is one.
func TestTheReaderKey(t *testing.T) {
	for in, want := range map[string]string{
		`{"SYSCALL":{"pid":1,"exe":"/x","uid":2}}`:                            "1\x00/x\x002",
		`{"SYSCALL":{"pid":1,"exe":"/x","uid":2,"PID":{}}}`:                   "1\x00/x\x002",
		`{"SYSCALL":{"pid":1,"exe":"/x","uid":2,"PID":{"EVENT_ID":"9.1:3"}}}`: "1\x00/x\x002\x009.1:3",
	} {
		ev := map[string]any{}
		must(t, json.Unmarshal([]byte(in), &ev))
		if got := reader(ev); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// A sent end message clears the joined decoys: the next window of the same decoy names only its own reads.
func TestASentWindowForgetsItsJoinedDecoys(t *testing.T) {
	u := newUnit(t)
	d := u.f.st.Decoys
	u.record(t, by(opened(t, d[0].Path, "x"), 4242, portal, 1000))
	u.record(t, by(opened(t, d[1].Path, "x"), 4242, portal, 1000))
	u.clock.add(wantSpacing)
	u.tick(t) // "decoy 1 touched 1 more time, also decoy 2"
	u.clock.add(wantSpacing)
	u.record(t, by(opened(t, d[0].Path, "x"), 7, "/usr/bin/cat", 1000))
	u.record(t, by(opened(t, d[0].Path, "x"), 7, "/usr/bin/cat", 1000))
	u.clock.add(wantSpacing)
	u.tick(t)
	got := u.out.take()
	if last := plain(got)[len(got)-1]; last != "decoy 1 touched 1 more time" {
		t.Fatalf("got %q", got)
	}
}
