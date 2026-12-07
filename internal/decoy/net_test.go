package decoy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// pilotNets are Laurel's connect records from pilot #362 run 1 under the service's key: curl (pid 3135, parent 3134)
// tries the nscd socket twice and then 127.0.0.2:8443 at 1796565835.41; python (3187) 127.0.0.4:4444 at
// 1796565844.667; another python (3190) 127.0.0.1:8080 at 1796565846.24.
func pilotNets(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/net-pilot.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), `"key":"pilot-net"`, `"key":"`+NetKey+`"`)), "\n")
}

// withPid is a record with its process id and event time set.
func withPid(record string, pid int, at string) string {
	i := strings.Index(record, `"SYSCALL":{`) + len(`"SYSCALL":{`)
	j := strings.Index(record, `"ID":"`) + len(`"ID":"`)
	k := j + strings.Index(record[j:], `"`)
	return record[:j] + at + ":1" + record[k:i] + fmt.Sprintf(`"pid":%d,`, pid) + record[i:]
}

func netUnit(t *testing.T) *unit {
	u := newUnit(t)
	u.s.c.NetWait = NetWait
	return u
}

// A decoy read by the process that then connects: the message waits the wait and names where it connected; the
// connects of other processes and a local socket are not named; a connect record raises nothing of its own.
func TestDecoyMessageNamesItsProcessesConnects(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "python3"), 3187, "1796565844.5"))
	for _, l := range pilotNets(t) {
		u.record(t, l)
	}
	u.clock.add(NetWait - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("sent before the wait: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to 127.0.0.4:4444"}) {
		t.Fatalf("got %q", got)
	}
	nets := newUnit(t)
	for _, l := range pilotNets(t) {
		nets.record(t, l)
	}
	nets.tick(t)
	if got := nets.out.take(); got != nil {
		t.Fatalf("connects alone: %q", got)
	}
}

// A child's connect counts (its parent is the alarm's process): curl spawned by 3134 tried nscd and 127.0.0.2:8443.
func TestKeyReadMessageNamesItsChildsConnects(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(persistRec("key-read", "/usr/bin/bash", ""), 3134, "1796565835.0"))
	for _, l := range pilotNets(t) {
		u.record(t, l)
	}
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence key-read by /usr/bin/bash (from ?); then connected to 127.0.0.2:8443"}) {
		t.Fatalf("got %q", got)
	}
}

// A key read's message keeps the program and parent it names before its connects, and any port up to 65535 is named.
func TestKeyReadMessageKeepsItsNoteBeforeItsConnects(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(persistRec("key-read", "/usr/bin/cat", "/usr/bin/zsh"), 9, "100.0"))
	u.record(t, netRec(9, 1, "101.0", "inet", "192.0.2.7", "22"))
	u.record(t, netRec(9, 1, "102.0", "inet", "192.0.2.8", "65535"))
	u.clock.add(NetWait)
	u.tick(t)
	want := "shadow: persistence key-read by /usr/bin/cat (from /usr/bin/zsh); then connected to 192.0.2.7:22, 192.0.2.8:65535"
	if got := u.out.take(); !same(got, []string{want}) {
		t.Fatalf("got %q", got)
	}
}

// Only connects within the wait after the alarm's own record count; none leaves the message as it was; at most three
// destinations are named, a repeat once, the rest counted; an inet6 destination is bracketed. An alarm goes out when
// a record past its wait by event time is read, so decoy 2's (an earlier event) goes first.
func TestNetWaitWindowAndCap(t *testing.T) {
	u := netUnit(t)
	nets := pilotNets(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 3187, "1796565844.7")) // after python's connect
	u.record(t, nets[3])
	u.record(t, withPid(opened(t, u.f.st.Decoys[1].Path, "x"), 3190, "1796565830.0")) // python 3190 connects 16 s later
	u.record(t, nets[4])
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 2 touched", "shadow: decoy 1 touched"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(wantSpacing)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	conn := func(fam, addr, port string) string {
		return fmt.Sprintf(`{"ID":"101.0:2","SYSCALL":{"key":%q,"pid":9,"ppid":1},"SOCKADDR":[{"SADDR":"{saddr_fam=%s laddr=%s lport=%s}"}]}`,
			NetKey, fam, addr, port)
	}
	for _, c := range []string{conn("inet6", "2001:db8::1", "443"), conn("inet", "10.0.0.1", "22"), conn("inet", "10.0.0.1", "22"),
		conn("inet", "10.0.0.2", "80"), conn("inet", "10.0.0.3", "80"), conn("inet", "10.0.0.4", "80")} {
		u.record(t, c)
	}
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to [2001:db8::1]:443, 10.0.0.1:22, 10.0.0.2:80 and 2 more"}) {
		t.Fatalf("got %q", got)
	}
}

// A second read within the window is counted as before, not held; a waiting message is in the cursor's held counts;
// a failed send of it joins the window's count, sent at the window's end like any held read.
func TestNetWaitKeepsTheWindowsAndWhatIsOwed(t *testing.T) {
	u := netUnit(t)
	one := u.f.st.Decoys[0].Path
	u.record(t, withPid(opened(t, one, "x"), 9, "100.0"))
	u.record(t, withPid(opened(t, one, "x"), 9, "101.0"))
	var c cursor
	u.s.c.Cursor = t.TempDir()
	u.s.keep(t.Context(), nil, &c)
	if c.Held["decoy 1 touched"] != 2 {
		t.Fatalf("held %v, want the waiting message and the counted read", c.Held)
	}
	u.out.fail = true
	u.clock.add(NetWait)
	u.tick(t)
	u.out.fail = false
	if got := u.out.take(); got != nil {
		t.Fatalf("got %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 2 more times"}) {
		t.Fatalf("got %q", got)
	}
}

// A failed send keeps its connects and leaves the waiting list at once: the retry names them, at the window's end,
// a spacing after the alarm, not a spacing after the failure.
func TestNetWaitRetryKeepsConnects(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	u.record(t, netRec(9, 1, "101.0", "inet", "203.0.113.8", "443"))
	u.out.fail = true
	u.clock.add(NetWait)
	u.tick(t)
	u.out.fail = false
	u.out.take()
	if len(u.s.waiting) != 0 {
		t.Fatalf("a failed alarm keeps its slot: %d waiting", len(u.s.waiting))
	}
	u.clock.add(wantSpacing - NetWait - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("retried inside the window: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to 203.0.113.8:443"}) {
		t.Fatalf("got %q", got)
	}
}

// While lines keep coming and no tick runs, an alarm goes out once a record past its wait by event time is read, with
// an eligible connect still in the backlog after its wall-clock wait; with no such record it goes out a NetWait
// later, saying its connects may not all be read.
func TestNetWaitDuringAFlood(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	u.clock.add(NetWait)
	u.record(t, netRec(7, 1, "103.0", "inet", "10.0.0.1", "1"))
	u.record(t, netRec(9, 1, "104.0", "inet", "192.0.2.2", "443"))
	if got := u.out.take(); got != nil {
		t.Fatalf("before a record past the wait: %q", got)
	}
	u.record(t, netRec(7, 1, "111.0", "inet", "10.0.0.1", "1")) // at the wait's end plus the slack: not past it
	if got := u.out.take(); got != nil {
		t.Fatalf("at the slack's end: %q", got)
	}
	u.record(t, netRec(7, 1, "111.5", "inet", "10.0.0.1", "1"))
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to 192.0.2.2:443"}) {
		t.Fatalf("past the wait: %q", got)
	}
	v := netUnit(t)
	v.record(t, withPid(opened(t, v.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	v.record(t, netRec(9, 1, "101.0", "inet", "192.0.2.3", "22"))
	v.clock.add(2*NetWait - time.Millisecond)
	v.record(t, "a line of another rule")
	if got := v.out.take(); got != nil {
		t.Fatalf("before its last chance: %q", got)
	}
	v.clock.add(time.Millisecond)
	v.record(t, "a line of another rule")
	if got := v.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to 192.0.2.3:22; connects not all read"}) {
		t.Fatalf("at its last chance: %q", got)
	}
}

// Past maxWaiting alarms waiting, one more goes out at once saying its connects are not watched, and the list stays
// bounded.
func TestNetWaitCap(t *testing.T) {
	if maxWaiting != 16 {
		t.Fatalf("maxWaiting %d", maxWaiting)
	}
	n := netUnit(t)
	for i := range maxWaiting {
		n.s.waiting = append(n.s.waiting, netWait{d: &n.s.unmatched, pid: fmt.Sprint(i), at: 100, due: n.clock.Now().Add(time.Hour)})
	}
	n.record(t, withPid(opened(t, n.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	if got := n.out.take(); !same(got, []string{"shadow: decoy 1 touched; connects not watched"}) {
		t.Fatalf("past the cap: %q", got)
	}
	if len(n.s.waiting) != maxWaiting {
		t.Fatalf("waiting %d", len(n.s.waiting))
	}
}

// Without a wait, or for a record with no process id or time, the message goes out at once.
func TestNetWaitOff(t *testing.T) {
	u := newUnit(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	n := netUnit(t)
	n.record(t, opened(t, n.f.st.Decoys[0].Path, "x"))
	n.record(t, `{"ID":"x","SYSCALL":{"key":"`+NetKey+`","pid":9}}`)
	for _, w := range []*unit{u, n} {
		if got := w.out.take(); !same(got, []string{"shadow: decoy 1 touched"}) {
			t.Fatalf("got %q", got)
		}
	}
}

// netRec is a connect record of pid (parent ppid) at event time at to fam addr:port, SOCKADDR a list as Laurel writes it.
func netRec(pid, ppid int, at, fam, addr, port string) string {
	return fmt.Sprintf(`{"ID":"%s:2","SYSCALL":{"key":%q,"pid":%d,"ppid":%d},"SOCKADDR":[{"SADDR":"{saddr_fam=%s laddr=%s lport=%s}"}]}`,
		at, NetKey, pid, ppid, fam, addr, port)
}

// The wait's bounds by event time: a connect before the alarm's record, or after the wait, is not named; one at either
// bound is. A parent's or a stranger's pid, a SOCKADDR that is no list, an address the kernel cannot have written, a
// local socket and a record with no SOCKADDR; a second read in the window is counted, not held; one more destination
// than the cap is "and 1 more".
func TestNetWaitBounds(t *testing.T) {
	if NetWait != 10*time.Second || maxNets != 3 {
		t.Fatalf("NetWait %v, maxNets %d", NetWait, maxNets)
	}
	u := netUnit(t)
	one := u.f.st.Decoys[0].Path
	u.record(t, withPid(opened(t, one, "x"), 9, "100.0"))
	u.record(t, withPid(opened(t, one, "x"), 9, "100.5"))
	for _, r := range []string{
		netRec(9, 1, "99.9", "inet", "10.0.0.9", "1"),  // before the alarm
		netRec(9, 1, "110.1", "inet", "10.0.0.9", "2"), // after the wait
		netRec(8, 9, "100.0", "inet", "10.0.0.1", "1"), // a child at the alarm's time
		netRec(9, 1, "110.0", "inet", "10.0.0.2", "2"), // at the wait's end
		netRec(7, 1, "101.0", "inet", "10.0.0.9", "3"), // a stranger
		netRec(9, 1, "101.0", "local", "/run/x", "0"),  // a local socket
		netRec(9, 1, "101.0", "inet", "10.0.0.2", "2"), // a repeat
		fmt.Sprintf(`{"ID":"101.0:3","SYSCALL":{"key":%q,"pid":9,"ppid":1},"SOCKADDR":[{"SADDR":"{saddr_fam=inet laddr=10.0.0.3 lport=3}"}]}`, NetKey),
		fmt.Sprintf(`{"ID":"101.0:4","SYSCALL":{"key":%q,"pid":9,"ppid":1}}`, NetKey),
		fmt.Sprintf(`{"ID":"101.0:5","SYSCALL":{"key":%q,"pid":9,"ppid":1},"SOCKADDR":{"SADDR":"{saddr_fam=inet laddr=10.0.0.8 lport=8}"}}`, NetKey),
		netRec(9, 1, "101.0", "inet", "check:x", "9"),      // no address
		netRec(9, 1, "101.0", "inet", "10.0.0.7", "70000"), // no port
		netRec(9, 1, "102.0", "inet", "10.0.0.4", "4"),
	} {
		u.record(t, r)
	}
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched; then connected to 10.0.0.1:1, 10.0.0.2:2, 10.0.0.3:3 and 1 more"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 1 more time"}) {
		t.Fatalf("the second read: %q", got)
	}
}

// The record's process id and time: one without either, or with an ID that is no time, goes out at once; a pid of 0
// is a pid. A window that ended before a tick sent it goes out at once with its count.
func TestNetWaitNeedsPidAndTime(t *testing.T) {
	for _, c := range []struct{ record, want string }{
		{`{"ID":"100.0:1","SYSCALL":{"key":"x"}}`, "at once"},
		{`{"ID":"x:1","SYSCALL":{"key":"x","pid":9}}`, "at once"},
		{`{"SYSCALL":{"key":"x","pid":9}}`, "at once"},
		{`{"ID":"100.0:1","SYSCALL":{"key":"x","pid":null}}`, "at once"},
		{`{"ID":"100.0:1","SYSCALL":{"key":"x","pid":0}}`, "waits"},
	} {
		u := netUnit(t)
		var ev map[string]any
		must(t, json.Unmarshal([]byte(c.record), &ev))
		u.s.alarm(t.Context(), &u.s.decoys[0], "", ev)
		got := u.out.take()
		if (c.want == "at once") != (len(got) == 1) {
			t.Errorf("%s: %q, want %s", c.record, got, c.want)
		}
	}
	u := netUnit(t)
	var ev map[string]any
	must(t, json.Unmarshal([]byte(`{"ID":"100.0:1","SYSCALL":{"pid":9}}`), &ev))
	u.s.decoys[0].suppressed = 2
	u.s.decoys[0].last = u.clock.Now().Add(-wantSpacing)
	u.s.alarm(t.Context(), &u.s.decoys[0], "", ev)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 3 more times"}) {
		t.Fatalf("got %q", got)
	}
}

// Each edge alone: no connect leaves the message as it was; one destination has no "and"; an inet6 one is bracketed;
// a connect exactly at the wait's end counts and one a millisecond after does not; an empty SOCKADDR list names
// nothing; a waiting alarm of another process, or one not due yet, does not stop the others.
func TestNetWaitEdges(t *testing.T) {
	u := netUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	u.record(t, withPid(opened(t, one, "x"), 9, "100.0"))
	u.record(t, withPid(opened(t, two, "x"), 8, "100.0"))
	for _, r := range []string{
		netRec(8, 1, "110.0", "inet", "10.0.0.1", "1"),
		netRec(8, 1, "110.001", "inet", "10.0.0.2", "2"),
		netRec(8, 1, "105.0", "inet6", "fe80::1", "22"),
		fmt.Sprintf(`{"ID":"105.0:5","SYSCALL":{"key":%q,"pid":8,"ppid":1},"SOCKADDR":[]}`, NetKey),
	} {
		u.record(t, r)
	}
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched", "shadow: decoy 2 touched; then connected to 10.0.0.1:1, [fe80::1]:22"}) {
		t.Fatalf("got %q", got)
	}
	n := netUnit(t)
	n.record(t, withPid(opened(t, n.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	n.clock.add(NetWait / 2)
	n.record(t, withPid(opened(t, n.f.st.Decoys[1].Path, "x"), 8, "105.0"))
	n.record(t, netRec(8, 1, "105.5", "inet", "10.0.0.3", "3"))
	n.clock.add(NetWait / 2)
	n.tick(t)
	if got := n.out.take(); !same(got, []string{"shadow: decoy 1 touched"}) {
		t.Fatalf("first due: %q", got)
	}
	n.clock.add(NetWait / 2)
	n.tick(t)
	if got := n.out.take(); !same(got, []string{"shadow: decoy 2 touched; then connected to 10.0.0.3:3"}) {
		t.Fatalf("second due: %q", got)
	}
}

// When an alarm waits: any wait above zero, even 1 ns; exactly a spacing after the last message; one counted read
// pending sends at once; an ID whose time overflows is no time.
func TestNetWaitWhen(t *testing.T) {
	ev := func(record string) map[string]any {
		var m map[string]any
		must(t, json.Unmarshal([]byte(record), &m))
		return m
	}
	u := netUnit(t)
	u.s.c.NetWait = time.Nanosecond
	u.s.alarm(t.Context(), &u.s.decoys[0], "", ev(`{"ID":"100.0:1","SYSCALL":{"pid":9}}`))
	if got := u.out.take(); got != nil {
		t.Fatalf("1 ns: sent at once %q", got)
	}
	u = netUnit(t)
	u.s.decoys[0].last = u.clock.Now().Add(-wantSpacing)
	u.s.alarm(t.Context(), &u.s.decoys[0], "", ev(`{"ID":"100.0:1","SYSCALL":{"pid":9}}`))
	if got := u.out.take(); got != nil {
		t.Fatalf("a spacing after: sent at once %q", got)
	}
	u = netUnit(t)
	u.s.decoys[0].suppressed, u.s.decoys[0].last = 1, u.clock.Now().Add(-wantSpacing)
	u.s.alarm(t.Context(), &u.s.decoys[0], "", ev(`{"ID":"100.0:1","SYSCALL":{"pid":9}}`))
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 2 more times"}) {
		t.Fatalf("one pending: %q", got)
	}
	u = netUnit(t)
	u.s.alarm(t.Context(), &u.s.decoys[0], "", ev(`{"ID":"1e999:1","SYSCALL":{"pid":9}}`))
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched"}) {
		t.Fatalf("overflowing time: %q", got)
	}
}

// A tick before any wait is over keeps every waiting alarm for the next.
func TestNetWaitTickBeforeDue(t *testing.T) {
	u := netUnit(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	u.record(t, withPid(opened(t, u.f.st.Decoys[1].Path, "x"), 8, "100.0"))
	u.tick(t)
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched", "shadow: decoy 2 touched"}) {
		t.Fatalf("got %q", got)
	}
}
