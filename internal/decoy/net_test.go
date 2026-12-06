package decoy

import (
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

// Only connects within the wait after the alarm's own record count; none leaves the message as it was; at most three
// destinations are named, a repeat once, the rest counted; an inet6 destination is bracketed.
func TestNetWaitWindowAndCap(t *testing.T) {
	u := netUnit(t)
	nets := pilotNets(t)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 3187, "1796565844.7")) // after python's connect
	u.record(t, nets[3])
	u.record(t, withPid(opened(t, u.f.st.Decoys[1].Path, "x"), 3190, "1796565830.0")) // python 3190 connects 16 s later
	u.record(t, nets[4])
	u.clock.add(NetWait)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched", "shadow: decoy 2 touched"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(wantSpacing)
	u.record(t, withPid(opened(t, u.f.st.Decoys[0].Path, "x"), 9, "100.0"))
	conn := func(fam, addr, port string) string {
		return fmt.Sprintf(`{"ID":"101.0:2","SYSCALL":{"key":%q,"pid":9,"ppid":1},"SOCKADDR":{"SADDR":"{saddr_fam=%s laddr=%s lport=%s}"}}`,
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

// A second read within the window is counted as before, not held; a failed send of a waiting message is owed and
// flushed at the window's end; a waiting message is in the cursor's held counts.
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
