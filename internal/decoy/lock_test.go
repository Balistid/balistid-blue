package decoy

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// setRec is Laurel's shape of an FS_IOC_SETFLAGS record with the fields of pilot #364 run 2's raw records: root's
// chattr succeeded (uid 0, a1=40086602), the user's was refused (uid 1002, success=no).
func setRec(exe string, uid int, success string) string {
	return fmt.Sprintf(`{"ID":"1796574758.877:239","SYSCALL":{"arch":"x86_64","syscall":"ioctl","success":%q,"exit":0,`+
		`"a1":"40086602","uid":%d,"exe":%q,"comm":"chattr","key":%q}}`, success, uid, exe, LockKey)
}

// fakeLocks is the host's immutable attribute and inode per path, as Statx reports them.
type fakeLocks map[string]struct {
	ino       uint64
	immutable bool
	err       error
}

func (f fakeLocks) check(p string) (uint64, bool, error) {
	l, ok := f[p]
	if !ok {
		return 0, false, errors.New("no such file")
	}
	return l.ino, l.immutable, l.err
}

func lockUnit(t *testing.T) (*unit, fakeLocks, string) {
	u := newUnit(t)
	rc := filepath.Join(filepath.Dir(u.f.st.Decoys[0].Path), ".zshrc")
	u.s.c.State.Locked = []Locked{{Path: rc, Ino: 77}}
	f := fakeLocks{rc: {77, true, nil}}
	u.s.c.Immutable = f.check
	u.s = newService(u.s.c)
	return u, f, rc
}

// A lock removed by root's chattr: found at the next tick, sent after the wait with who removed it; a refused
// attempt by the user is not who removed it.
func TestLockRemovedByRoot(t *testing.T) {
	u, f, rc := lockUnit(t)
	u.tick(t)
	u.record(t, setRec("/usr/bin/chattr", 1002, "no"))
	u.record(t, setRec("/usr/bin/chattr", 0, "yes"))
	f[rc] = struct {
		ino       uint64
		immutable bool
		err       error
	}{77, false, nil}
	u.tick(t)
	u.clock.add(lockWait - time.Second)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("before the wait: %q", got)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: lock removed on ~/.zshrc by /usr/bin/chattr (uid 0)"}) {
		t.Fatalf("got %q", got)
	}
	u.clock.add(lockWait)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("sent twice: %q", got)
	}
}

// The ways a lock goes: the file replaced (another inode), removed, or its attribute unreadable; with no record, or
// one older than a minute, the process is unrecorded. A lock set again is held again without a message.
func TestLockGoneWays(t *testing.T) {
	type state = struct {
		ino       uint64
		immutable bool
		err       error
	}
	for name, gone := range map[string]func(f fakeLocks, rc string){
		"replaced":   func(f fakeLocks, rc string) { f[rc] = state{78, true, nil} },
		"removed":    func(f fakeLocks, rc string) { delete(f, rc) },
		"unreadable": func(f fakeLocks, rc string) { f[rc] = state{77, true, errors.New("statx")} },
	} {
		t.Run(name, func(t *testing.T) {
			u, f, rc := lockUnit(t)
			u.record(t, setRec("/usr/bin/chattr", 0, "yes"))
			u.clock.add(setWindow)
			gone(f, rc)
			u.tick(t)
			u.clock.add(lockWait)
			u.tick(t)
			if got := u.out.take(); !same(got, []string{"shadow: lock removed on ~/.zshrc by an unrecorded process"}) {
				t.Fatalf("got %q", got)
			}
			f[rc] = state{77, true, nil}
			u.tick(t)
			u.clock.add(wantSpacing)
			u.tick(t)
			if got := u.out.take(); got != nil {
				t.Fatalf("set again: %q", got)
			}
		})
	}
	u, f, rc := lockUnit(t)
	f[rc] = state{77, false, nil}
	u.tick(t)
	f[rc] = state{77, true, nil}
	u.clock.add(lockWait)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("set again within the wait: %q", got)
	}
}

// A record of the lock rules alone raises nothing; without Immutable nothing is checked.
func TestLockRecordAloneAndNoCheck(t *testing.T) {
	u := newUnit(t)
	u.record(t, setRec("/usr/bin/chattr", 0, "yes"))
	u.s.c.State.Locked = []Locked{{Path: "/x", Ino: 1}}
	u.s = newService(u.s.c)
	u.tick(t)
	u.clock.add(lockWait)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("got %q", got)
	}
}

// statx on a real file: its inode, and the attribute not set (or the file system reports none).
func TestStatxImmutable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(p, nil, 0o600))
	fi, err := os.Lstat(p)
	must(t, err)
	ino, immutable, err := StatxImmutable(p)
	if err != nil && !strings.Contains(err.Error(), "reports no immutable attribute") {
		t.Fatal(err)
	}
	if ino != fi.Sys().(*syscall.Stat_t).Ino || immutable {
		t.Fatalf("ino %d immutable %v", ino, immutable)
	}
	if ino, immutable, err := StatxImmutable(p + "x"); !errors.Is(err, fs.ErrNotExist) || ino != 0 || immutable {
		t.Fatalf("a missing file: %d %v %v", ino, immutable, err)
	}
}

// The state's locked files: at most nine, clean absolute paths, no decoy's path or inode, none repeated.
func TestStateLocked(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		locked []Locked
		ok     bool
	}{
		"none":            {nil, true},
		"two":             {[]Locked{{"/h/.zshrc", 1}, {"/h/.ssh/authorized_keys", 2}}, true},
		"nine":            {manyLocked(9), true},
		"ten":             {manyLocked(10), false},
		"relative":        {[]Locked{{"h/.zshrc", 1}}, false},
		"inode 0":         {[]Locked{{"/h/.zshrc", 0}}, false},
		"repeated path":   {[]Locked{{"/h/a", 1}, {"/h/a", 2}}, false},
		"repeated inode":  {[]Locked{{"/h/a", 1}, {"/h/b", 1}}, false},
		"a decoy's path":  {[]Locked{{f.st.Decoys[0].Path, 1}}, false},
		"a decoy's inode": {[]Locked{{"/h/a", f.st.Decoys[0].Ino}}, false},
		"the test inode":  {[]Locked{{"/h/a", f.st.TestIno}}, false},
	} {
		st := f.st
		st.Locked = c.locked
		if _, err := decodeState(mustJSON(t, st)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func manyLocked(n int) []Locked {
	var l []Locked
	for i := range n {
		l = append(l, Locked{Path: fmt.Sprintf("/h/f%d", i), Ino: uint64(i + 1)})
	}
	return l
}

// statx's attribute: set, clear, or not reported by the file system; the inode either way.
func TestImmutableOf(t *testing.T) {
	const bit = 0x10 // STATX_ATTR_IMMUTABLE
	for _, c := range []struct {
		mask, attrs uint64
		want, err   bool
	}{{bit, bit, true, false}, {bit, 0, false, false}, {bit | 4, 4, false, false}, {0, bit, false, true}, {4, 4, false, true}} {
		ino, got, err := immutableOf(unix.Statx_t{Ino: 5, Attributes_mask: c.mask, Attributes: c.attrs})
		if ino != 5 || got != c.want || (err != nil) != c.err {
			t.Errorf("mask %x attrs %x: %d %v, %v", c.mask, c.attrs, ino, got, err)
		}
	}
}

// A lock removed, set again and removed again after the window: two messages; removed twice within the window, the
// second is held in the cursor under the lock's label. The logs name each step.
func TestLockAgainAndHeld(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)
	type state = struct {
		ino       uint64
		immutable bool
		err       error
	}
	u, f, rc := lockUnit(t)
	u.s.c.Cursor = t.TempDir()
	cycle := func() {
		f[rc] = state{77, false, nil}
		u.tick(t)
		u.clock.add(lockWait)
		u.tick(t)
		f[rc] = state{77, true, nil}
		u.tick(t)
		u.tick(t) // held: neither removed nor set again
	}
	u.record(t, setRec("/usr/bin/chattr", 1002, "no"))
	cycle()
	u.clock.add(wantSpacing)
	cycle()
	if got := u.out.take(); len(got) != 2 {
		t.Fatalf("got %q", got)
	}
	cycle()
	var c cursor
	u.s.keep(t.Context(), nil, &c)
	if c.Held["lock removed on ~/.zshrc"] != 1 {
		t.Fatalf("held %v", c.Held)
	}
	if n, m := strings.Count(logs.String(), `"decoy: lock removed"`), strings.Count(logs.String(), `"decoy: lock set again"`); n != 3 || m != 3 {
		t.Errorf("logged %d removed, %d set again; want one per change", n, m)
	}
	for _, w := range []string{`"msg":"decoy: lock removed","rule_version":"decoy/1","path":"` + shown(rc) + `"`,
		`"msg":"decoy: lock set again","rule_version":"decoy/1","path":"` + shown(rc) + `"`,
		`"msg":"decoy: an attribute change refused","rule_version":"decoy/1","exe":"/usr/bin/chattr","uid":"1002"`} {
		if !strings.Contains(logs.String(), w) {
			t.Errorf("no %s", w)
		}
	}
}

// Who removed it: a successful record exactly a minute before the gone lock's message counts, one a second older
// does not; the waits are ten seconds and a minute.
func TestLockWhoWindow(t *testing.T) {
	if lockWait != 10*time.Second || setWindow != time.Minute || maxShown != 80 {
		t.Fatal("constants")
	}
	type state = struct {
		ino       uint64
		immutable bool
		err       error
	}
	for _, c := range []struct {
		age  time.Duration
		want string
	}{{setWindow, " by /usr/bin/chattr (uid 0)"}, {setWindow + time.Second, " by an unrecorded process"}} {
		u, f, rc := lockUnit(t)
		u.record(t, setRec("/usr/bin/chattr", 0, "yes"))
		u.clock.add(c.age - lockWait)
		f[rc] = state{77, false, nil}
		u.tick(t)
		u.clock.add(lockWait)
		u.tick(t)
		if got := u.out.take(); !same(got, []string{"shadow: lock removed on ~/.zshrc" + c.want}) {
			t.Errorf("%v: %q", c.age, got)
		}
	}
}

// shown keeps printable ASCII but what JSON escapes, cuts at 80 bytes with "...", and names an empty path "?".
func TestShownLock(t *testing.T) {
	long := strings.Repeat("a", 81)
	for in, want := range map[string]string{"/a b~": "/a b~", "a\x1fb\x7f\"\\<>&": "a?b??????", "": "?",
		strings.Repeat("a", 80): strings.Repeat("a", 80), long: strings.Repeat("a", 77) + "...", "é": "??"} {
		if got := shown(in); got != want {
			t.Errorf("shown(%q) = %q, want %q", in, got, want)
		}
	}
}

// A lock held all along sends nothing however long; a sent lock sends no count later; a path outside the home is
// shown whole, one in the home as ~ whichever decoy names the home.
func TestLockHeldAndNames(t *testing.T) {
	type state = struct {
		ino       uint64
		immutable bool
		err       error
	}
	u, f, rc := lockUnit(t)
	for range 3 {
		u.tick(t)
		u.clock.add(wantSpacing)
	}
	f[rc] = state{77, false, nil}
	u.tick(t)
	u.clock.add(lockWait)
	for range 3 {
		u.tick(t)
		u.clock.add(wantSpacing)
	}
	if got := u.out.take(); !same(got, []string{"shadow: lock removed on ~/.zshrc by an unrecorded process"}) {
		t.Fatalf("got %q", got)
	}
	cfg := u.s.c
	cfg.State.Decoys = append([]Decoy{{Path: "/elsewhere/k"}}, cfg.State.Decoys...)
	s := newService(cfg)
	if got := s.tilde(rc); got != "~/.zshrc" {
		t.Errorf("home %q", got)
	}
	if got := s.tilde("/srv/x"); got != "/srv/x" {
		t.Errorf("outside %q", got)
	}
}
