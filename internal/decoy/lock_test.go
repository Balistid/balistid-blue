package decoy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	if _, _, err := StatxImmutable(p + "x"); err == nil {
		t.Fatal("a missing file")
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
