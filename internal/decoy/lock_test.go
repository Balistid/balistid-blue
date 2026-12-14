package decoy

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The daily test checks each locked file: one not immutable, missing, or with no answer fails the test naming it; one
// the service cannot reach says so; all held, the test passes.
func TestDailyTestChecksEachLock(t *testing.T) {
	for _, c := range []struct {
		name string
		held func(path string) (bool, error)
		want string
	}{
		{"all held", func(string) (bool, error) { return true, nil }, ""},
		{"one taken off", func(p string) (bool, error) { return !strings.HasSuffix(p, "b"), nil }, "lock 2 not held"},
		{"one gone", func(p string) (bool, error) {
			if strings.HasSuffix(p, "a") {
				return true, os.ErrNotExist // an error never counts as held, whatever comes with it
			}
			return true, nil
		}, "lock 1 not held"},
		{"no traverse", func(string) (bool, error) { return false, syscall.EACCES }, "lock 1 unreachable (acl), lock 2 unreachable (acl)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			u.s.c.State.Locks = []string{"/home/u/a", "/home/u/b"}
			u.s.c.Immutable = c.held
			u.startTest(t)
			u.tick(t)
			got := u.out.take()
			pass := len(got) == 1 && strings.Contains(got[0], "test passed ") // with or without "shadow: " (ADR 0094)
			if c.want == "" && !pass || c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
	u := newUnit(t)
	u.s.c.State.Locks = []string{"/home/u/a", "/home/u/b"}
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], "lock 1 not checked, lock 2 not checked") {
		t.Fatalf("no check wired: %q", got)
	}
}

// The daily test checks the locks the state names now, not the ones loaded at the start: a reinstall that added a lock
// and left the service running has it checked; a state it cannot reread fails the test.
func TestDailyTestRereadsTheLocks(t *testing.T) {
	u := newUnit(t)
	u.s.c.State.Locks = []string{"/home/u/a"}
	u.s.c.Immutable = func(p string) (bool, error) { return !strings.HasSuffix(p, "new"), nil }
	u.s.c.Locks = func() ([]string, error) { return []string{"/home/u/a", "/home/u/new"}, nil }
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], "lock 2 not held") {
		t.Fatalf("the reinstall's lock unchecked: %q", got)
	}
	u = newUnit(t)
	u.s.c.State.Locks = []string{"/home/u/a"}
	u.s.c.Immutable = func(string) (bool, error) { return true, nil }
	u.s.c.Locks = func() ([]string, error) { return nil, os.ErrPermission }
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], "locks not reread from the state") {
		t.Fatalf("an unreadable state passed: %q", got)
	}
	if l := logs.String(); !strings.Contains(l, `"msg":"decoy: locks not reread"`) || !strings.Contains(l, "permission denied") {
		t.Fatalf("the cause is not in the log: %s", l)
	}
}

// The immutable bit counts only where statx's mask says the filesystem reports it.
func TestImmutableIn(t *testing.T) {
	const imm = unix.STATX_ATTR_IMMUTABLE
	for _, c := range []struct {
		mask, attrs uint64
		held, err   bool
	}{
		{imm, imm, true, false},
		{imm, 0, false, false},
		{imm, ^uint64(imm), false, false},
		{0, imm, false, true},
		{^uint64(imm), imm, false, true},
	} {
		held, err := immutableIn(c.mask, c.attrs)
		if held != c.held || (err != nil) != c.err {
			t.Errorf("mask %#x attrs %#x: %v, %v", c.mask, c.attrs, held, err)
		}
	}
}

// On a real file statx answers: not immutable on a file the test made, an error on a missing one, never a silent
// false for a filesystem that does not report the attribute.
func TestImmutableOnAFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(p, []byte("x"), 0o600))
	held, err := Immutable(p)
	if err != nil && !strings.Contains(err.Error(), "does not report") || held {
		t.Fatalf("a plain file: %v, %v", held, err)
	}
	if _, err := Immutable(p + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	link := p + "-link"
	must(t, os.Symlink(p+"x", link)) // the link itself is checked, never followed to its missing target
	if _, err := Immutable(link); errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a link followed: %v", err)
	}
}

// The state's locked files: at most nine, each a clean absolute path, none repeated and none a decoy's.
func TestStateLocks(t *testing.T) {
	f := newFixture(t)
	nine := []string{"/h/1", "/h/2", "/h/3", "/h/4", "/h/5", "/h/6", "/h/7", "/h/8", "/h/9"}
	for name, c := range map[string]struct {
		locks []string
		ok    bool
	}{
		"nine":      {nine, true},
		"ten":       {append(append([]string{}, nine...), "/h/10"), false},
		"repeated":  {[]string{"/h/a", "/h/a"}, false},
		"a decoy's": {[]string{f.st.Decoys[0].Path}, false},
		"not clean": {[]string{"/h/../a"}, false},
		"relative":  {[]string{"h/a"}, false},
		"a space":   {[]string{"/h/a b"}, false},
		"also a rc": {[]string{"/h/.zshrc"}, true},
		"none":      {nil, true},
	} {
		s := f.st
		s.Locks = c.locks
		if _, err := decodeState(mustJSON(t, s)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A lock is held only on a regular file with one link (Codex on #368, H1): a directory or a hard link the user put
// at the path is never a held lock, whatever its immutable bit says.
func TestLockedIn(t *testing.T) {
	const imm = unix.STATX_ATTR_IMMUTABLE
	for _, c := range []struct {
		name      string
		mode      uint16
		nlink     uint32
		held, err bool
	}{
		{"a regular file", unix.S_IFREG | 0o644, 1, true, false},
		{"a directory", unix.S_IFDIR | 0o755, 2, false, true},
		{"a hard link", unix.S_IFREG | 0o644, 2, false, true},
		{"a symlink", unix.S_IFLNK | 0o777, 1, false, true},
	} {
		held, err := lockedIn(c.mode, c.nlink, imm, imm)
		if held != c.held || (err != nil) != c.err {
			t.Errorf("%s: %v, %v", c.name, held, err)
		}
	}
	dir := t.TempDir()
	if held, err := Immutable(dir); held || err == nil || err.Error() != "decoy: not a regular file (mode 040000)" {
		t.Fatalf("a directory: %v, %v", held, err)
	}
}

// The daily test numbers and checks the state's list as it is now: a lock root took out passes, and one put first is
// lock 1 (Codex on #378, LOW 3 and 4).
func TestDailyTestChecksTheStatesListNow(t *testing.T) {
	for _, c := range []struct {
		name   string
		reread []string
		want   string
	}{
		{"retired", []string{"/home/u/a"}, "test passed"},
		{"put first", []string{"/home/u/new", "/home/u/a"}, "lock 1 not held"},
	} {
		u := newUnit(t)
		u.s.c.State.Locks = []string{"/home/u/a", "/home/u/b"}
		u.s.c.Immutable = func(p string) (bool, error) { return strings.HasSuffix(p, "a"), nil }
		u.s.c.Locks = func() ([]string, error) { return c.reread, nil }
		u.startTest(t)
		u.tick(t)
		if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// ImmutableBit answers for a file with a second name and for a directory, where Immutable refuses them; a link is neither.
func TestImmutableBitIgnoresTheLinkCount(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	must(t, os.WriteFile(p, []byte("x"), 0o600))
	must(t, os.Link(p, p+"-2"))
	if _, err := Immutable(p); err == nil || err.Error() != "decoy: 2 links" {
		t.Fatalf("Immutable on two links: %v", err)
	}
	held, err := ImmutableBit(p)
	if err != nil && !strings.Contains(err.Error(), "does not report") || held {
		t.Fatalf("two links: %v, %v", held, err)
	}
	if _, err := ImmutableBit(p + "x"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	must(t, os.Symlink(p, p+"-link"))
	if _, err := ImmutableBit(p + "-link"); err == nil || err.Error() != "decoy: not a regular file or directory (mode 0120000)" {
		t.Fatalf("a link: %v", err)
	}
	if held, err := ImmutableBit(filepath.Dir(p)); err != nil && !strings.Contains(err.Error(), "does not report") || held {
		t.Fatalf("a directory, which tmpfiles locks too: %v, %v", held, err)
	}
}
