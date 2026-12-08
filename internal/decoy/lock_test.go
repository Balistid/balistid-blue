package decoy

import (
	"errors"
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
