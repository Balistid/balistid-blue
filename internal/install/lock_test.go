package install

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// locking records each file the installer set immutable, by its path in the home.
func locking(h *fakeHost, fail error) *[]string {
	var names []string
	h.cfg.SetImmutable = func(f *os.File) error {
		names = append(names, strings.TrimPrefix(f.Name(), inHome(h, fakeHome)+"/"))
		return fail
	}
	return &names
}

// The install locks each existing startup file and authorized_keys of the user, not a link nor an absent name, records
// them with their inodes, and adds the ioctl rules; a reinstall after a new startup file locks it too and rewrites the
// rules to match, so the next run finds them the state's.
func TestDecoyInstallLocksStartupFiles(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.put(t, home+"/.zshrc", []byte("x\n"), 0o644)
	h.put(t, home+"/.profile", []byte("x\n"), 0o644)
	h.mkdir(t, home+"/.ssh", 0o700)
	h.put(t, home+"/.ssh/authorized_keys", []byte("k\n"), 0o600)
	must(t, os.Symlink("dotfiles/bashrc", inHome(h, fakeHome+"/.bashrc")))
	names := locking(h, nil)
	must(t, h.installDecoys(t, s))
	if want := []string{".zshrc", ".profile", ".ssh/authorized_keys"}; !slices.Equal(*names, want) {
		t.Fatalf("locked %q, want %q", *names, want)
	}
	st := installedState(t, h, s)
	if len(st.Locked) != 3 || st.Locked[0].Path != fakeHome+"/.zshrc" || st.Locked[2].Path != fakeHome+"/.ssh/authorized_keys" {
		t.Fatalf("state %+v", st.Locked)
	}
	for _, l := range st.Locked {
		if lstat(t, inHome(h, l.Path)).Ino != l.Ino {
			t.Errorf("%s: inode %d recorded", l.Path, l.Ino)
		}
	}
	rules := string(readFile(t, h, decoyRules))
	for _, w := range []string{"-a always,exit -F arch=b64 -S ioctl -F a1=0x40086602 -k balistid-decoy-lock\n",
		"-a always,exit -F arch=b32 -S ioctl -F a1=0x40046602 -k balistid-decoy-lock\n"} {
		if !strings.HasSuffix(rules, w) && !strings.Contains(rules, w) {
			t.Errorf("no %q", w)
		}
	}
	h.put(t, home+"/.zshenv", nil, 0o644)
	*names = nil
	must(t, h.installDecoys(t, s))
	if st := installedState(t, h, s); len(st.Locked) != 4 || string(readFile(t, h, decoyRules)) != string(decoyRulesText(st)) {
		t.Fatalf("reinstall: %+v", st.Locked)
	}
	must(t, h.installDecoys(t, s))
}

// No startup file: no lock, no ioctl rule, the decoys' rules as before.
func TestDecoyInstallWithoutStartupFiles(t *testing.T) {
	h, s := newDecoyHost(t)
	names := locking(h, nil)
	must(t, h.installDecoys(t, s))
	if st := installedState(t, h, s); len(*names) != 0 || st.Locked != nil || strings.Contains(string(readFile(t, h, decoyRules)), "ioctl") {
		t.Fatalf("locked %q, state %+v", *names, st.Locked)
	}
}

// A failed lock, or a startup name that is a directory, stops the install at its step.
func TestDecoyInstallLockRefused(t *testing.T) {
	for name, setup := range map[string]func(h *fakeHost){
		"refused": func(h *fakeHost) {
			h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.zshrc", nil, 0o644)
			locking(h, errors.New("operation not permitted"))
		},
		"a directory": func(h *fakeHost) {
			h.mkdir(t, strings.TrimPrefix(fakeHome, "/")+"/.zlogin", 0o700)
			locking(h, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, s := newDecoyHost(t)
			setup(h)
			err := h.installDecoys(t, s)
			if err == nil || !strings.Contains(err.Error(), "step lock ~/.") {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// The lock names are the shell's startup files in the home and authorized_keys, plain relative paths.
func TestLockNames(t *testing.T) {
	for _, n := range lockNames {
		if path.Clean(n) != n || filepath.IsAbs(n) || strings.HasPrefix(n, "..") {
			t.Errorf("%q", n)
		}
	}
	if len(lockNames) > 9 || !slices.Contains(lockNames, ".ssh/authorized_keys") || !slices.Contains(lockNames, ".zshrc") {
		t.Fatalf("%q", lockNames)
	}
	if fsImmutableFL != 0x10 || decoy.LockKey != "balistid-decoy-lock" {
		t.Fatal("constants")
	}
}
