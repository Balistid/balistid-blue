package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The install has systemd-tmpfiles lock the shell's startup files and authorized_keys that exist as the user's
// regular files: one `h ... +i` line each, run with --create; the file and its lines are spelled out, not taken from
// the code.
func TestDecoyInstallLocksTheStartupFiles(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.put(t, home+"/.zshrc", []byte("alias x=y\n"), 0o600)
	h.mkdir(t, home+"/.ssh", 0o700)
	h.put(t, home+"/.ssh/authorized_keys", []byte("ssh-ed25519 AAAA k\n"), 0o600)
	must(t, h.installDecoys(t, s))
	got := string(readFile(t, h, "etc/tmpfiles.d/balistid-lock.conf"))
	for _, want := range []string{"h " + fakeHome + "/.zshrc - - - - +i\n", "h " + fakeHome + "/.ssh/authorized_keys - - - - +i\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, ".bashrc") {
		t.Errorf("an absent file is locked:\n%s", got)
	}
	ran := strings.Join(s.cmds, "\n")
	if !strings.Contains(ran, "/usr/bin/systemd-tmpfiles --create /etc/tmpfiles.d/balistid-lock.conf") {
		t.Errorf("tmpfiles not run on the lock list: %q", s.cmds)
	}
}

// A link is skipped, as tmpfiles does not follow one; a directory, another owner's file or a file with a second name
// stops the install before its first write; the state lists exactly the locked files.
func TestDecoyLockTargets(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.put(t, home+"/.zshrc", []byte("x\n"), 0o600)
	must(t, os.Symlink("/etc/profile", filepath.Join(h.cfg.Root, home, ".profile")))
	must(t, h.installDecoys(t, s))
	st := installedState(t, h, s)
	if len(st.Locks) != 1 || st.Locks[0] != fakeHome+"/.zshrc" {
		t.Fatalf("locks %q", st.Locks)
	}
	for _, c := range []struct {
		name string
		make func(h *fakeHost)
		want string
	}{
		{"a directory", func(h *fakeHost) { h.mkdir(t, home+"/.bashrc", 0o700) }, "lock ~/.bashrc: not a regular file"},
		{"a second name", func(h *fakeHost) {
			h.put(t, home+"/.zshenv", []byte("x\n"), 0o600)
			must(t, os.Link(filepath.Join(h.cfg.Root, home, ".zshenv"), filepath.Join(h.cfg.Root, home, "other")))
		}, "lock ~/.zshenv: 2 links"},
	} {
		h, s := newDecoyHost(t)
		c.make(h)
		h.refusedDecoys(t, s, c.name, c.want)
	}
}

// tmpfiles drops a failed attribute change with exit code 0, so the install checks each lock after it and stops on
// one not held.
func TestDecoyInstallStopsOnALockNotHeld(t *testing.T) {
	h, s := newDecoyHost(t)
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.zshrc", []byte("x\n"), 0o600)
	h.cfg.Immutable = func(string) (bool, error) { return false, nil }
	h.stoppedDecoys(t, s, "a lock not held", "step lock .zshrc: not immutable after tmpfiles", errNotHeld)
	if !slices.Equal(s.cmds, wantDecoyCmds) { // detection is enabled before the locks
		t.Errorf("ran %q", s.cmds)
	}
	again, s2 := h, s
	s2.cmds, s2.logs = nil, nil
	again.cfg.Immutable = func(string) (bool, error) { return true, nil }
	must(t, again.installDecoys(t, s2)) // a re-run sets them again
}

// A home whose path tmpfiles would read otherwise (a % specifier, an escape) stops before the first write.
func TestDecoyLockRefusesAHomeTmpfilesRewrites(t *testing.T) {
	for _, home := range []string{"/home/a%u", `/home/a\x`, `/home/a"b`, "/home/a'b"} {
		if _, err := lockTargets(nil, Account{Home: home}); err == nil || !strings.Contains(err.Error(), "tmpfiles would not read") {
			t.Errorf("%s: %v", home, err)
		}
	}
}
