package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
	want := "# Balistid Blue: the shell's startup files and authorized_keys, immutable (ADR 0099), written by balistid-install.\n" +
		"h " + fakeHome + "/.zshrc - - - - +i\n" + "h " + fakeHome + "/.ssh/authorized_keys - - - - +i\n"
	if got != want { // the whole file: nothing else locked, an absent file not listed
		t.Errorf("lock file\n%s\nwant\n%s", got, want)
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

// A reinstall stops when a file the last install locked is no longer one it would lock: moving ~/.ssh aside must not
// drop the lock, and its daily check, without a word (ADR 0099, the maintainer 2026-12-08).
func TestDecoyReinstallKeepsEachLock(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.mkdir(t, home+"/.ssh", 0o700)
	h.put(t, home+"/.ssh/authorized_keys", []byte("ssh-ed25519 AAAA k\n"), 0o600)
	must(t, h.installDecoys(t, s))
	must(t, os.Rename(filepath.Join(h.cfg.Root, home, ".ssh"), filepath.Join(h.cfg.Root, home, ".ssh.old")))
	h.mkdir(t, home+"/.ssh", 0o700)
	s.cmds, s.logs = nil, nil
	h.refusedDecoys(t, s, "a lock moved aside", "lock authorized_keys: locked by the last install and no longer the user's plain file")
	h.put(t, home+"/.ssh/authorized_keys", []byte("ssh-ed25519 AAAA k\n"), 0o600)
	s.cmds, s.logs = nil, nil
	must(t, h.installDecoys(t, s)) // restored, the reinstall goes on
}

// Another owner's file stops the install: root would lock a file the user does not own.
func TestDecoyLockRefusesAnotherOwnersFile(t *testing.T) {
	h, _ := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.put(t, home+"/.zshrc", []byte("x\n"), 0o600)
	r, err := os.OpenRoot(filepath.Join(h.cfg.Root, home))
	must(t, err)
	defer r.Close() //nolint:errcheck // read only
	if _, err := lockTargets(r, Account{UID: os.Getuid() + 1, Home: fakeHome}); err == nil || err.Error() != "lock ~/.zshrc: not the user's" {
		t.Fatalf("%v", err)
	}
}

// tmpfiles drops a failed attribute change with exit code 0, so the install checks each lock after it and stops on
// one not held.
func TestDecoyInstallStopsOnALockNotHeld(t *testing.T) {
	h, s := newDecoyHost(t)
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.zshrc", []byte("x\n"), 0o600)
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.profile", []byte("x\n"), 0o600)
	var asked []string
	h.cfg.Immutable = func(p string) (bool, error) { // each lock's own path; only the second is off
		asked = append(asked, p)
		return !strings.HasSuffix(p, "/.profile"), nil
	}
	h.stoppedDecoys(t, s, "a lock not held", "step lock .profile: not immutable after tmpfiles", errNotHeld)
	want := []string{filepath.Join(h.cfg.Root, fakeHome, ".zshrc"), filepath.Join(h.cfg.Root, fakeHome, ".profile")}
	if len(asked) < len(want) || !slices.Equal(asked[len(asked)-len(want):], want) { // after tmpfiles, each in order
		t.Errorf("checked %q, want %q", asked, want)
	}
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
	for _, home := range []string{"/home/a%u", `/home/a\x`, `/home/a"b`, "/home/a'b", "/home/a[b]", "/home/{a,b}", "/home/a*", "/home/a?"} {
		if _, err := lockTargets(nil, Account{Home: home}); err == nil || !strings.Contains(err.Error(), "tmpfiles would not read") {
			t.Errorf("%s: %v", home, err)
		}
	}
}

// A startup file locked for the first time may be open for writing in a running process: the advice is a reboot. The
// same locks again need only the service's restart.
func TestANewLockAsksForAReboot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	h.cfg.BootTime = func() (time.Time, error) { return time.Now().Add(time.Hour), nil }
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.zshrc", []byte("x\n"), 0o644)
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a file locked only now, and no reboot asked for")
	}
	must(t, h.installDecoys(t, s))
	if !s.rulesLoaded {
		t.Fatal("nothing new locked, and a reboot asked for")
	}
}

// A run stopped after its state named a new lock and before tmpfiles set it: the next run sets it now, so it asks for
// a reboot as well (critic F2).
func TestALockAStoppedRunNeverSetAsksForAReboot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	h.cfg.BootTime = func() (time.Time, error) { return time.Now().Add(time.Hour), nil }
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.zshrc", []byte("x\n"), 0o644)
	set, reload := false, errors.New("daemon-reload failed")
	h.cfg.Immutable = func(p string) (bool, error) { return set || !strings.HasSuffix(p, "/.zshrc"), nil }
	run := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		switch {
		case slices.Contains(argv, "daemon-reload") && reload != nil:
			return reload
		case slices.Contains(argv, "/"+lockConf):
			set = true
		}
		return run(ctx, argv)
	}
	if err := h.installDecoys(t, s); !errors.Is(err, reload) {
		t.Fatalf("the stopped run: %v", err)
	}
	reload = nil
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a lock set only by this run, and no reboot asked for")
	}
}

// A lock set in this boot may still be open for writing, whoever set it: an install whose state is from before boot
// asks for a reboot when a lock's ctime is not (Codex HIGH 2 on 5b20ceb), here tmpfiles run by hand on the lock list.
// Every run in the same boot after one that wrote the state asks for one anyway. After a reboot, a restart suffices.
func TestALockSetThisBootAsksForARebootOnEveryRun(t *testing.T) {
	h, s := newDecoyHost(t)
	zshrc := strings.TrimPrefix(fakeHome, "/") + "/.zshrc"
	h.put(t, zshrc, []byte("x\n"), 0o644)
	h.put(t, strings.TrimPrefix(fakeHome, "/")+"/.profile", []byte("x\n"), 0o644) // an old lock after the new one
	must(t, h.installDecoys(t, s))
	time.Sleep(20 * time.Millisecond)
	boot := time.Now()
	h.cfg.BootTime = func() (time.Time, error) { return boot, nil }
	time.Sleep(20 * time.Millisecond)
	must(t, os.Chmod(filepath.Join(h.cfg.Root, zshrc), 0o600)) // its attribute set again since boot: the ctime moves
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a lock set in this boot, and no reboot asked for")
	}
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a state the run before wrote in this boot, and no reboot asked for")
	}
	h.cfg.BootTime = func() (time.Time, error) { return time.Now().Add(time.Hour), nil } // rebooted since
	must(t, h.installDecoys(t, s))
	if !s.rulesLoaded {
		t.Fatal("every lock set before boot, and a reboot asked for")
	}
}
