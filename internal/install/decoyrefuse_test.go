package install

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// The decoys' user is a regular account of uid 1000 to 60000, known to passwd, whose home the rules can name: a clean
// absolute path of the printable ASCII from '!' to '~', not "/".
func TestDecoyAccountIsARegularUserWithANameableHome(t *testing.T) {
	for _, c := range []struct {
		name string
		a    Account
		err  error
		want string // "" for accepted
	}{
		{"uid 999", Account{UID: 999, Home: "/home/a"}, nil, "maint is not a regular user"},
		{"uid 1000", Account{UID: 1000, Home: "/home/a"}, nil, ""},
		{"uid 60000", Account{UID: 60000, Home: "/home/a"}, nil, ""},
		{"uid 60001", Account{UID: 60001, Home: "/home/a"}, nil, "maint is not a regular user"},
		{"unknown", Account{}, errors.New("unknown user"), "no user maint: unknown user"},
		{"/", Account{UID: 1000, Home: "/"}, nil, "maint's home is not a clean absolute path"},
		{"relative", Account{UID: 1000, Home: "home/a"}, nil, "maint's home is not a clean absolute path"},
		{"unclean", Account{UID: 1000, Home: "/home/x/../a"}, nil, "maint's home is not a clean absolute path"},
		{"trailing slash", Account{UID: 1000, Home: "/home/a/"}, nil, "maint's home is not a clean absolute path"},
		{"a space", Account{UID: 1000, Home: "/home/a b"}, nil, "maint's home is not a clean absolute path"},
		{"a tab", Account{UID: 1000, Home: "/home/a\tb"}, nil, "maint's home is not a clean absolute path"},
		{"DEL", Account{UID: 1000, Home: "/home/a\x7f"}, nil, "maint's home is not a clean absolute path"},
		{"non-ASCII", Account{UID: 1000, Home: "/home/á"}, nil, "maint's home is not a clean absolute path"},
		{"'!' and '~'", Account{UID: 1000, Home: "/home/!a~"}, nil, ""},
	} {
		cfg := Config{LookupAccount: func(string) (Account, error) { return c.a, c.err }}
		got, err := decoyAccount(cfg, maint)
		switch {
		case c.want == "" && (err != nil || got != c.a):
			t.Errorf("%s: %+v, %v", c.name, got, err)
		case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want) || got != Account{} ||
			c.err != nil && !errors.Is(err, c.err)):
			t.Errorf("%s: %+v, %v, want %q", c.name, got, err, c.want)
		}
	}
}

// editState rewrites the installed state through edit, as root may by hand.
func editState(t *testing.T, h *fakeHost, s *fakeSystem, edit func(*decoy.State)) {
	t.Helper()
	st := installedState(t, h, s)
	edit(&st)
	b, err := json.Marshal(st)
	must(t, err)
	h.put(t, decoyState, b, 0o640)
}

// statOf is the identity a state records of the file at p.
func statOf(t *testing.T, h *fakeHost, p string) (dev, ino uint64, uid uint32, sec, nsec int64) {
	t.Helper()
	s := lstat(t, inHome(h, p))
	return s.Dev, s.Ino, s.Uid, s.Ctim.Sec, s.Ctim.Nsec
}

// A reinstall refuses a state it cannot trust before its first write, each with what is wrong: a state or topic that
// is a link, a test decoy outside the service's directory, rules root cannot read as its
// own, and a decoy the state records that differs in one way only: device, inode, owner, ctime's seconds, a second
// link or not a regular file.
func TestDecoyReinstallRefusesAStateItCannotTrust(t *testing.T) {
	relink := func(t *testing.T, h *fakeHost, name string) {
		p := filepath.Join(h.cfg.Root, name)
		must(t, os.Rename(p, p+".real"))
		must(t, os.Symlink(p+".real", p))
	}
	for label, c := range map[string]struct {
		spoil func(h *fakeHost, s *fakeSystem, st decoy.State)
		want  string
		cause error
	}{
		"the state a link": {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { relink(t, h, decoyState) },
			"the installed state: decoy: state: ", syscall.ELOOP},
		"the topic a link": {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { relink(t, h, decoyTopic) },
			"the installed topic: decoy: topic: ", syscall.ELOOP},
		"the test decoy elsewhere": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.TestPath = "/var/lib/balistid/test-x" })
		}, "the installed test decoy is not in /var/lib/balistid-decoy", nil},
		"the rules 0644": {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { h.chmod(t, decoyRules, 0o644) },
			"/" + decoyRules + ": ", nil},
		"a decoy of another file system": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.Decoys[1].FS++ })
		}, "installed decoy 2 is not the file the state records", nil},
		"a decoy of another device, in a state before file system ids": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.Decoys[1].FS, st.Decoys[1].Dev = 0, st.Decoys[1].Dev+1 })
		}, "installed decoy 2 is not the file the state records", nil},
		"a decoy of another inode": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.Decoys[1].Ino += 1000 })
		}, "installed decoy 2 is not the file the state records", nil},
		"a decoy of another owner": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.Decoys[1].UID++ })
		}, "installed decoy 2 is not the file the state records", nil},
		"a decoy whose ctime moved a second": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			editState(t, h, s, func(st *decoy.State) { st.Decoys[1].CtimeSec-- })
		}, "installed decoy 2 is not the file the state records", nil},
		"a decoy linked twice, its ctime recorded": {func(h *fakeHost, s *fakeSystem, st decoy.State) {
			must(t, os.Link(inHome(h, st.Decoys[0].Path), inHome(h, fakeHome+"/.copy")))
			editState(t, h, s, func(st *decoy.State) {
				_, _, _, st.Decoys[0].CtimeSec, st.Decoys[0].CtimeNsec = statOf(t, h, st.Decoys[0].Path)
			})
		}, "installed decoy 1 is not the file the state records", nil},
		"a directory recorded as it is": {func(h *fakeHost, s *fakeSystem, st decoy.State) {
			p := inHome(h, st.Decoys[2].Path)
			must(t, os.Remove(p))
			must(t, os.Mkdir(p, 0o700))
			editState(t, h, s, func(st *decoy.State) {
				d := &st.Decoys[2]
				d.Dev, d.Ino, d.UID, d.CtimeSec, d.CtimeNsec = statOf(t, h, d.Path)
			})
		}, "installed decoy 3 is not the file the state records", nil},
	} {
		h, s := newDecoyHost(t)
		must(t, h.installDecoys(t, s))
		c.spoil(h, s, installedState(t, h, s))
		before := snapshot(t, h.cfg.Root)
		err := h.installDecoys(t, s)
		if err == nil || !strings.HasPrefix(err.Error(), c.want) || c.cause != nil && !errors.Is(err, c.cause) {
			t.Errorf("%s: %v, want %q", label, err, c.want)
		}
		unchanged(t, label, h.cfg.Root, before)
		if len(s.cmds) != 0 || len(s.logs) != 1 || !strings.Contains(s.logs[0], "outcome=refused") {
			t.Errorf("%s: ran %q, logged %q", label, s.cmds, s.logs)
		}
	}
}

// A home the install cannot open, or none, refuses before the first write and keeps its cause.
func TestDecoyRefusesAHomeItCannotOpen(t *testing.T) {
	h, s := newDecoyHost(t)
	h.chmod(t, fakeHome[1:], 0)
	closed := h
	t.Cleanup(func() { closed.chmod(t, fakeHome[1:], 0o700) })
	before := snapshot(t, h.cfg.Root)
	if err := h.installDecoys(t, s); err == nil || !strings.HasPrefix(err.Error(), "the home: ") || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("a home of mode 0: %v", err)
	}
	unchanged(t, "a home of mode 0", h.cfg.Root, before)
	h, s = newDecoyHost(t)
	h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/example"})
	if err := h.installDecoys(t, s); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no home: %v", err)
	}
}

// No root, or a release that does not verify, refuses before anything is read of the host or written.
func TestDecoyRefusesNoRootAndAnUnverifiedRelease(t *testing.T) {
	h, s := newDecoyHost(t)
	root := h.cfg.Root
	h.cfg.Root = filepath.Join(root, "gone")
	_, err := Decoy(context.WithValue(t.Context(), installCtx{}, true), h.cfg, h.dir, maint, "")
	if err == nil || !strings.HasPrefix(err.Error(), "open the root: ") || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no root: %v", err)
	}
	if len(s.cmds) != 0 || len(s.logs) != 1 || !strings.Contains(s.logs[0], "outcome=refused") {
		t.Errorf("no root: ran %q, logged %q", s.cmds, s.logs)
	}
	h.cfg.Root, h.dir = root, t.TempDir()
	h.refusedDecoys(t, s, "an empty release", "balistid-decoy-bundle.tar: missing")
}

// stoppedDecoys fails the test unless the run stopped after its first write on want, logged that once, and left the
// installer as it was.
func (h *fakeHost) stoppedDecoys(t *testing.T, s *fakeSystem, label, want string, cause error) {
	t.Helper()
	installer := filepath.Join(h.cfg.Root, "usr/local/lib/balistid/balistid-install")
	was, had := snapshot(t, h.cfg.Root)[installer]
	err := h.installDecoys(t, s)
	if err == nil || !strings.HasPrefix(err.Error(), want) || cause != nil && !errors.Is(err, cause) {
		t.Errorf("%s: %v, want %q", label, err, want)
	}
	if len(s.logs) != 1 || !strings.Contains(s.logs[0], "outcome=stopped") {
		t.Errorf("%s: logged %q", label, s.logs)
	}
	if is, has := snapshot(t, h.cfg.Root)[installer]; is != was || has != had {
		t.Errorf("%s: the installer replaced itself", label)
	}
}

// onRun runs act after the host's command whose base name is name, as a change racing the install would.
func onRun(h *fakeHost, name string, act func()) {
	run := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		err := run(ctx, argv)
		if path.Base(argv[0]) == name {
			act()
		}
		return err
	}
}

// What changes between the checks and a step stops the install at that step: the group gone, the service's directory
// not as tmpfiles.conf makes it, a name the install writes taken, the unit not loaded after the reload, the enable
// failing.
func TestDecoyStopsOnWhatChangedAfterTheChecks(t *testing.T) {
	gone := errors.New("unknown group")
	for label, c := range map[string]struct {
		setup func(t *testing.T, h *fakeHost, s *fakeSystem)
		want  string
		cause error
	}{
		"the group gone": {func(_ *testing.T, h *fakeHost, _ *fakeSystem) {
			made := false
			onRun(h, "systemd-tmpfiles", func() { made = true })
			lookup := h.cfg.LookupGroup
			h.cfg.LookupGroup = func(name string) (int, error) {
				if made {
					return 0, gone
				}
				return lookup(name)
			}
		}, "step look up balistid-decoy: unknown group", gone},
		"the directory 0755": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { h.chmod(t, decoyDir, 0o755) })
		}, "step check after tmpfiles: /" + decoyDir + ": ", nil},
		"the directory gone": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { must(t, os.Remove(filepath.Join(h.cfg.Root, decoyDir))) })
		}, "step check after tmpfiles: /" + decoyDir + ": ", fs.ErrNotExist},
		"systemctl show failing after the reload": {func(_ *testing.T, h *fakeHost, s *fakeSystem) {
			onRun(h, "systemctl", func() { s.showErr = gone })
		}, "step check after the reload: cannot query the units: unknown group", gone},
		"the directory a link": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { h.relink(t, decoyDir) })
		}, "step check after tmpfiles: /" + decoyDir + ": ", nil},
		"a directory at the state's name": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { h.mkdir(t, decoyState, 0o700) })
		}, "step write /" + decoyState + ": ", fs.ErrExist},
		"a directory at the topic's name": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { h.mkdir(t, decoyTopic, 0o700) })
		}, "step write /" + decoyTopic + ": ", fs.ErrExist},
		"a directory at the rules' name": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			onRun(h, "systemd-tmpfiles", func() { h.mkdir(t, decoyRules, 0o700) })
		}, "step write /" + decoyRules + ": ", fs.ErrExist},
		"the unit not loaded after the reload": {func(_ *testing.T, _ *fakeHost, s *fakeSystem) {
			s.after = map[string]map[string]string{"balistid-decoy.service": {"FragmentPath": ""}}
		}, `step check after the reload: balistid-decoy.service is loaded from "", not `, nil},
		"the enable failing": {func(_ *testing.T, h *fakeHost, _ *fakeSystem) {
			run := h.cfg.Run
			h.cfg.Run = func(ctx context.Context, argv []string) error {
				if slices.Contains(argv, "enable") {
					return gone
				}
				return run(ctx, argv)
			}
		}, "step systemctl: unknown group", gone},
	} {
		h, s := newDecoyHost(t)
		c.setup(t, h, s)
		h.stoppedDecoys(t, s, label, c.want, c.cause)
	}
}

// A file put at a missing decoy's name after the reinstall's checks stops it at that decoy, the file kept.
func TestDecoyReinstallStopsOnADecoysNameTakenAfterTheCheck(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	d := installedState(t, h, s).Decoys[0]
	must(t, os.Remove(inHome(h, d.Path)))
	onRun(h, "systemd-sysusers", func() { h.put(t, d.Path[1:], []byte("mine\n"), 0o600) })
	h.stoppedDecoys(t, s, "a file at decoy 1's name", "step decoy 1: file exists", fs.ErrExist)
	if b := readFile(t, h, d.Path); string(b) != "mine\n" {
		t.Errorf("the file at decoy 1's name: %q", b)
	}
}

// A first install given the key's fingerprint on a host without the key writes the bundle's allowed_signers, root's,
// 0644.
func TestDecoyFirstInstallWritesTheKeyItWasGiven(t *testing.T) {
	h, s := newDecoyHost(t)
	signers := filepath.Join(h.cfg.Root, signersDir, signersName)
	must(t, os.Remove(signers))
	s.untouched = snapshot(t, h.cfg.Root)
	_, err := Decoy(context.WithValue(t.Context(), installCtx{}, true), h.cfg, h.dir, maint, h.key.fingerprint(t))
	must(t, err)
	if got, want := snapshot(t, h.cfg.Root)[signers], entryOf(0o644, s.uid, s.gid, h.key.signers); got != want {
		t.Errorf("allowed_signers %s, want %s", got, want)
	}
}

// A reinstall leaves the installed rules in place, and writes them again, as the state's, when they are missing.
func TestDecoyReinstallWritesOnlyMissingRules(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	rules := readFile(t, h, decoyRules)
	ino := lstat(t, filepath.Join(h.cfg.Root, decoyRules)).Ino
	must(t, h.installDecoys(t, s))
	if lstat(t, filepath.Join(h.cfg.Root, decoyRules)).Ino != ino {
		t.Error("installed rules written again")
	}
	must(t, os.Remove(filepath.Join(h.cfg.Root, decoyRules)))
	h.cfg.BootTime = func() (time.Time, error) { return time.Now().Add(time.Hour), nil } // a boot after any file
	must(t, h.installDecoys(t, s))
	if got := readFile(t, h, decoyRules); string(got) != string(rules) {
		t.Errorf("missing rules written as %q, want %q", got, rules)
	}
	if s.rulesLoaded {
		t.Error("rules this install wrote again are reported loaded")
	}
}

// A restart suffices only after a kept rules file older than the last boot; a later file, a boot time that cannot be
// read and no boot time at all each leave the reboot.
func TestDecoyRulesLoadedOnlyWhenOlderThanTheBoot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	for _, c := range []struct {
		name string
		boot func() (time.Time, error)
		want bool
	}{
		{"booted since", func() (time.Time, error) { return time.Now().Add(time.Hour), nil }, true},
		{"not booted since", bootedLongAgo, false},
		{"boot time unreadable", func() (time.Time, error) { return time.Time{}, errors.New("no /proc") }, false},
		{"no boot time", nil, false},
	} {
		h.cfg.BootTime = c.boot
		must(t, h.installDecoys(t, s))
		if s.rulesLoaded != c.want {
			t.Errorf("%s: loaded %v, want %v", c.name, s.rulesLoaded, c.want)
		}
	}
}

// The persistence rules are written only when they differ, and a restart suffices only when the boot loaded them too:
// a reinstall that adds them, or a key that changes them, leaves the reboot, though the decoys' rules were loaded.
func TestDecoyPersistRulesLoadedOnlyWhenKeptAndOlderThanTheBoot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	ino := lstat(t, filepath.Join(h.cfg.Root, persistRules)).Ino
	h.cfg.BootTime = func() (time.Time, error) { return time.Now().Add(time.Hour), nil } // a boot after any file
	must(t, h.installDecoys(t, s))
	if !s.rulesLoaded || lstat(t, filepath.Join(h.cfg.Root, persistRules)).Ino != ino {
		t.Fatalf("unchanged rules: loaded %v, written again %v", s.rulesLoaded, lstat(t, filepath.Join(h.cfg.Root, persistRules)).Ino != ino)
	}
	for name, change := range map[string]func(){
		"missing (an install before them)": func() { must(t, os.Remove(filepath.Join(h.cfg.Root, persistRules))) },
		"another home's":                   func() { h.put(t, persistRules, persistRulesText(persistTargets("/srv/other", nil)), 0o640) },
	} {
		change()
		must(t, h.installDecoys(t, s))
		if s.rulesLoaded {
			t.Errorf("%s: reported loaded", name)
		}
		if got := readFile(t, h, persistRules); string(got) != string(persistRulesText(persistTargets(fakeHome, nil))) {
			t.Errorf("%s: written as %q", name, got)
		}
	}
}
