package install

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// removeHost is a decoy host after an install, with two startup files the install locked and the service's cursor
// directory systemd made; its tmpfiles, userdel and groupdel do what the remove's lines ask on the fake root.
type removeHost struct {
	*fakeHost
	s     *fakeSystem
	held  map[string]bool // absolute host path to +i
	stuck string          // a lock tmpfiles leaves on, exit code 0 as the real one
	keep  string          // a path tmpfiles leaves in place
	// groupStays: userdel leaves the service's group, as one with another member, so groupdel runs.
	groupStays bool
	confs      []string // each conf tmpfiles read, as written
	userGone   bool     // userdel ran: the service's user is gone, its group as groupStays says
}

var removeStartup = map[string]string{".bashrc": "alias ll='ls -l'\n", ".zshrc": "setopt nobeep\n"}

func newRemoveHost(t *testing.T) *removeHost {
	t.Helper()
	h, s := newDecoyHost(t)
	for name, text := range removeStartup {
		h.put(t, path.Join(strings.TrimPrefix(fakeHome, "/"), name), []byte(text), 0o644)
	}
	h.mkdir(t, "run", 0o755)
	for _, p := range removePrograms {
		h.put(t, p, []byte("#!/bin/sh\n"), 0o755)
	}
	return adoptRemoveHost(t, h, s)
}

// adoptRemoveHost installs the decoys on h, makes the cursor directory systemd would, and fakes what the remove runs.
func adoptRemoveHost(t *testing.T, h *fakeHost, s *fakeSystem) *removeHost {
	t.Helper()
	if err := h.installDecoys(t, s); err != nil {
		t.Fatal(err)
	}
	h.mkdir(t, followDir, 0o700)
	h.put(t, followDir+"/cursor", []byte("42\n"), 0o600)
	r := &removeHost{fakeHost: h, s: s, held: map[string]bool{}}
	for name := range removeStartup {
		r.held[path.Join(fakeHome, name)] = true
	}
	h.cfg.Immutable = func(p string) (bool, error) { return r.held[strings.TrimPrefix(p, h.cfg.Root)], nil }
	install := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		if path.Base(argv[0]) == s.failCmd {
			s.cmds = append(s.cmds, strings.Join(argv, " "))
			return errors.New("exit status 1")
		}
		switch path.Base(argv[0]) {
		case "systemd-tmpfiles":
			if conf := argv[len(argv)-1]; strings.HasPrefix(conf, "/run/") {
				s.cmds = append(s.cmds, strings.Join(argv, " "))
				return r.tmpfiles(t, conf)
			}
		case "userdel":
			s.cmds, s.groupMade, r.userGone = append(s.cmds, strings.Join(argv, " ")), s.groupMade && r.groupStays, true
			return nil
		case "groupdel":
			s.cmds, s.groupMade = append(s.cmds, strings.Join(argv, " ")), false
			return nil
		}
		return install(ctx, argv)
	}
	lookupUser := h.cfg.LookupUser
	h.cfg.LookupUser = func(name string) (int, error) {
		if name == decoyGroup && r.userGone {
			return 0, errors.New("unknown user")
		}
		return lookupUser(name)
	}
	keepsCtx(t, h)
	return r
}

// tmpfiles does what conf's r, R and h lines ask; it reads the conf the remove wrote, as the real one would.
func (r *removeHost) tmpfiles(t *testing.T, conf string) error {
	t.Helper()
	p := filepath.Join(r.cfg.Root, conf)
	if fi, err := os.Lstat(p); err != nil || fi.Mode() != 0o600 {
		t.Errorf("%s: %v, mode %v, want root's own 0600 file", conf, err, fi.Mode())
	}
	b, err := os.ReadFile(p) //nolint:gosec // the test's own fake root
	if err != nil {
		return err
	}
	r.confs = append(r.confs, string(b))
	root, err := os.OpenRoot(r.cfg.Root)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck // removals only
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		p := fields[1]
		switch {
		case p == r.keep:
		case fields[0] == "r": // within the fake root only, as the real one acts within the host's
			if err := root.Remove(strings.TrimPrefix(p, "/")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		case fields[0] == "R":
			must(t, root.RemoveAll(strings.TrimPrefix(p, "/")))
		case fields[0] == "h" && fields[len(fields)-1] == "-i" && p != r.stuck:
			r.held[p] = false
		}
	}
	return sc.Err()
}

func (r *removeHost) remove(t *testing.T, yes bool) (Removal, error) {
	t.Helper()
	r.s.cmds, r.s.logs = nil, nil
	return RemoveDecoy(context.WithValue(t.Context(), installCtx{}, true), r.cfg, maint, yes)
}

func (r *removeHost) state(t *testing.T) decoy.State {
	t.Helper()
	st, err := decoy.LoadState(filepath.Join(r.cfg.Root, decoyState), decoy.Owner{UID: r.s.uid, GID: r.s.gid})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The plan changes nothing, runs nothing and names no decoy; it says what goes and what stays.
func TestRemoveWithoutYesOnlySaysWhatItWouldDo(t *testing.T) {
	r := newRemoveHost(t)
	st, before := r.state(t), snapshot(t, r.cfg.Root)
	got, err := r.remove(t, false)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(snapshot(t, r.cfg.Root), before) || len(r.s.cmds) != 0 {
		t.Fatalf("the plan changed the root or ran %q", r.s.cmds)
	}
	text := strings.Join(got.Lines, "\n")
	for _, d := range st.Decoys {
		if strings.Contains(text, path.Base(d.Path)) {
			t.Fatalf("the plan names decoy %d:\n%s", d.Number, text)
		}
	}
	for _, want := range []string{"stop and disable balistid-decoy.service", "unlock ~/.bashrc, its content kept",
		"remove /" + decoyRules, "remove /" + followDir + " with what is in it", "delete user balistid-decoy",
		"keep group balistid-read"} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if !slices.Equal(r.s.logs, []string{r.s.logs[0]}) || !strings.Contains(r.s.logs[0], `outcome="remove planned"`) {
		t.Errorf("log %q", r.s.logs)
	}
}

// The remove takes what the install made and the user's files stay: the same content, unlocked. The service stops
// before anything else changes, as each later step would alert.
func TestRemoveTakesWhatTheInstallMadeAndNothingElse(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range st.Decoys {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, d.Path)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("decoy %d is still there: %v", d.Number, err)
		}
	}
	for _, n := range append(append(slices.Clone(removeFiles), sharedFiles...), lockConf, decoyDir, followDir, unlockConf, removeConf) {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("/%s is still there: %v", n, err)
		}
	}
	for name, text := range removeStartup {
		b, err := os.ReadFile(filepath.Join(r.cfg.Root, fakeHome, name)) //nolint:gosec // the test's own fake root
		if err != nil || string(b) != text || r.held[path.Join(fakeHome, name)] {
			t.Errorf("~/%s: %q, %v, locked %v", name, b, err, r.held[path.Join(fakeHome, name)])
		}
	}
	if len(r.s.cmds) == 0 || r.s.cmds[0] != "/usr/bin/systemctl disable --now -- balistid-decoy.service" ||
		!slices.Contains(r.s.cmds, "/usr/bin/userdel -- balistid-decoy") {
		t.Errorf("commands %q", r.s.cmds)
	}
	if got.UID != r.s.uid || !strings.Contains(r.s.logs[0], `outcome=removed`) {
		t.Errorf("uid %d, log %q", got.UID, r.s.logs)
	}
	again, err := r.remove(t, true) // nothing left: a second run changes nothing and says so
	if err != nil || len(r.s.cmds) != 0 || !again.Nothing || !slices.Equal(again.Lines, []string{"nothing of the decoy component is installed"}) {
		t.Fatalf("again: %v, %q, %q", err, r.s.cmds, again.Lines)
	}
}

// tmpfiles drops a failed attribute change with exit code 0 (ADR 0099): a lock left on stops the remove before the
// decoys and the state go, and says which; once it comes off, a re-run goes on.
func TestALockLeftOnStopsTheRemove(t *testing.T) {
	r := newRemoveHost(t)
	r.stuck = path.Join(fakeHome, ".zshrc")
	st := r.state(t)
	_, err := r.remove(t, true)
	if err == nil || !strings.Contains(err.Error(), "~/.zshrc: still immutable") || !strings.Contains(r.s.logs[0], `outcome="remove stopped"`) {
		t.Fatalf("err %v, log %q", err, r.s.logs)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, st.Decoys[0].Path)); err != nil {
		t.Fatalf("a decoy went with a lock still on: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, decoyState)); err != nil {
		t.Fatalf("the state went with a lock still on: %v", err)
	}
	r.stuck = ""
	if _, err := r.remove(t, true); err != nil || r.held[r.stuck] {
		t.Fatalf("the re-run: %v", err)
	}
}

// A path tmpfiles left stops the remove with its name, before the user is deleted.
func TestAFileLeftByTmpfilesStopsTheRemove(t *testing.T) {
	r := newRemoveHost(t)
	r.keep = "/" + decoyRules
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), decoyRules+" is still there") ||
		slices.ContainsFunc(r.s.cmds, func(c string) bool { return strings.Contains(c, "userdel") }) {
		t.Fatalf("err %v, commands %q", err, r.s.cmds)
	}
	r.keep = ""
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("the re-run: %v", err)
	}
}

// Every refusal comes before the first change: the root is as it was and no command ran.
func TestARefusedRemoveChangesNothing(t *testing.T) {
	for label, c := range map[string]struct {
		set  func(t *testing.T, r *removeHost, st decoy.State)
		want string
	}{
		"another file where a decoy was": {func(t *testing.T, r *removeHost, st decoy.State) {
			p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
			must(t, os.Remove(p))
			must(t, os.WriteFile(p, []byte("mine\n"), 0o600))
		}, "so it stays: move it away"},
		"a link where a decoy was": {func(t *testing.T, r *removeHost, st decoy.State) {
			p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
			must(t, os.Remove(p))
			must(t, os.Symlink(".bashrc", p))
		}, "is not the file the state records"},
		"a second link to a decoy": {func(t *testing.T, r *removeHost, st decoy.State) {
			p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
			must(t, os.Link(p, p+"-2"))
		}, "is not the file the state records"},
		"the state names .bashrc as a decoy": {func(t *testing.T, r *removeHost, st decoy.State) {
			r.rewriteState(t, func(st *decoy.State) { st.Decoys[0].Path = path.Join(fakeHome, ".bashrc") })
		}, "the installed state"},
		"the state names a user's file as a decoy": {func(t *testing.T, r *removeHost, st decoy.State) {
			p := path.Join(fakeHome, "notes.txt")
			r.put(t, strings.TrimPrefix(p, "/"), []byte("mine\n"), 0o600)
			r.rewriteState(t, func(st *decoy.State) { st.Decoys[0].Path = p })
		}, "has no name the install draws"},
		"the state names another lock": {func(t *testing.T, r *removeHost, st decoy.State) {
			r.rewriteState(t, func(st *decoy.State) { st.Locks = append(st.Locks, path.Join(fakeHome, ".vimrc")) })
		}, "names a lock that is no startup file"},
		"a rules file that is a link": {func(t *testing.T, r *removeHost, st decoy.State) {
			must(t, os.Remove(filepath.Join(r.cfg.Root, persistRules)))
			r.symlink(t, "/etc/shadow", persistRules)
		}, "is not a regular file of root's"},
		"the cursor directory is a link": {func(t *testing.T, r *removeHost, st decoy.State) {
			must(t, os.RemoveAll(filepath.Join(r.cfg.Root, followDir)))
			r.symlink(t, "/home", followDir)
		}, "is not a directory"},
		"the lock list without a state": {func(t *testing.T, r *removeHost, st decoy.State) {
			must(t, os.Remove(filepath.Join(r.cfg.Root, decoyState)))
		}, "is installed without"},
	} {
		t.Run(label, func(t *testing.T) {
			r := newRemoveHost(t)
			c.set(t, r, r.state(t))
			before := snapshot(t, r.cfg.Root)
			_, err := r.remove(t, true)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			if !maps.Equal(snapshot(t, r.cfg.Root), before) || len(r.s.cmds) != 0 || !strings.Contains(r.s.logs[0], `outcome="remove refused"`) {
				t.Fatalf("a refusal changed the root or ran %q; log %q", r.s.cmds, r.s.logs)
			}
		})
	}
}

// rewriteState writes the installed state again as root does, with edit applied; LoadState must still take it.
func (r *removeHost) rewriteState(t *testing.T, edit func(*decoy.State)) {
	t.Helper()
	st := r.state(t)
	edit(&st)
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(r.cfg.Root, decoyState), b, 0o640)) //nolint:gosec // the mode the install writes
}

// A run stopped at any step goes on when run again, to the same end.
func TestARemoveStoppedAtAnyStepGoesOn(t *testing.T) {
	for _, step := range []string{"systemctl", "systemd-tmpfiles", "userdel", "groupdel"} {
		t.Run(step, func(t *testing.T) {
			r := newRemoveHost(t)
			r.s.failCmd = step
			r.groupStays = step == "groupdel"
			if _, err := r.remove(t, true); err == nil {
				t.Fatal("a failed step passed")
			}
			if last := r.s.cmds[len(r.s.cmds)-1]; !strings.Contains(last, "/"+step+" ") {
				t.Fatalf("after the failed %s it ran %q", step, last) // nothing runs after a step that failed
			}
			r.s.failCmd = ""
			if _, err := r.remove(t, true); err != nil {
				t.Fatalf("the re-run: %v", err)
			}
			for _, n := range []string{decoyState, decoyRules, lockConf, unlockConf, removeConf} {
				if _, err := os.Lstat(filepath.Join(r.cfg.Root, n)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("/%s is still there", n)
				}
			}
		})
	}
}

// With the recorder installed, the installer and the signers it shares stay.
func TestTheRecordersSharedFilesStay(t *testing.T) {
	r := newRemoveHost(t)
	r.put(t, recorderTable[0].dest, []byte("collector\n"), 0o755)
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range sharedFiles {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, n)); err != nil {
			t.Errorf("/%s went: %v", n, err)
		}
	}
	if !slices.ContainsFunc(got.Lines, func(l string) bool { return strings.HasPrefix(l, "keep /"+sharedFiles[0]) }) {
		t.Errorf("the plan does not say the shared files stay: %q", got.Lines)
	}
}

// Every name decoyName draws is one the remove takes, and no startup file is.
func TestTheRemoveTakesExactlyTheDrawnNames(t *testing.T) {
	for range 500 {
		if n := decoyName(); !drawnName.MatchString(n) {
			t.Fatalf("drawn %q is not taken", n)
		}
	}
	for _, n := range append(slices.Clone(lockNames), ".ssh", ".git", decoyStems[0]+decoySuffixes[0], decoyStems[0]+"-20261214"+decoySuffixes[0]+".bak") {
		if drawnName.MatchString(n) {
			t.Errorf("%q is taken", n)
		}
	}
}

// The remove runs exactly these commands with exactly these lines for tmpfiles, and logs one decision: a step dropped,
// added or reordered, or a line tmpfiles reads otherwise, fails here.
func TestTheRemoveRunsExactlyItsSteps(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	head := "# Balistid Blue: balistid-install remove decoy (ADR 0103).\n"
	unlock := head + "r /" + lockConf + "\nh " + fakeHome + "/.zshrc - - - - -i\nh " + fakeHome + "/.bashrc - - - - -i\n"
	remove := head
	for _, f := range removeFiles {
		remove += "r /" + f + "\n"
	}
	remove += "R /" + decoyDir + "\nR /" + followDir + "\n"
	shared := head + "r /" + sharedFiles[0] + "\nr /" + sharedFiles[1] + "\n"
	if !slices.Equal(r.confs, []string{unlock, remove, shared}) {
		t.Errorf("tmpfiles read %q\nwant %q", r.confs, []string{unlock, remove, shared})
	}
	want := []string{"/usr/bin/systemctl disable --now -- balistid-decoy.service",
		"/usr/bin/systemd-tmpfiles --create --remove /" + unlockConf, "/usr/bin/systemd-tmpfiles --remove /" + removeConf,
		"/usr/bin/systemctl daemon-reload", "/usr/bin/userdel -- balistid-decoy", "/usr/bin/systemd-tmpfiles --remove /" + removeConf}
	if !slices.Equal(r.s.cmds, want) {
		t.Errorf("commands %q\nwant %q", r.s.cmds, want)
	}
	lines := []string{"stop and disable balistid-decoy.service", "remove /" + lockConf, "unlock ~/.zshrc, its content kept",
		"unlock ~/.bashrc, its content kept", "remove " + strconv.Itoa(len(st.Decoys)) + " decoys from the home, each the file the state records"}
	for _, f := range removeFiles {
		lines = append(lines, "remove /"+f)
	}
	lines = append(lines, "remove /"+decoyDir+" with what is in it", "remove /"+followDir+" with what is in it",
		"delete user balistid-decoy", "remove /"+sharedFiles[0]+", last: no other component uses it",
		"remove /"+sharedFiles[1]+", last: no other component uses it", "keep group balistid-read: Laurel and the recorder read with it")
	if !slices.Equal(got.Lines, lines) || got.Home != fakeHome {
		t.Errorf("plan %q\nwant %q; home %q", got.Lines, lines, got.Home)
	}
	if len(r.s.logs) != 1 || !strings.Contains(r.s.logs[0], "component=decoy") {
		t.Errorf("log %q", r.s.logs)
	}
}

// A run after a stop that already took the state and the lock list goes on by the fixed names; the decoys it no longer
// knows stay, and the plan says nothing of them.
func TestARemoveWithoutAStateTakesTheFixedNames(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	must(t, os.Remove(filepath.Join(r.cfg.Root, decoyState)))
	must(t, os.Remove(filepath.Join(r.cfg.Root, lockConf)))
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(got.Lines, func(l string) bool { return strings.Contains(l, "decoys") || strings.HasPrefix(l, "unlock") }) ||
		len(r.confs) != 2 {
		t.Errorf("plan %q, %d confs", got.Lines, len(r.confs))
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, st.Decoys[0].Path)); err != nil {
		t.Errorf("a decoy no state names went: %v", err)
	}
}

// What the steps leave stops the remove before the next: the lock list tmpfiles kept, a lock it cannot tell, a conf
// it cannot write, a failed tmpfiles, and a decoy swapped for another file since the checks.
func TestEachStepIsCheckedBeforeTheNext(t *testing.T) {
	for label, c := range map[string]struct {
		set  func(t *testing.T, r *removeHost, st decoy.State)
		want string
		gone bool // the decoys went
	}{
		"the lock list stays": {func(t *testing.T, r *removeHost, _ decoy.State) { r.keep = "/" + lockConf },
			"balistid-lock.conf is still there after tmpfiles", false},
		"a lock cannot be told": {func(t *testing.T, r *removeHost, _ decoy.State) {
			r.cfg.Immutable = func(string) (bool, error) { return false, errors.New("ioctl") }
		}, "still immutable after tmpfiles", false},
		"the unlock conf cannot be written": {func(t *testing.T, r *removeHost, _ decoy.State) {
			r.mkdir(t, unlockConf, 0o755)
		}, "step /" + unlockConf, false},
		"tmpfiles fails on the files": {func(t *testing.T, r *removeHost, _ decoy.State) {
			inner := r.cfg.Run
			r.cfg.Run = func(ctx context.Context, argv []string) error {
				if slices.Contains(argv, "/"+removeConf) {
					return errors.New("exit status 1")
				}
				return inner(ctx, argv)
			}
		}, "exit status 1", true},
		"a decoy swapped since the checks": {func(t *testing.T, r *removeHost, st decoy.State) {
			inner := r.cfg.Run
			r.cfg.Run = func(ctx context.Context, argv []string) error {
				if slices.Contains(argv, "/"+unlockConf) {
					p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
					must(t, os.Remove(p))
					must(t, os.WriteFile(p, []byte("mine\n"), 0o600))
				}
				return inner(ctx, argv)
			}
		}, "so it stays: move it away", false},
	} {
		t.Run(label, func(t *testing.T) {
			r := newRemoveHost(t)
			st := r.state(t)
			c.set(t, r, st)
			_, err := r.remove(t, true)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(r.s.logs[0], `outcome="remove stopped"`) {
				t.Fatalf("err %v, want %q; log %q", err, c.want, r.s.logs)
			}
			_, err = os.Lstat(filepath.Join(r.cfg.Root, st.Decoys[len(st.Decoys)-1].Path))
			if gone := errors.Is(err, os.ErrNotExist); gone != c.gone {
				t.Errorf("the last decoy gone: %v, want %v", gone, c.gone)
			}
			if _, err := os.Lstat(filepath.Join(r.cfg.Root, decoyState)); err != nil {
				t.Errorf("the state went: %v", err)
			}
			if slices.ContainsFunc(r.s.cmds, func(c string) bool { return strings.Contains(c, "userdel") }) {
				t.Errorf("the user went: %q", r.s.cmds)
			}
		})
	}
}

// More refusals before the first change: what the remove runs and where it writes must be root's alone, and the state
// must be one the install wrote.
func TestTheRemoveRefusesWhatIsNotRoots(t *testing.T) {
	for label, c := range map[string]struct {
		set  func(t *testing.T, r *removeHost)
		want string
	}{
		"userdel others may write": {func(t *testing.T, r *removeHost) { r.chmod(t, "usr/bin/userdel", 0o777) },
			"is not an executable regular file of root's"},
		"/run others may write":    {func(t *testing.T, r *removeHost) { r.chmod(t, "run", 0o777) }, "writable by group or other"},
		"rules.d others may write": {func(t *testing.T, r *removeHost) { r.chmod(t, rulesDir, 0o777) }, "writable by group or other"},
		"/var/lib others may write": {func(t *testing.T, r *removeHost) { r.chmod(t, "var/lib", 0o777) },
			"writable by group or other"},
		"the lock list is a link": {func(t *testing.T, r *removeHost) {
			must(t, os.Remove(filepath.Join(r.cfg.Root, lockConf)))
			r.symlink(t, "/etc/passwd", lockConf)
		}, "is not a regular file of root's"},
		"the unit is a link": {func(t *testing.T, r *removeHost) {
			must(t, os.Remove(filepath.Join(r.cfg.Root, decoyUnit)))
			r.symlink(t, "/etc/passwd", decoyUnit)
		}, "is not a regular file of root's"},
		"a state that is not the install's": {func(t *testing.T, r *removeHost) {
			must(t, os.WriteFile(filepath.Join(r.cfg.Root, decoyState), []byte("{"), 0o640)) //nolint:gosec // as the install
		}, "the installed state"},
		"no group for the state": {func(t *testing.T, r *removeHost) { r.s.groupMade = false }, "no group balistid-decoy"},
	} {
		t.Run(label, func(t *testing.T) {
			r := newRemoveHost(t)
			c.set(t, r)
			before := snapshot(t, r.cfg.Root)
			_, err := r.remove(t, true)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			if !maps.Equal(snapshot(t, r.cfg.Root), before) || len(r.s.cmds) != 0 || !strings.Contains(r.s.logs[0], `outcome="remove refused"`) {
				t.Fatalf("a refusal changed the root or ran %q; log %q", r.s.cmds, r.s.logs)
			}
		})
	}
}

// A userdel that left the service's group: the plan says the group goes, and --yes takes it (code review on a647fa9).
func TestAGroupLeftWithoutItsUserIsNamedAndGoes(t *testing.T) {
	r := newRemoveHost(t)
	r.groupStays = true
	r.s.failCmd = "groupdel"
	if _, err := r.remove(t, true); err == nil {
		t.Fatal("a failed groupdel passed")
	}
	r.s.failCmd = ""
	plan, err := r.remove(t, false)
	if err != nil || plan.Nothing || !slices.Equal(plan.Lines, []string{"delete group balistid-decoy",
		"remove /" + sharedFiles[0] + ", last: no other component uses it", "remove /" + sharedFiles[1] + ", last: no other component uses it",
		"keep group balistid-read: Laurel and the recorder read with it"}) {
		t.Fatalf("plan %q, %v", plan.Lines, err)
	}
	if _, err := r.remove(t, true); err != nil || !slices.Equal(r.s.cmds, []string{"/usr/bin/systemctl daemon-reload",
		"/usr/bin/groupdel -- balistid-decoy", "/usr/bin/systemd-tmpfiles --remove /" + removeConf}) {
		t.Fatalf("%v, commands %q", err, r.s.cmds)
	}
}

// The checks open each decoy, which its rule records: a running service would alert on the remove's own checks, so
// the remove refuses before them, plan or not (critic on 4fdafed, MED).
func TestARunningServiceIsStoppedFirst(t *testing.T) {
	for _, yes := range []bool{false, true} {
		r := newRemoveHost(t)
		r.s.after["balistid-decoy.service"] = map[string]string{"ActiveState": "active"} // the install reloaded
		before := snapshot(t, r.cfg.Root)
		_, err := r.remove(t, yes)
		if err == nil || !strings.Contains(err.Error(), "is active: stop it first") || len(r.s.cmds) != 0 ||
			!maps.Equal(snapshot(t, r.cfg.Root), before) {
			t.Fatalf("yes %v: %v, commands %q", yes, err, r.s.cmds)
		}
	}
}

// Arch's audit package ships /etc/audit/auditd.conf: it is no sign of the recorder, so the installer and the signers
// still go (critic on 4fdafed, MED).
func TestAuditdConfIsNoRecorder(t *testing.T) {
	r := newRemoveHost(t)
	r.mkdir(t, "etc/audit", 0o755)
	r.put(t, auditdConf, []byte("log_format = ENRICHED\n"), 0o640)
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	for _, n := range sharedFiles {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("/%s stays: %v", n, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, auditdConf)); err != nil {
		t.Errorf("the audit package's file went: %v", err)
	}
}

// A run stopped at the reload reloads when run again (critic on 4fdafed).
func TestARunStoppedAtTheReloadReloadsAgain(t *testing.T) {
	r := newRemoveHost(t)
	inner := r.cfg.Run
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if slices.Contains(argv, "daemon-reload") {
			r.s.cmds = append(r.s.cmds, strings.Join(argv, " "))
			return errors.New("exit status 1")
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); err == nil {
		t.Fatal("a failed reload passed")
	}
	r.cfg.Run = inner
	if _, err := r.remove(t, true); err != nil || !slices.Contains(r.s.cmds, "/usr/bin/systemctl daemon-reload") {
		t.Fatalf("the re-run: %v, commands %q", err, r.s.cmds)
	}
}

// A remove for a user whose home holds none of the decoys refuses, as the install does: it would forget them with the
// state (critic on 4fdafed). A lock no longer in the home is named in the plan, with what root does about it.
func TestDecoysOfAnotherHomeRefuseAndAMovedLockIsNamed(t *testing.T) {
	r := newRemoveHost(t)
	r.rewriteState(t, func(st *decoy.State) {
		st.Decoys[0].Path = path.Join(path.Dir(fakeHome), "someone-else", path.Base(st.Decoys[0].Path))
	})
	if _, err := r.remove(t, false); err == nil || !strings.Contains(err.Error(), "is not in the home of user") {
		t.Fatalf("err %v", err)
	}
	r = newRemoveHost(t)
	must(t, os.Rename(filepath.Join(r.cfg.Root, fakeHome, ".zshrc"), filepath.Join(r.cfg.Root, fakeHome, "zshrc.old")))
	got, err := r.remove(t, false)
	want := "~/.zshrc is not there: if you moved it, as root take its lock off: chattr -i <where it is now>"
	if err != nil || !slices.Contains(got.Lines, want) {
		t.Fatalf("%v, plan %q", err, got.Lines)
	}
}

// A --yes run with nothing installed logs that, not a removal (critic on 4fdafed).
func TestNothingToRemoveIsLoggedSo(t *testing.T) {
	r := newRemoveHost(t)
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.remove(t, true); err != nil || !strings.Contains(r.s.logs[0], `outcome="nothing to remove"`) {
		t.Fatalf("%v, log %q", err, r.s.logs)
	}
}

// Install, then remove: the root is as before the install but for the directories the install made, which the sensor
// shares, and the signers, which go with the last component. A file the install's table gains and the remove's list
// misses fails here (critic on 4fdafed: removeFiles was a copy of the table).
func TestRemoveLeavesTheRootAsBeforeTheInstall(t *testing.T) {
	h, s := newDecoyHost(t)
	for name, text := range removeStartup {
		h.put(t, path.Join(strings.TrimPrefix(fakeHome, "/"), name), []byte(text), 0o644)
	}
	h.mkdir(t, "run", 0o755)
	for _, p := range removePrograms {
		h.put(t, p, []byte("#!/bin/sh\n"), 0o755)
	}
	before := snapshot(t, h.cfg.Root)
	r := adoptRemoveHost(t, h, s)
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	after := snapshot(t, h.cfg.Root)
	for p, e := range before {
		if after[p] != e && !strings.HasSuffix(p, "/"+signersName) {
			t.Errorf("%s: %q before the install, %q after the remove", strings.TrimPrefix(p, h.cfg.Root), e, after[p])
		}
	}
	for p, e := range after {
		if _, ok := before[p]; !ok && !slices.Contains(decoyComponent.created, strings.TrimPrefix(p, h.cfg.Root+"/")) {
			t.Errorf("%s %q is left", strings.TrimPrefix(p, h.cfg.Root), e)
		}
	}
}
