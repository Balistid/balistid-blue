package install

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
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
	nssDown    bool     // every lookup fails with an error that is not passwd's or group's "unknown"
	groupDown  bool     // group lookups alone fail so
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
	h.cfg.ImmutableBit = h.cfg.Immutable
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
	lookupUser, lookupGroup := h.cfg.LookupUser, h.cfg.LookupGroup
	h.cfg.LookupUser = func(name string) (int, error) { // as os/user answers: UnknownUserError for absence alone
		uid, err := lookupUser(name)
		switch {
		case r.nssDown:
			return 0, errors.New("look up " + name + ": nss: connection refused")
		case name == decoyGroup && r.userGone || err != nil:
			return 0, fmt.Errorf("look up %s: %w", name, user.UnknownUserError(name))
		}
		return uid, nil
	}
	h.cfg.LookupGroup = func(name string) (int, error) {
		gid, err := lookupGroup(name)
		switch {
		case r.nssDown || r.groupDown:
			return 0, errors.New("look up " + name + ": nss: connection refused")
		case err != nil:
			return 0, fmt.Errorf("look up %s: %w", name, user.UnknownGroupError(name))
		}
		return gid, nil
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
		"delete group balistid-read"} {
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
	if err != nil || len(r.s.cmds) != 0 || !again.Nothing || !slices.Equal(again.Lines, []string{"nothing of the decoy component is installed", noStateLine}) {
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

// With the recorder or the cage installed, the installer and the signers they share stay: the cage's remove needs
// the installer, its next install the signers (ADR 0105).
func TestTheRecordersSharedFilesStay(t *testing.T) {
	for label, other := range map[string]string{"recorder": recorderTable[0].dest, "cage record": cageRecord,
		"cage state": cageState + "/setup"} {
		t.Run(label, func(t *testing.T) {
			r := newRemoveHost(t)
			r.mkdir(t, "usr/local/bin", 0o755)
			r.mkdir(t, cageState, 0o700)
			if label != "cage state" {
				must(t, os.Remove(filepath.Join(r.cfg.Root, cageState)))
			}
			r.put(t, other, []byte("other component\n"), 0o755)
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
		})
	}
}

// Every name decoyName draws is one the remove takes, and no startup file is.
func TestTheRemoveTakesExactlyTheDrawnNames(t *testing.T) {
	for range 500 {
		if n := decoyName(); !drawnName.MatchString(n) {
			t.Fatalf("drawn %q is not taken", n)
		}
	}
	// What earlier installs drew, as the parts stood then: their decoys are on hosts today.
	for _, s := range []string{"-key.pem", "_token", ".key", "-credentials", "_secret.txt", "-api-key", "_rsa", "_ed25519",
		"-keys.json", ".env.bak", "-token.txt", "_private.pem"} {
		for _, n := range []string{"." + decoyStems[0] + s, decoyStems[0] + "-20261201" + s} { // no tag before 55eb8ca
			if !drawnName.MatchString(n) {
				t.Errorf("legacy %q is not taken", n)
			}
		}
	}
	// Without a tag only a legacy name was drawn (critic on 82374f2, F2).
	for _, n := range append(slices.Clone(lockNames), ".ssh", ".git", "aws-20261214-key.pem.bak.bak", "aws-20261214_token.bak",
		"aws-key.pem.bak", "prod-credentials.bak", ".db_rsa.old", "docker-secrets.yaml", "aws-credentials.csv") {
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
	signers, installer := head+"r /"+sharedFiles[1]+"\n", head+"r /"+sharedFiles[0]+"\n"
	if !slices.Equal(r.confs, []string{unlock, remove, signers, installer}) {
		t.Errorf("tmpfiles read %q\nwant %q", r.confs, []string{unlock, remove, signers, installer})
	}
	want := []string{"/usr/bin/systemctl disable --now -- balistid-decoy.service",
		"/usr/bin/systemd-tmpfiles --create --remove /" + unlockConf, "/usr/bin/systemd-tmpfiles --remove /" + removeConf,
		"/usr/bin/systemctl daemon-reload", "/usr/bin/userdel -- balistid-decoy", "/usr/bin/groupdel -- balistid-read",
		"/usr/bin/systemd-tmpfiles --remove /" + removeConf, "/usr/bin/systemd-tmpfiles --remove /" + removeConf}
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
		"remove /"+sharedFiles[1]+", last: no other component uses it", "delete group balistid-read")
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
	if slices.ContainsFunc(got.Lines, func(l string) bool { return strings.Contains(l, "remove 4 decoys") || strings.HasPrefix(l, "unlock") }) ||
		!slices.Contains(got.Lines, "no installed state: decoys a stopped first install drew, if any, are not known and stay in the home") ||
		len(r.confs) != 3 {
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
		"a lock cannot be told after tmpfiles": {func(t *testing.T, r *removeHost, _ decoy.State) {
			asked := map[string]bool{} // the plan's statx answers, the check after tmpfiles fails
			inner := r.cfg.ImmutableBit
			r.cfg.ImmutableBit = func(p string) (bool, error) {
				if asked[p] {
					return false, errors.New("statx")
				}
				asked[p] = true
				return inner(p)
			}
		}, "still immutable after tmpfiles", false},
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
			// The state goes with its decoys, so a run again never counts a decoy it took as moved (critic on 5b62ff4).
			if _, err := os.Lstat(filepath.Join(r.cfg.Root, decoyState)); errors.Is(err, os.ErrNotExist) != c.gone {
				t.Errorf("the state gone: %v, want %v", err, c.gone)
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
		"delete group balistid-read",
		"no installed state: decoys a stopped first install drew, if any, are not known and stay in the home"}) {
		t.Fatalf("plan %q, %v", plan.Lines, err)
	}
	if _, err := r.remove(t, true); err != nil || !slices.Equal(r.s.cmds, []string{"/usr/bin/systemctl daemon-reload",
		"/usr/bin/groupdel -- balistid-decoy", "/usr/bin/groupdel -- balistid-read", "/usr/bin/systemd-tmpfiles --remove /" + removeConf,
		"/usr/bin/systemd-tmpfiles --remove /" + removeConf}) {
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

// A lookup that fails otherwise than with "unknown" is no absence: before any change it refuses, and after userdel it
// stops the remove rather than report the account gone (Codex on 79522ea, HIGH).
func TestALookupFailureIsNoAbsentAccount(t *testing.T) {
	r := newRemoveHost(t)
	r.nssDown = true
	before := snapshot(t, r.cfg.Root)
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "nss: connection refused") ||
		len(r.s.cmds) != 0 || !maps.Equal(snapshot(t, r.cfg.Root), before) {
		t.Fatalf("plan with the lookup down: %v, commands %q", err, r.s.cmds)
	}
	r = newRemoveHost(t) // without a state the plan asks passwd itself
	must(t, os.Remove(filepath.Join(r.cfg.Root, decoyState)))
	must(t, os.Remove(filepath.Join(r.cfg.Root, lockConf)))
	r.nssDown = true
	if _, err := r.remove(t, false); err == nil || !strings.Contains(err.Error(), "cannot tell whether user balistid-decoy exists") {
		t.Fatalf("plan without a state, the lookup down: %v", err)
	}
	r = newRemoveHost(t)
	inner := r.cfg.Run
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		err := inner(ctx, argv)
		if path.Base(argv[0]) == "userdel" {
			r.nssDown = true
		}
		return err
	}
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "step userdel") ||
		!strings.Contains(r.s.logs[0], `outcome="remove stopped"`) {
		t.Fatalf("after userdel with the lookup down: %v, log %q", err, r.s.logs)
	}
}

// A running service refuses before any decoy is checked: a decoy another file replaced shows no error of its own.
func TestARunningServiceRefusesBeforeAnyDecoyIsOpened(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
	must(t, os.Remove(p))
	must(t, os.WriteFile(p, []byte("mine\n"), 0o600))
	r.s.after["balistid-decoy.service"] = map[string]string{"ActiveState": "active"}
	if _, err := r.remove(t, false); err == nil || !strings.Contains(err.Error(), "stop it first") ||
		strings.Contains(err.Error(), "decoy 1") {
		t.Fatalf("err %v", err)
	}
}

// The signers go, checked gone, before the installer: a stop there keeps the installer to run again.
func TestTheInstallerOutlivesTheSigners(t *testing.T) {
	r := newRemoveHost(t)
	r.keep = "/" + sharedFiles[1]
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), signersName+" is still there") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, sharedFiles[0])); err != nil {
		t.Fatalf("the installer went before the signers: %v", err)
	}
	r.keep = ""
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("the re-run: %v", err)
	}
}

// A tmpfiles file a stopped run left in /run is work the plan names and the run removes; a directory there refuses
// before any change (Codex on 79522ea).
func TestAStoppedRunsFileInRunIsCleanedAndADirectoryRefuses(t *testing.T) {
	r := newRemoveHost(t)
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	r.put(t, removeConf, []byte("r /etc/whatever\n"), 0o600)
	got, err := r.remove(t, true)
	if err != nil || got.Nothing || !slices.Contains(got.Lines, "remove /"+removeConf+", left by a run that stopped") {
		t.Fatalf("%v, plan %q", err, got.Lines)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, removeConf)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the left file stays: %v", err)
	}
	r = newRemoveHost(t)
	r.mkdir(t, unlockConf, 0o755)
	before := snapshot(t, r.cfg.Root)
	if _, err := r.remove(t, true); err == nil || len(r.s.cmds) != 0 || !maps.Equal(snapshot(t, r.cfg.Root), before) {
		t.Fatalf("a directory at the conf: %v, commands %q", err, r.s.cmds)
	}
}

// A decoy an install before 55eb8ca drew, stem and suffix with no tag, is still removed when its identity matches.
func TestALegacyDecoyNameIsRemoved(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	old := path.Join(fakeHome, "."+decoyStems[0]+legacySuffixes[0])
	must(t, os.Rename(filepath.Join(r.cfg.Root, st.Decoys[0].Path), filepath.Join(r.cfg.Root, old)))
	fi, err := os.Lstat(filepath.Join(r.cfg.Root, old))
	must(t, err)
	s := fi.Sys().(*syscall.Stat_t) //nolint:forcetypeassert // Linux
	r.rewriteState(t, func(st *decoy.State) {
		st.Decoys[0].Path, st.Decoys[0].CtimeSec, st.Decoys[0].CtimeNsec = old, s.Ctim.Sec, s.Ctim.Nsec
	})
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, old)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the legacy decoy stays: %v", err)
	}
}

// A lock path whose file holds no +i is not unlocked and not counted: the plan says how to find the locked file, as
// one put there after the locked file moved would otherwise read as done (Codex on 79522ea, HIGH 1, lead's decision).
func TestAnUnheldLockIsNamedNotCounted(t *testing.T) {
	r := newRemoveHost(t)
	r.held[path.Join(fakeHome, ".zshrc")] = false
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(got.Lines, func(l string) bool {
		return strings.HasPrefix(l, "~/.zshrc holds no lock now") && strings.Contains(l, "lsattr -aR ~")
	}) || slices.Contains(got.Lines, "unlock ~/.zshrc, its content kept") || strings.Contains(r.confs[0], ".zshrc") {
		t.Fatalf("plan %q, unlock conf %q", got.Lines, r.confs[0])
	}
}

// tmpfiles sets +i by path at boot also on a startup file the user gave a second name: the remove takes that bit off
// and checks it off, where the held-lock question (one link) would call it no lock and leave it (Codex on 4ee3cd9, F1).
func TestALockWithASecondNameIsUnlocked(t *testing.T) {
	r := newRemoveHost(t)
	p := filepath.Join(r.cfg.Root, fakeHome, ".bashrc")
	must(t, os.Link(p, p+".bak"))
	r.cfg.Immutable = func(string) (bool, error) { return false, errors.New("decoy: 2 links") }
	got, err := r.remove(t, true)
	if err != nil || !slices.Contains(got.Lines, "unlock ~/.bashrc, its content kept") || r.held[path.Join(fakeHome, ".bashrc")] {
		t.Fatalf("%v, plan %q, still held %v", err, got.Lines, r.held[path.Join(fakeHome, ".bashrc")])
	}
}

// Without a state and with the user there, a failing group lookup still refuses before any change (Codex on 4ee3cd9,
// F2): groupdel would follow userdel.
func TestAFailingGroupLookupRefusesWithTheUserThere(t *testing.T) {
	r := newRemoveHost(t)
	must(t, os.Remove(filepath.Join(r.cfg.Root, decoyState)))
	must(t, os.Remove(filepath.Join(r.cfg.Root, lockConf)))
	r.groupDown = true
	before := snapshot(t, r.cfg.Root)
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "cannot tell whether group") ||
		len(r.s.cmds) != 0 || !maps.Equal(snapshot(t, r.cfg.Root), before) {
		t.Fatalf("%v, commands %q", err, r.s.cmds)
	}
}

// With nothing installed and no state, the plan still says decoys of a stopped first install stay (Codex on 4ee3cd9, F7).
func TestNothingInstalledStillSaysUnknownDecoysStay(t *testing.T) {
	r := newRemoveHost(t)
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	got, err := r.remove(t, false)
	if err != nil || !got.Nothing || !slices.Contains(got.Lines, noStateLine) {
		t.Fatalf("%v, plan %q", err, got.Lines)
	}
}

// What tmpfiles locks at a lock's path, the remove unlocks: a directory put there (after the user moved ~/.ssh) is
// unlocked and checked off; a link, which tmpfiles never locks, is named and blocks nothing (Codex on 63d0037).
func TestADirectoryAtALockIsUnlockedAndALinkIsNamed(t *testing.T) {
	r := newRemoveHost(t)
	must(t, os.Remove(filepath.Join(r.cfg.Root, fakeHome, ".zshrc")))
	r.mkdir(t, path.Join(strings.TrimPrefix(fakeHome, "/"), ".zshrc"), 0o755)
	must(t, os.Remove(filepath.Join(r.cfg.Root, fakeHome, ".bashrc")))
	r.symlink(t, ".profile", path.Join(strings.TrimPrefix(fakeHome, "/"), ".bashrc"))
	got, err := r.remove(t, true)
	if err != nil || !slices.Contains(got.Lines, "unlock ~/.zshrc, its content kept") || r.held[path.Join(fakeHome, ".zshrc")] ||
		!slices.ContainsFunc(got.Lines, func(l string) bool { return strings.HasPrefix(l, "~/.bashrc holds no lock now") }) ||
		strings.Contains(r.confs[0], ".bashrc") {
		t.Fatalf("%v, plan %q, unlock conf %q", err, got.Lines, r.confs[0])
	}
}

// overSensor makes the remove host one over the sensor: the sensor's files in place of the recorder's rules, auditd
// enabled and the dirs the installs made recorded, plugins.d holding a file of the host's own.
func overSensor(t *testing.T, r *removeHost) {
	t.Helper()
	must(t, os.Remove(filepath.Join(r.cfg.Root, rulesDir, "balistid.rules")))
	r.mkdir(t, "etc/audit/plugins.d", 0o750)
	r.mkdir(t, "etc/laurel", 0o755)
	for _, f := range sensorTable[:3] {
		r.put(t, f.dest, []byte(f.name+"\n"), f.mode)
	}
	r.put(t, "etc/balistid/other", []byte("the host's\n"), 0o644)
	r.put(t, augenrulesFiles[0], []byte("-D\n"), 0o640)
	r.put(t, madeFile, []byte(madeSensor+"\ndir usr/local/lib/balistid\ndir etc/balistid\ndir etc/laurel\ngen "+augenrulesFiles[0]+
		"\ngen "+augenrulesFiles[1]+"\n"+madeEnabled+"\n"), 0o644)
}

// Over the sensor the remove takes the sensor's files, disables auditd the sensor enabled, deletes the group Laurel
// read with and each empty directory an install made; a directory holding the host's own file stays (ADR 0104).
func TestRemoveOverTheSensorTakesBackWhatTheInstallsMade(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	got, err := r.remove(t, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"remove /" + sensorTable[0].dest,
		"auditd.service stays enabled: if this host did not run it before the sensor, systemctl disable auditd.service " +
			"before the reboot, or auditd writes /etc/audit/audit.rules again",
		"delete group balistid-read", "remove /etc/balistid if it is empty: an install made it",
		"kept /etc/balistid: it holds what no install of this component made",
		"remove /" + augenrulesFiles[0] + ": augenrules wrote it at a boot after the sensor's install"} {
		if !slices.Contains(got.Lines, want) {
			t.Errorf("no line %q in %q", want, got.Lines)
		}
	}
	if !slices.Contains(r.s.cmds, "/usr/bin/groupdel -- balistid-read") {
		t.Errorf("did not run groupdel: %q", r.s.cmds)
	}
	// No link tells what the host had before: the remove never disables auditd (Codex reply round on 4c0fa0b).
	if slices.ContainsFunc(r.s.cmds, func(c string) bool { return strings.Contains(c, "auditd") }) {
		t.Errorf("a command on auditd: %q", r.s.cmds)
	}
	for _, gone := range []string{sensorTable[0].dest, sensorTable[1].dest, sensorTable[2].dest, madeFile, "etc/laurel",
		"usr/local/lib/balistid", augenrulesFiles[0]} {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("/%s is still there: %v", gone, err)
		}
	}
	for _, stays := range []string{"etc/balistid/other", rulesDir, "etc/audit/plugins.d"} { // the host's, audit's
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, stays)); err != nil {
			t.Errorf("/%s went: %v", stays, err)
		}
	}
}

// With the cage installed the sensor stays with the installer the cage's remove needs, and the plan says so and how to
// take it: after the cage is gone, the same remove does.
func TestRemoveOverTheSensorWaitsForTheCage(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	r.mkdir(t, "usr/local/bin", 0o755)
	r.put(t, cageScript, []byte("the cage\n"), 0o755)
	r.put(t, cageRecord, []byte("the cage's record\n"), 0o644)
	for range 2 { // the second run finds no decoys and says the same (critic on 68d75e8, F3)
		got, err := r.remove(t, true)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(got.Lines, "\n")
		if !strings.Contains(text, ": the cage uses them\nkeep the sensor, if one is installed, and group balistid-read: first "+
			"/usr/local/lib/balistid/balistid-install remove cage --yes, then this remove again takes them") ||
			strings.Contains(text, "recorder") {
			t.Errorf("the plan: %q", got.Lines)
		}
	}
	sensor := []string{sensorTable[0].dest, sensorTable[1].dest, sensorTable[2].dest, madeFile, sharedFiles[0]}
	for _, f := range sensor {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, f)); err != nil {
			t.Errorf("/%s went while the cage is installed: %v", f, err)
		}
	}
	must(t, os.Remove(filepath.Join(r.cfg.Root, cageRecord))) // the script left is another program's cage now: it keeps nothing
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("the remove after the cage's: %v", err)
	}
	for _, f := range sensor {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("/%s is still there: %v", f, err)
		}
	}
}

// With the recorder and the cage both installed the plan names the recorder: the cage's remove would free nothing.
func TestTheRecorderKeepsBeforeTheCage(t *testing.T) {
	r := newRemoveHost(t)
	r.put(t, cageRecord, []byte("the cage's record\n"), 0o644)
	r.put(t, recorderTable[0].dest, []byte("the recorder\n"), 0o755)
	got, err := r.remove(t, false)
	if text := strings.Join(got.Lines, "\n"); err != nil || !strings.Contains(text, ": the recorder uses them") ||
		strings.Contains(text, "remove cage") {
		t.Fatalf("%v, %q", err, got.Lines)
	}
}

// A made file with a line no install writes refuses before any change: the remove takes back only what it knows.
func TestAForeignMadeLineRefuses(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	r.put(t, madeFile, []byte("dir etc\n"), 0o644)
	before := snapshot(t, r.cfg.Root)
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "no line an install writes") ||
		len(r.s.cmds) != 0 || !maps.Equal(snapshot(t, r.cfg.Root), before) {
		t.Fatalf("%v, commands %q", err, r.s.cmds)
	}
}

// A decoy the user moved away stays where it went; the remove takes the rest, then fails with the count, never a name
// or path (Product's bar M1, ADR 0085).
func TestADecoyMovedAwayEndsTheRemoveWithACount(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	moved := filepath.Join(r.cfg.Root, fakeHome, "old-stuff")
	must(t, os.Rename(filepath.Join(r.cfg.Root, st.Decoys[0].Path), moved))
	got, err := r.remove(t, true)
	if !errors.Is(err, ErrDecoysAway) || !strings.Contains(err.Error(), "1 of them") {
		t.Fatalf("err %v", err)
	}
	text := strings.Join(got.Lines, "\n") + err.Error()
	if !strings.Contains(text, "1 decoys are not where the install put them") {
		t.Errorf("no count in %q", got.Lines)
	}
	for _, d := range st.Decoys {
		if strings.Contains(text, path.Base(d.Path)) {
			t.Errorf("names decoy %d: %s", d.Number, text)
		}
	}
	if _, err := os.Lstat(moved); err != nil {
		t.Errorf("the moved decoy went: %v", err)
	}
	if !slices.Contains(r.s.cmds, "/usr/bin/userdel -- balistid-decoy") {
		t.Errorf("the rest was not removed: %q", r.s.cmds)
	}
}

// A run stopped after the decoys went, run again, counts none of them as moved away: the state went with them (critic
// on 5b62ff4).
func TestARunAgainAfterTheDecoysWentCountsNoneAway(t *testing.T) {
	r := newRemoveHost(t)
	inner, failed := r.cfg.Run, false
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if !failed && slices.Contains(argv, "/"+removeConf) {
			failed = true
			return errors.New("exit status 1")
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); err == nil {
		t.Fatal("the stopped run passed")
	}
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("run again: %v", err)
	}
}

// The directories the installs made go before the made file that names them: a run stopped at the made file has
// them gone already, never a made file gone with its directories left (critic on 5b62ff4).
func TestTheMadeDirectoriesGoBeforeTheMadeFile(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	inner := r.cfg.Run
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if slices.Contains(argv, "/"+removeConf) {
			if b, _ := os.ReadFile(filepath.Join(r.cfg.Root, removeConf)); strings.Contains(string(b), "r /"+madeFile+"\n") {
				return errors.New("exit status 1")
			}
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); err == nil {
		t.Fatal("the stopped run passed")
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, "etc/laurel")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("/etc/laurel is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, madeFile)); err != nil {
		t.Errorf("the made file went: %v", err)
	}
}

// A groupdel that left the group Laurel reads with stops the remove: gone is checked, not assumed.
func TestTheReadGroupLeftByGroupdelStops(t *testing.T) {
	r := newRemoveHost(t)
	inner := r.cfg.LookupGroup
	r.cfg.LookupGroup = func(name string) (int, error) {
		if name == readGroup {
			return 0, nil
		}
		return inner(name)
	}
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "balistid-read is still there") {
		t.Fatalf("%v", err)
	}
}

// A host with no recorder whose own Laurel configuration made the sensor refuse: no made file says a sensor install ran,
// so the remove of the decoys leaves that configuration (Codex CRIT on 3095a50).
func TestRemoveKeepsAHostsOwnLaurelWhereNoSensorRan(t *testing.T) {
	r := newRemoveHost(t)
	must(t, os.Remove(filepath.Join(r.cfg.Root, rulesDir, "balistid.rules")))
	r.mkdir(t, "etc/audit/plugins.d", 0o750)
	r.mkdir(t, "etc/laurel", 0o755)
	for _, f := range laurelFiles {
		r.put(t, f, []byte("the host's\n"), 0o644)
	}
	if _, err := r.remove(t, true); err != nil {
		t.Fatal(err)
	}
	for _, f := range laurelFiles {
		if b, err := os.ReadFile(filepath.Join(r.cfg.Root, f)); err != nil || string(b) != "the host's\n" { //nolint:gosec // test root
			t.Errorf("/%s: %q, %v", f, b, err)
		}
	}
}

// A decoy moved away while the remove runs, after its plan, fails it with its count as one moved before would.
func TestADecoyMovedDuringTheRemoveIsCounted(t *testing.T) {
	r := newRemoveHost(t)
	st := r.state(t)
	inner := r.cfg.Run
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if slices.Contains(argv, "balistid-decoy.service") {
			p := filepath.Join(r.cfg.Root, st.Decoys[0].Path)
			must(t, os.Rename(p, p+".moved"))
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); !errors.Is(err, ErrDecoysAway) || !strings.Contains(err.Error(), "1 of them") {
		t.Fatalf("%v", err)
	}
}

// A remove over the sensor stopped as the installer goes keeps the made file's line for the installer's directory, so a
// run again takes the directory back (Codex MED on 3095a50).
func TestAStopAtTheInstallerKeepsItsDirectoryKnown(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	inner, failed := r.cfg.Run, false
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if !failed && slices.Contains(argv, "/"+removeConf) {
			if b, _ := os.ReadFile(filepath.Join(r.cfg.Root, removeConf)); strings.Contains(string(b), "r /"+sharedFiles[0]+"\n") {
				failed = true
				return errors.New("exit status 1")
			}
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); err == nil {
		t.Fatal("the stopped run passed")
	}
	if got := string(readFile(t, r.fakeHost, madeFile)); got != "dir "+path.Dir(sharedFiles[0])+"\n" {
		t.Fatalf("made after the stop: %q", got)
	}
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("run again: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, path.Dir(sharedFiles[0]))); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the installer's directory stayed: %v", err)
	}
}

// A remove over the sensor stopped after the installer went: a second remove, run from the download's copy of the
// installer, finishes it, taking the made file and the installer's directory (Codex reply round on 4c0fa0b, new MED 2).
func TestAStopAfterTheInstallerAnotherRemoveFinishes(t *testing.T) {
	r := newRemoveHost(t)
	overSensor(t, r)
	inner, failed := r.cfg.Run, false
	r.cfg.Run = func(ctx context.Context, argv []string) error {
		if !failed && slices.Contains(argv, "/"+removeConf) {
			if b, _ := os.ReadFile(filepath.Join(r.cfg.Root, removeConf)); strings.Contains(string(b), "r /"+madeFile+"\n") {
				failed = true
				return errors.New("exit status 1")
			}
		}
		return inner(ctx, argv)
	}
	if _, err := r.remove(t, true); err == nil || !strings.Contains(err.Error(), "run the downloaded balistid-install remove decoy") {
		t.Fatalf("the stopped run: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.cfg.Root, sharedFiles[0])); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the installer is still there: %v", err)
	}
	if _, err := r.remove(t, true); err != nil {
		t.Fatalf("run again: %v", err)
	}
	for _, gone := range []string{madeFile, path.Dir(sharedFiles[0])} {
		if _, err := os.Lstat(filepath.Join(r.cfg.Root, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("/%s stayed: %v", gone, err)
		}
	}
}
