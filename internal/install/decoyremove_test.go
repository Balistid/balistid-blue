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
}

var removeStartup = map[string]string{".bashrc": "alias ll='ls -l'\n", ".zshrc": "setopt nobeep\n"}

func newRemoveHost(t *testing.T) *removeHost {
	t.Helper()
	h, s := newDecoyHost(t)
	for name, text := range removeStartup {
		h.put(t, path.Join(strings.TrimPrefix(fakeHome, "/"), name), []byte(text), 0o644)
	}
	if err := h.installDecoys(t, s); err != nil {
		t.Fatal(err)
	}
	h.mkdir(t, followDir, 0o700)
	h.put(t, followDir+"/cursor", []byte("42\n"), 0o600)
	h.mkdir(t, "run", 0o755)
	for _, p := range removePrograms {
		h.put(t, p, []byte("#!/bin/sh\n"), 0o755)
	}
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
			s.cmds, s.groupMade = append(s.cmds, strings.Join(argv, " ")), s.groupMade && r.groupStays
			return nil
		case "groupdel":
			s.cmds, s.groupMade = append(s.cmds, strings.Join(argv, " ")), false
			return nil
		}
		return install(ctx, argv)
	}
	return r
}

// tmpfiles does what conf's r, R and h lines ask; it reads the conf the remove wrote, as the real one would.
func (r *removeHost) tmpfiles(t *testing.T, conf string) error {
	t.Helper()
	f, err := os.Open(filepath.Join(r.cfg.Root, conf))
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read only
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		p := fields[1]
		switch {
		case p == r.keep:
		case fields[0] == "r":
			if err := os.Remove(filepath.Join(r.cfg.Root, p)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		case fields[0] == "R":
			must(t, os.RemoveAll(filepath.Join(r.cfg.Root, p)))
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
		b, err := os.ReadFile(filepath.Join(r.cfg.Root, fakeHome, name))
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
	if err != nil || len(r.s.cmds) != 0 || !slices.Equal(again.Lines, []string{"nothing of the decoy component is installed"}) {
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
		}, "is not the file the state records, so it stays"},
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
	must(t, os.WriteFile(filepath.Join(r.cfg.Root, decoyState), b, 0o640))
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
