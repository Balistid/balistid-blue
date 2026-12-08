package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The checks every component shares (checks.go), through the decoy and the recorder: the decoy's directory is
// root's, the recorder's tmpfiles directories belong to its own users.

// installDecoysWith runs Decoy with a fingerprint, as the printed first-install command does.
func (h *fakeHost) installDecoysWith(t *testing.T, s *fakeSystem, fingerprint string) error {
	t.Helper()
	s.cmds, s.logs, s.reloaded, s.untouched = nil, nil, false, snapshot(t, h.cfg.Root)
	_, err := Decoy(context.WithValue(t.Context(), installCtx{}, true), h.cfg, h.dir, maint, fingerprint)
	return err
}

// publishDecoy signs and publishes files as the decoy's release.
func (h *fakeHost) publishDecoy(t *testing.T, files map[string][]byte) {
	t.Helper()
	m := manifestFor("decoy", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
}

// The signature refusals ADR 0053 names, through the whole run: nothing changes and no command runs.
func TestChecksRefuseWhatADR0053Names(t *testing.T) {
	h, s := newDecoyHost(t)
	files := decoyFiles(h.key.signers)
	m := manifestFor("decoy", files)
	other := newKey(t)
	for label, c := range map[string]struct{ manifest, sig []byte }{
		"unsigned":        {m, nil},
		"altered":         {bytes.Replace(m, []byte("decoy\n"), []byte("decoz\n"), 1), h.key.sign(t, m, Namespace)},
		"other namespace": {m, h.key.sign(t, m, "file")},
		"other signer":    {m, other.sign(t, m, Namespace)},
	} {
		_ = os.Remove(filepath.Join(h.dir, sigName))
		h.publish(t, files, c.manifest, c.sig)
		want := "the signature does not verify"
		if c.sig == nil {
			want = sigName + ": missing"
		}
		h.refusedDecoys(t, s, label, want)
	}
}

// A component installs only its own table: another component or another set of files is refused.
func TestChecksRefuseAnotherComponentOrFileSet(t *testing.T) {
	h, s := newDecoyHost(t)
	extra := decoyFiles(h.key.signers)
	extra["extra.conf"] = []byte("x")
	short := decoyFiles(h.key.signers)
	delete(short, "tmpfiles.conf")
	for label, c := range map[string]struct {
		files    map[string][]byte
		manifest []byte
		want     string
	}{
		"a file outside the table": {extra, manifestFor("decoy", extra), "not the decoy's"},
		"a table file missing":     {short, manifestFor("decoy", short), "not the decoy's"},
		"another component":        {decoyFiles(h.key.signers), manifestFor("recorder", decoyFiles(h.key.signers)), "not of the decoy component"},
	} {
		h.publish(t, c.files, c.manifest, h.key.sign(t, c.manifest, Namespace))
		h.refusedDecoys(t, s, label, c.want)
	}
}

// A first install that stopped after writing the key is run again with the same printed command and completes;
// another key installed meanwhile refuses.
func TestChecksFirstInstallRunsAgainAfterAStop(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, os.RemoveAll(filepath.Join(h.cfg.Root, "etc/balistid")))
	fp := h.key.fingerprint(t)
	s.failCmd = "systemd-sysusers"
	if err := h.installDecoysWith(t, s, fp); err == nil {
		t.Fatal("the stopped run passed")
	}
	if _, err := os.Lstat(filepath.Join(h.cfg.Root, "etc/balistid/allowed_signers")); err != nil {
		t.Fatalf("the stopped run wrote no key: %v", err)
	}
	s.failCmd = ""
	if err := h.installDecoysWith(t, s, fp); err != nil {
		t.Fatalf("run again: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(h.cfg.Root, "usr/local/lib/balistid/balistid-install")); err != nil {
		t.Fatalf("no installer after the second run: %v", err)
	}
	h.put(t, "etc/balistid/allowed_signers", newKey(t).signers, 0o644)
	before := snapshot(t, h.cfg.Root)
	if err := h.installDecoysWith(t, s, fp); err == nil || !strings.Contains(err.Error(), "not the installed one") {
		t.Errorf("another key installed: %v", err)
	}
	unchanged(t, "another key installed", h.cfg.Root, before)
	if len(s.cmds) != 0 {
		t.Errorf("another key installed: ran %q", s.cmds)
	}
}

// A reinstall replaces each file only by rename, the installed key not at all, and leaves no temp file.
func TestChecksReinstallReplacesFilesByRename(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	inodes := map[string]uint64{}
	for _, f := range decoyTable {
		inodes[f.dest] = lstat(t, filepath.Join(h.cfg.Root, f.dest)).Ino
	}
	must(t, h.installDecoys(t, s))
	if !slices.Equal(s.cmds, wantDecoyCmds) {
		t.Fatalf("commands %q", s.cmds)
	}
	for _, f := range decoyTable {
		if same := lstat(t, filepath.Join(h.cfg.Root, f.dest)).Ino == inodes[f.dest]; same != (f.name == signersName) {
			t.Errorf("%s: same inode %v; a file changes only by rename, the installed key not at all", f.dest, same)
		}
	}
	for _, dir := range []string{"usr/local/lib/balistid", "etc/systemd/system", "etc/sysusers.d", "etc/tmpfiles.d"} {
		entries, err := os.ReadDir(filepath.Join(h.cfg.Root, dir))
		must(t, err)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".tmp-") {
				t.Errorf("%s: a temp file %s is left", dir, e.Name())
			}
		}
	}
}

// A running, unknown or changed unit refuses: drop-ins (set-property leaves one too) and copies elsewhere would
// outlive the install and change the unit.
func TestChecksRefuseARunningOrChangedUnit(t *testing.T) {
	h, s := newDecoyHost(t)
	for _, u := range decoyComponent.units {
		for _, active := range []string{"active", "activating", "deactivating", "reloading", "x", ""} {
			s.units = map[string]map[string]string{u: {"ActiveState": active}}
			h.refusedDecoys(t, s, u+" "+active, "not stopped")
		}
		for _, drop := range []string{unitDir + u + ".d/override.conf", "/etc/systemd/system.control/" + u + ".d/50-x.conf",
			"/run/systemd/system/" + u + ".d/a.conf /usr/lib/systemd/system/" + u + ".d/b.conf"} {
			s.units = map[string]map[string]string{u: {"DropInPaths": drop}}
			h.refusedDecoys(t, s, u+" "+drop, u+" has drop-ins")
		}
		for _, frag := range []string{"/run/systemd/system/" + u, "/run/systemd/transient/" + u, "/usr/lib/systemd/system/" + u,
			unitDir + u + ".bak", "/x:" + unitDir + u, "/x" + unitDir + u} {
			s.units = map[string]map[string]string{u: {"FragmentPath": frag}}
			h.refusedDecoys(t, s, u+" "+frag, "is loaded from")
		}
	}
	s.units = map[string]map[string]string{}
	s.showErr = errors.New("no bus")
	h.refusedDecoys(t, s, "systemd does not answer", "cannot query")
	s.showErr = nil
	show := h.cfg.Show
	h.cfg.Show = func(ctx context.Context, names, props []string) ([]map[string]string, error) {
		b, err := show(ctx, names, props)
		return b[:len(b)-1], err
	}
	h.refusedDecoys(t, s, "an answer missing", "an answer per unit is missing")
}

// A failed unit, a unit from an earlier install, or none, passes before the reload.
func TestChecksAcceptUnitsFromThisInstallOrNone(t *testing.T) {
	for label, props := range map[string]map[string]string{
		"installed": {"FragmentPath": unitDir + "balistid-decoy.service"},
		"failed":    {"ActiveState": "failed", "FragmentPath": unitDir + "balistid-decoy.service"},
		"none":      nil,
	} {
		h, s := newDecoyHost(t)
		if props != nil {
			s.units["balistid-decoy.service"] = props
		}
		if err := h.installDecoys(t, s); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
}

// systemd answers for a unit with no file only after the install's own reload: a drop-in or another file seen
// then stops the run there, logged with its step, and the installer does not replace itself.
func TestChecksStopOnAUnitSeenOnlyAfterTheReload(t *testing.T) {
	for _, u := range decoyComponent.units {
		for _, c := range [][2]string{{"DropInPaths", unitDir + u + ".d/old.conf"},
			{"FragmentPath", "/run/systemd/system/" + u}, {"FragmentPath", ""}} {
			h, s := newDecoyHost(t)
			s.after = map[string]map[string]string{u: {c[0]: c[1]}}
			h.stoppedDecoys(t, s, u+" "+c[0]+" "+c[1], "step check after the reload", nil)
			if !slices.Equal(s.cmds, wantDecoyCmds[:4]) { // through the reload
				t.Errorf("%s %s: ran %q", u, c[0], s.cmds)
			}
		}
	}
}

// A failed command stops the run, logged with the step that failed and its error, and nothing runs after it.
func TestChecksLogAFailedStepWithItsReason(t *testing.T) {
	h, s := newDecoyHost(t)
	s.failCmd = "systemd-sysusers"
	err := h.installDecoys(t, s)
	if err == nil || len(s.logs) != 1 || !strings.Contains(s.logs[0], `outcome=stopped`) ||
		!strings.Contains(s.logs[0], `reason="step systemd-sysusers: exit status 1"`) {
		t.Fatalf("%v, logged %q", err, s.logs)
	}
	if !slices.Equal(s.cmds, wantDecoyCmds[:1]) {
		t.Fatalf("ran %q", s.cmds)
	}
}

// Every path on the way to a destination is root's, a directory, not writable by others: with the root standing
// for "/", os.Root contains nothing, so a link even inside the root, or a writable parent, refuses.
func TestChecksRefuseARedirectedOrWritablePath(t *testing.T) {
	unit := "etc/systemd/system/balistid-decoy.service"
	for label, c := range map[string]struct {
		spoil func(h *fakeHost)
		want  string
	}{
		"etc/systemd/system a link inside the root": {func(h *fakeHost) { h.relink(t, "etc/systemd/system") }, "/etc/systemd/system: not a directory"},
		"usr/local/lib a link inside the root":      {func(h *fakeHost) { h.relink(t, "usr/local/lib") }, "/usr/local/lib: not a directory"},
		"var/lib a link":                            {func(h *fakeHost) { h.relink(t, "var/lib") }, "/var/lib: not a directory"},
		"usr writable by group":                     {func(h *fakeHost) { h.chmod(t, "usr", 0o775) }, "/usr: writable by group or other"},
		"etc/systemd writable by other":             {func(h *fakeHost) { h.chmod(t, "etc/systemd", 0o757) }, "/etc/systemd: writable"},
		"the root writable":                         {func(h *fakeHost) { h.chmod(t, ".", 0o777) }, "/.: writable"},
		"var/lib setgid":                            {func(h *fakeHost) { h.chmod(t, "var/lib", fs.ModeSetgid|0o755) }, "/var/lib: setgid"},
		"lib/balistid writable":                     {func(h *fakeHost) { h.mkdir(t, "usr/local/lib/balistid", 0o777) }, "/usr/local/lib/balistid: mode"},
		"lib/balistid 0750":                         {func(h *fakeHost) { h.mkdir(t, "usr/local/lib/balistid", 0o750) }, "/usr/local/lib/balistid: mode"},
		"lib/balistid a link":                       {func(h *fakeHost) { h.mkdir(t, "usr/local/real", 0o755); h.symlink(t, "real", "usr/local/lib/balistid") }, "/usr/local/lib/balistid: mode"},
		"sysusers.d a file":                         {func(h *fakeHost) { h.put(t, "etc/sysusers.d", []byte("x"), 0o644) }, "/etc/sysusers.d: mode"},
		"tmpfiles.d 0750":                           {func(h *fakeHost) { h.mkdir(t, "etc/tmpfiles.d", 0o750) }, "/etc/tmpfiles.d: mode"},
		"the state directory 0700":                  {func(h *fakeHost) { h.mkdir(t, stateDir, 0o700) }, "/" + stateDir + ": mode"},
		"a target a directory":                      {func(h *fakeHost) { h.mkdir(t, unit, 0o755) }, "not a regular file"},
		"a target a link":                           {func(h *fakeHost) { h.symlink(t, "/dev/null", unit) }, "not a regular file"},
		"a stat error is not absent":                {func(h *fakeHost) { h.chmod(t, "usr/local/lib", 0o600) }, "cannot stat /usr/local/lib/balistid"},
	} {
		h, s := newDecoyHost(t)
		c.spoil(h)
		h.refusedDecoys(t, s, label, c.want)
		h.chmod(t, "usr/local/lib", 0o755) // lets the temp directory's cleanup read it
	}
}

// The installer checks before tmpfiles runs only what it can read in tmpfiles.conf.
func TestChecksRefuseATmpfilesLineTheyCannotCheck(t *testing.T) {
	conf := decoyFiles(nil)["tmpfiles.conf"]
	want := fmt.Sprintf("tmpfiles.conf: line %d", bytes.Count(conf, []byte("\n"))+1)
	for _, line := range []string{"L /etc/x - - - - /tmp", "d /etc/balistid 0755 root root -",
		"d /var/lib/balistid-decoy/../x 0755 root root -", "d /var/lib/balistid-decoy/x 4755 root root -",
		"d /var/lib/balistid-decoy/x 0755 root root 1d", "D /var/lib/balistid-decoy/x 0755 root root -",
		"d /var/lib/balistid 0755 root root -"} {
		h, s := newDecoyHost(t)
		files := decoyFiles(h.key.signers)
		files["tmpfiles.conf"] = append(slices.Clone(conf), line+"\n"...)
		h.publishDecoy(t, files)
		h.refusedDecoys(t, s, line, want)
	}
}

// A directory tmpfiles gives to root keeps its exact mode, whatever group it names: the decoy's directory is
// root:balistid-decoy 0750, and an earlier install's left 0755 refuses; only a user's directory has its mode left to
// tmpfiles.
func TestChecksHoldARootDirectoryOfTmpfilesToItsMode(t *testing.T) {
	h, s := newDecoyHost(t)
	s.groupMade = true // an earlier install made the group
	h.mkdir(t, decoyDir, 0o755)
	h.refusedDecoys(t, s, "the decoy's directory 0755", "/"+decoyDir+": mode")
	h.chmod(t, decoyDir, 0o750)
	must(t, h.installDecoys(t, s))
}

// collectorDirs makes the collector's directories exactly as its tmpfiles.conf does.
func collectorDirs(t *testing.T, h *fakeHost) {
	t.Helper()
	h.mkdir(t, stateDir, 0o755)
	for _, d := range []string{"collector", "collector/store", "collector/canary"} {
		h.mkdir(t, stateDir+"/"+d, 0o700)
	}
}

// tmpfiles makes directories for the recorder's users; one prepared as a link or with another owner before the
// install refuses before its first write, since tmpfiles would create directories through it first.
func TestChecksRefuseATrappedTmpfilesDirectory(t *testing.T) {
	collector := stateDir + "/collector"
	for label, c := range map[string]struct {
		spoil func(h *fakeHost)
		want  string
	}{
		"collector a link outside": {func(h *fakeHost) { h.mkdir(t, stateDir, 0o755); h.symlink(t, t.TempDir(), collector) }, collector + ": mode"},
		"store a link": {func(h *fakeHost) {
			collectorDirs(t, h)
			must(t, os.Remove(filepath.Join(h.cfg.Root, collector, "store")))
			h.symlink(t, "/etc", collector+"/store")
		}, "store: mode"},
		"collector a file": {func(h *fakeHost) { h.mkdir(t, stateDir, 0o755); h.put(t, collector, nil, 0o700) }, collector + ": mode"},
	} {
		h, s, _ := newRecorderHost(t)
		c.spoil(h)
		s.groupMade = true
		h.refusedRecorder(t, s, label, c.want)
	}
	h, s, _ := newRecorderHost(t)
	collectorDirs(t, h)
	s.groupMade = true
	lookup := h.cfg.LookupUser
	h.cfg.LookupUser = func(name string) (int, error) {
		if name == "balistid-collector" {
			return s.uid + 1, nil
		}
		return lookup(name)
	}
	h.refusedRecorder(t, s, "collector of another owner", collector+": not owned by")
	h, s, _ = newRecorderHost(t)
	collectorDirs(t, h)
	h.refusedRecorder(t, s, "collector before its user exists", "no user balistid-collector")
	s.groupMade = true
	if err := h.installRecorder(t, s, ""); err != nil {
		t.Fatalf("the collector's directories exactly as tmpfiles makes them: %v", err)
	}
}

// tmpfiles restores the modes of the directories it gives to a user, who owns them: their owner and type are
// checked, not their mode, so a mode the user changed does not block a reinstall; writable by others still refuses.
func TestChecksLeaveAUsersDirectoryModesToTmpfiles(t *testing.T) {
	h, s, _ := newRecorderHost(t)
	collectorDirs(t, h)
	h.chmod(t, stateDir+"/collector", 0o750)
	h.chmod(t, stateDir+"/collector/store", 0o500)
	s.groupMade = true
	h.chmod(t, stateDir+"/collector/canary", 0o707)
	h.refusedRecorder(t, s, "canary writable by others", "canary: mode")
	h.chmod(t, stateDir+"/collector/canary", 0o700)
	if err := h.installRecorder(t, s, ""); err != nil {
		t.Fatal(err)
	}
}

// The state directory is checked whatever tmpfiles.conf lists, and every directory it lists has its parent listed
// too, so no directory tmpfiles makes is reached through an unchecked link.
func TestChecksTheStateDirectoryWhateverTmpfilesLists(t *testing.T) {
	conf := string(recorderFiles(nil)["collector-tmpfiles.conf"])
	without := strings.Replace(conf, "d /var/lib/balistid 0755 root root -\n", "", 1)
	orphan := strings.Replace(conf, "d /var/lib/balistid/collector 0700 balistid-collector balistid-collector -\n", "", 1)
	if without == conf || orphan == conf {
		t.Fatal("collector's tmpfiles.conf changed: update this test")
	}
	for label, c := range map[string]struct {
		conf, want string
		link       bool
	}{
		"no state line, the state a link": {without, "/" + stateDir + ": mode", true},
		"no collector line":               {orphan, "its parent directory is not listed", false},
	} {
		h, s, _ := newRecorderHost(t)
		if c.link {
			h.mkdir(t, "var/lib/other", 0o755)
			h.symlink(t, "other", stateDir)
		}
		files := recorderFiles(h.key.signers)
		files["collector-tmpfiles.conf"] = []byte(c.conf)
		m := manifestFor("recorder", files)
		h.publish(t, files, m, h.key.sign(t, m, Namespace))
		h.refusedRecorder(t, s, label, c.want)
	}
}
