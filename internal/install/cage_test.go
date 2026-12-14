package install

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cageFiles is a release of the cage: its script, the signers and the installer.
func cageFiles(signers []byte) map[string][]byte {
	return map[string][]byte{"cage": []byte("#!/usr/bin/bash\necho cage of the release\n"), signersName: signers,
		"balistid-install": []byte("balistid-install of the cage release\n")}
}

// newCageHost is a fake host with /usr/local/bin and a signed cage release downloaded.
func newCageHost(t *testing.T) (*fakeHost, *fakeSystem, map[string][]byte) {
	t.Helper()
	h, s := newComponentHost(t)
	h.bundle = cageComponent.bundle()
	h.mkdir(t, "usr/local/bin", 0o755)
	h.mkdir(t, "usr/local/lib", 0o755)
	files := cageFiles(h.key.signers)
	m := manifestFor("cage", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
	return h, s, files
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// The install writes the script, root's 0755, the record of its sha256 and the installer, and runs nothing: the
// account and its rules are cage setup's.
func TestCageInstallsTheScriptAndItsRecord(t *testing.T) {
	h, s, files := newCageHost(t)
	if err := Cage(t.Context(), h.cfg, h.dir, ""); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, h, cageScript); string(got) != string(files["cage"]) {
		t.Errorf("script %q", got)
	}
	if fi, err := os.Stat(filepath.Join(h.cfg.Root, cageScript)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("script mode: %v %v", fi, err)
	}
	if got := string(readFile(t, h, cageRecord)); got != sumOf(files["cage"])+"\n" {
		t.Errorf("record %q", got)
	}
	if len(s.cmds) != 0 {
		t.Errorf("commands %q", s.cmds)
	}
}

// A script at the path that no cage install wrote, or one changed since, refuses the install before any write.
func TestCageRefusesAScriptItDidNotWrite(t *testing.T) {
	for label, set := range map[string]func(t *testing.T, h *fakeHost){
		"no record": func(t *testing.T, h *fakeHost) { h.put(t, cageScript, []byte("the host's own\n"), 0o755) },
		"changed since": func(t *testing.T, h *fakeHost) {
			h.mkdir(t, "usr/local/lib/balistid", 0o755)
			h.put(t, cageRecord, []byte(sumOf([]byte("what it wrote\n"))+"\n"), 0o644)
			h.put(t, cageScript, []byte("edited by hand\n"), 0o755)
		},
	} {
		t.Run(label, func(t *testing.T) {
			h, s, _ := newCageHost(t)
			set(t, h)
			before := snapshot(t, h.cfg.Root)
			if err := Cage(t.Context(), h.cfg, h.dir, ""); err == nil || !strings.Contains(err.Error(), "no cage install wrote it") {
				t.Fatalf("%v", err)
			}
			unchanged(t, label, h.cfg.Root, before)
			if len(s.cmds) != 0 {
				t.Errorf("commands %q", s.cmds)
			}
		})
	}
}

// A second install over the first replaces its own script and keeps both sums: a stop between the record and the
// script leaves a file the next run still knows.
func TestCageInstallsAgainOverItsOwn(t *testing.T) {
	h, s, files := newCageHost(t)
	must(t, Cage(t.Context(), h.cfg, h.dir, ""))
	files["cage"] = []byte("#!/usr/bin/bash\necho the next release\n")
	m := manifestFor("cage", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
	if err := Cage(t.Context(), h.cfg, h.dir, ""); err != nil {
		t.Fatal(err)
	}
	if got := string(readFile(t, h, cageRecord)); strings.Count(got, "\n") != 2 || !strings.Contains(got, sumOf(files["cage"])) {
		t.Errorf("record %q", got)
	}
	_ = s
}

// Without --yes the remove says what it would do and changes nothing; with it, it runs cage remove --yes where cage
// setup ran, then removes the script and the record, and keeps the installer and the signers.
func TestRemoveCageTakesBackOnlyItsOwn(t *testing.T) {
	h, s, _ := newCageHost(t)
	must(t, Cage(t.Context(), h.cfg, h.dir, ""))
	h.mkdir(t, cageState, 0o700)
	before := snapshot(t, h.cfg.Root)
	r, err := RemoveCage(t.Context(), h.cfg, false)
	if err != nil || len(r.Lines) != 3 || !strings.HasPrefix(r.Lines[0], "run cage remove --yes") {
		t.Fatalf("%v %q", err, r.Lines)
	}
	unchanged(t, "plan", h.cfg.Root, before)
	s.cmds = nil
	if _, err := RemoveCage(t.Context(), h.cfg, true); err != nil || !strings.Contains(s.logs[len(s.logs)-1], `outcome=removed`) {
		t.Fatalf("%v %q", err, s.logs)
	}
	if !slices.Equal(s.cmds, []string{"/" + cageScript + " remove --yes"}) {
		t.Errorf("commands %q", s.cmds)
	}
	for _, gone := range []string{cageScript, cageRecord} {
		if _, err := os.Lstat(filepath.Join(h.cfg.Root, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("/%s stayed: %v", gone, err)
		}
	}
	for _, stays := range []string{"usr/local/lib/balistid/balistid-install", "etc/balistid/allowed_signers"} {
		if _, err := os.Lstat(filepath.Join(h.cfg.Root, stays)); err != nil {
			t.Errorf("/%s went: %v", stays, err)
		}
	}
}

// A script the install did not write is never removed, and nothing runs.
func TestRemoveCageRefusesAScriptItDidNotWrite(t *testing.T) {
	h, s, _ := newCageHost(t)
	h.put(t, cageScript, []byte("the host's own\n"), 0o755)
	h.mkdir(t, cageState, 0o700)
	before := snapshot(t, h.cfg.Root)
	if _, err := RemoveCage(t.Context(), h.cfg, true); err == nil || !strings.Contains(err.Error(), "no cage install wrote it") {
		t.Fatalf("%v", err)
	}
	unchanged(t, "refused", h.cfg.Root, before)
	if len(s.cmds) != 0 {
		t.Errorf("commands %q", s.cmds)
	}
}

// Where cage setup never ran, the remove runs no cage remove; with nothing installed it says so.
func TestRemoveCageWithoutSetupOrInstall(t *testing.T) {
	h, s, _ := newCageHost(t)
	r, err := RemoveCage(t.Context(), h.cfg, true)
	if err != nil || !r.Nothing || !strings.Contains(s.logs[len(s.logs)-1], `outcome="nothing to remove"`) {
		t.Fatalf("%v %+v %q", err, r, s.logs)
	}
	must(t, Cage(t.Context(), h.cfg, h.dir, ""))
	s.cmds = nil
	if _, err := RemoveCage(t.Context(), h.cfg, true); err != nil || len(s.cmds) != 0 {
		t.Fatalf("%v %q", err, s.cmds)
	}
}

// The record names the script before the script is written: a stop between them leaves a file the next install and
// the remove still know as their own.
func TestCageRecordsTheScriptBeforeWritingIt(t *testing.T) {
	h, _, files := newCageHost(t)
	bin := filepath.Join(h.cfg.Root, "usr/local/bin")
	must(t, os.Chmod(bin, 0o555)) // the script's write fails, as a stop there would
	if err := Cage(t.Context(), h.cfg, h.dir, ""); err == nil {
		t.Fatal("the install went on without its script")
	}
	if got := string(readFile(t, h, cageRecord)); got != sumOf(files["cage"])+"\n" {
		t.Errorf("record after the stop %q", got)
	}
	must(t, os.Chmod(bin, 0o755))
	must(t, Cage(t.Context(), h.cfg, h.dir, ""))
}

// The cage's state without its script refuses the remove: nothing could run cage remove, and nothing runs.
func TestRemoveCageRefusesStateWithoutTheScript(t *testing.T) {
	h, s, _ := newCageHost(t)
	h.mkdir(t, cageState, 0o700)
	before := snapshot(t, h.cfg.Root)
	if _, err := RemoveCage(t.Context(), h.cfg, true); err == nil || !strings.Contains(err.Error(), "install the cage again") {
		t.Fatalf("%v", err)
	}
	unchanged(t, "refused", h.cfg.Root, before)
	if len(s.cmds) != 0 {
		t.Errorf("commands %q", s.cmds)
	}
}
