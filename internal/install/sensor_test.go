package install

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// newSensorHost is a clean Arch host with auditd, Laurel and the distribution's auditd.conf, and a sensor release.
func newSensorHost(t *testing.T) (*fakeHost, *fakeSystem, map[string][]byte) {
	t.Helper()
	h, s := newComponentHost(t)
	h.bundle = sensorComponent.bundle()
	for _, dir := range append(slices.Clone(sensorComponent.trusted), "usr/bin") {
		h.mkdir(t, dir, 0o755)
	}
	h.chmod(t, "etc/audit/plugins.d", 0o750) // as audit's tmpfiles.d makes it
	for _, p := range append(slices.Clone(hostPrograms), "usr/bin/systemctl", "usr/bin/gawk", "usr/bin/bash") {
		h.put(t, p, []byte("#!/bin/sh\n"), 0o755)
	}
	for _, name := range pathPrograms {
		if name != "awk" && name != "sh" {
			h.put(t, "usr/bin/"+name, []byte("#!/bin/sh\n"), 0o755)
		}
	}
	h.symlink(t, "gawk", "usr/bin/awk")
	h.symlink(t, "bash", "usr/bin/sh")
	h.put(t, auditdConf, []byte(distroAuditd), 0o640)
	files := sensorFiles(h.key.signers)
	m := manifestFor("sensor", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
	return h, s, files
}

func (h *fakeHost) installSensor(t *testing.T, s *fakeSystem) error {
	t.Helper()
	s.cmds, s.logs, s.reloaded, s.untouched = nil, nil, false, snapshot(t, h.cfg.Root)
	return Sensor(t.Context(), h.cfg, h.dir, "")
}

// The success case: exactly the table and its created directories, auditd.conf untouched, no kernel command line read,
// auditd enabled and one decision logged, every check before the first write (ADR 0104).
func TestSensorInstallsExactlyTheSensor(t *testing.T) {
	h, s, files := newSensorHost(t)
	before := snapshot(t, h.cfg.Root)
	if err := h.installSensor(t, s); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.cmds, []string{"/usr/bin/systemctl enable -- auditd.service"}) {
		t.Fatalf("commands %q", s.cmds)
	}
	if s.checkedLate {
		t.Fatal("a check ran after the first write")
	}
	want := maps.Clone(before)
	for _, dir := range sensorComponent.created {
		want[filepath.Join(h.cfg.Root, dir)] = entryOf(0o755|os.ModeDir, s.uid, s.gid, nil)
	}
	for _, f := range sensorTable {
		want[filepath.Join(h.cfg.Root, f.dest)] = entryOf(f.mode, s.uid, s.gid, files[f.name])
	}
	made := []string{madeSensor} // what the remove takes back: every directory it made; then that it finished
	for _, d := range sensorComponent.created {
		if _, was := before[filepath.Join(h.cfg.Root, d)]; !was {
			made = append(made, "dir "+d)
		}
	}
	made = append(made, "gen "+augenrulesFiles[0], "gen "+augenrulesFiles[1], madeFinished)
	want[filepath.Join(h.cfg.Root, madeFile)] = entryOf(0o644, s.uid, s.gid, []byte(strings.Join(made, "\n")+"\n"))
	if got := snapshot(t, h.cfg.Root); !maps.Equal(got, want) {
		t.Fatalf("root:\ngot  %v\nwant %v", got, want)
	}
	if len(s.logs) != 1 || !strings.HasPrefix(s.logs[0], "balistid-install schema_version=1 outcome=installed component=sensor") {
		t.Fatalf("logged %q", s.logs)
	}
	if err := h.installSensor(t, s); err != nil { // a second run rewrites the same files
		t.Fatalf("again: %v", err)
	}
}

// Each refusal changes nothing, runs no command and logs one refusal.
func TestSensorRefusesAHostItDoesNotFit(t *testing.T) {
	for label, c := range map[string]struct {
		change func(t *testing.T, h *fakeHost, s *fakeSystem)
		want   string
	}{
		"the recorder's rules": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, rulesDir+"/balistid.rules", []byte("-D\n"), 0o640)
		}, "the recorder is installed (/etc/audit/rules.d/balistid.rules)"},
		"the recorder's collector": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.mkdir(t, "usr/local/lib/balistid", 0o755)
			h.put(t, "usr/local/lib/balistid/balistid-collector", []byte("x"), 0o755)
		}, "the recorder is installed"},
		"the recorder's saved auditd.conf": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.mkdir(t, signersDir, 0o755)
			h.put(t, auditdOrig, []byte(distroAuditd), 0o640)
		}, "the recorder is installed"},
		"rules of the host's own": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, rulesDir+"/audit.rules", []byte("-w /etc/shadow\n"), 0o640)
			h.put(t, rulesDir+"/"+persistRulesName, []byte("-w /x\n"), 0o640)
		}, "does not own, which its -D would delete; move them out first: 01-balistid-persist.rules audit.rules"},
		"a Laurel configuration of the host's": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.mkdir(t, "etc/laurel", 0o755)
			h.put(t, "etc/laurel/config.toml", []byte("[auditlog]\n"), 0o644)
		}, "/etc/laurel/config.toml is there and no sensor install wrote it"},
		"no _laurel": {func(_ *testing.T, _ *fakeHost, s *fakeSystem) {
			s.noLaurel = true
		}, "no user _laurel"},
		"no systemctl": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			must(t, os.Remove(filepath.Join(h.cfg.Root, "usr/bin/systemctl")))
		}, "/usr/bin/systemctl"},
		"laurel others may write": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.chmod(t, "usr/bin/laurel", 0o757)
		}, "/usr/bin/laurel is not an executable regular file"},
		"awk shadowed on the boot PATH": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.mkdir(t, "usr/local/bin", 0o755)
			h.put(t, "usr/local/bin/awk", []byte("#!/bin/sh\n"), 0o755)
		}, "/usr/local/bin/awk comes before /usr/bin/awk"},
	} {
		h, s, _ := newSensorHost(t)
		c.change(t, h, s)
		before := snapshot(t, h.cfg.Root)
		err := h.installSensor(t, s)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, not a refusal for %q", label, err, c.want)
		}
		unchanged(t, label, h.cfg.Root, before)
		if len(s.cmds) != 0 || len(s.logs) != 1 || !strings.Contains(s.logs[0], "outcome=refused component=sensor") {
			t.Errorf("%s: ran %q, logged %q", label, s.cmds, s.logs)
		}
	}
}

// A decoys' rules file passes only as the installed state's rules, and the sensor's own only where a sensor install
// ran: a file of the host's own at either name is refused before any write (Codex HIGH on 3095a50).
func TestSensorTakesRulesByProvenanceNotName(t *testing.T) {
	for label, c := range map[string]struct {
		set  func(t *testing.T, h *fakeHost)
		want string
	}{
		"the decoys' name, no state": {func(t *testing.T, h *fakeHost) { h.put(t, decoyRules, []byte("-w /x\n"), 0o640) },
			"/" + decoyRules + " without"},
		"the sensor's name, no sensor ran": {func(t *testing.T, h *fakeHost) {
			h.put(t, rulesDir+"/"+sensorRulesName, []byte("-w /x\n"), 0o640)
		}, "rules the sensor does not own"},
	} {
		t.Run(label, func(t *testing.T) {
			h, s, _ := newSensorHost(t)
			c.set(t, h)
			before := snapshot(t, h.cfg.Root)
			if err := h.installSensor(t, s); err == nil || !strings.Contains(err.Error(), c.want) || len(s.cmds) != 0 {
				t.Fatalf("%v, commands %q", err, s.cmds)
			}
			unchanged(t, label, h.cfg.Root, before)
		})
	}
}

// The decoys installed over the sensor: their rules are the state's and pass; changed by a byte they do not.
func TestTheDecoysRulesPassAsTheStatesOnly(t *testing.T) {
	h, s := newDecoyHost(t)
	overTheSensor(t, h)
	must(t, h.installDecoys(t, s))
	host, err := os.OpenRoot(h.cfg.Root)
	must(t, err)
	defer host.Close() //nolint:errcheck // test
	if err := decoyRulesHeld(h.cfg, host); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(h.cfg.Root, decoyRules)
	b, err := os.ReadFile(p) //nolint:gosec // test root
	must(t, err)
	must(t, os.WriteFile(p, append(b, "-w /x\n"...), 0o640)) //nolint:gosec // the mode rootFile checks
	if err := decoyRulesHeld(h.cfg, host); err == nil || !strings.Contains(err.Error(), "not the installed decoy state's") {
		t.Fatalf("changed rules: %v", err)
	}
}

// sensorFiles is a release of the sensor as release.py bundles it: its own files and the decoys' it carries.
func sensorFiles(signers []byte) map[string][]byte {
	files := decoyFiles(signers)
	for _, f := range sensorTable {
		if f.name != signersName {
			files[f.name] = []byte(f.name + " of the release\n")
		}
	}
	return files
}

// The decoys install from the sensor's directory alone: one download, one signature (ADR 0104). The sensor's own
// install writes none of the decoys' files it carries.
func TestDecoysInstallFromTheSensorsRelease(t *testing.T) {
	h, s := newDecoyHost(t)
	overTheSensor(t, h)
	must(t, os.Remove(filepath.Join(h.dir, decoyComponent.bundle())))
	h.bundle = sensorComponent.bundle()
	files := sensorFiles(h.key.signers)
	m := manifestFor("sensor", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
	if r, err := Check(t.Context(), h.cfg, "decoy", h.dir, ""); err != nil || r.Manifest.Component != "sensor" {
		t.Fatalf("verify decoy over the sensor's release: %v", err)
	}
	if err := h.installDecoys(t, s); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, h, decoyTable[0].dest); string(got) != string(files[decoyTable[0].name]) {
		t.Fatalf("/%s is %q", decoyTable[0].dest, got)
	}
	sh, ss, _ := newSensorHost(t)
	if err := sh.installSensor(t, ss); err != nil {
		t.Fatal(err)
	}
	for _, f := range decoyTable[:4] {
		if _, err := os.Lstat(filepath.Join(sh.cfg.Root, f.dest)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the sensor wrote the decoys' /%s: %v", f.dest, err)
		}
	}
}

// With both bundles in the directory the decoys use their own: a sensor bundle beside it is never read.
func TestDecoysPreferTheirOwnBundle(t *testing.T) {
	h, s := newDecoyHost(t)
	overTheSensor(t, h)
	must(t, os.WriteFile(filepath.Join(h.dir, sensorComponent.bundle()), []byte("not a tar"), 0o600))
	if err := h.installDecoys(t, s); err != nil {
		t.Fatal(err)
	}
}

// A made file with a line no install writes refuses both installs before their first write.
func TestAForeignMadeFileRefusesBothInstalls(t *testing.T) {
	sh, ss, _ := newSensorHost(t)
	sh.mkdir(t, "usr/local/lib/balistid", 0o755)
	sh.put(t, madeFile, []byte("dir etc\n"), 0o644)
	before := snapshot(t, sh.cfg.Root)
	if err := sh.installSensor(t, ss); err == nil || !strings.Contains(err.Error(), "no line an install writes") || len(ss.cmds) != 0 {
		t.Errorf("sensor: %v, commands %q", err, ss.cmds)
	}
	unchanged(t, "sensor", sh.cfg.Root, before)
	h, s := newDecoyHost(t)
	overTheSensor(t, h)
	h.mkdir(t, "usr/local/lib/balistid", 0o755)
	h.put(t, madeFile, []byte("dir etc\n"), 0o644)
	before = snapshot(t, h.cfg.Root)
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "no line an install writes") || len(s.cmds) != 0 {
		t.Errorf("decoys: %v, commands %q", err, s.cmds)
	}
	unchanged(t, "decoys", h.cfg.Root, before)
}

// The decoys' install over the sensor records each directory it made, so the remove takes it back.
func TestDecoysOverTheSensorRecordWhatTheyMade(t *testing.T) {
	h, s := newDecoyHost(t)
	overTheSensor(t, h)
	var absent []string
	for _, d := range decoyComponent.created {
		if _, err := os.Lstat(filepath.Join(h.cfg.Root, d)); errors.Is(err, fs.ErrNotExist) {
			absent = append(absent, "dir "+d)
		}
	}
	if len(absent) == 0 {
		t.Fatal("the test host lacks no directory the decoys make")
	}
	if err := h.installDecoys(t, s); err != nil {
		t.Fatal(err)
	}
	made := strings.Split(strings.TrimSpace(string(readFile(t, h, madeFile))), "\n")
	for _, a := range absent {
		if !slices.Contains(made, a) {
			t.Errorf("no %q in %q", a, made)
		}
	}
}

// A host that had every directory and auditd enabled: the first install makes no directory and enables nothing but
// still records that it ran, so a second install takes the Laurel files it wrote as its own (/code-review on 6c48cdd).
// A host's own audit.rules refuses the install (TestSensorRefusesAHostsOwnAuditRules).
func TestASensorThatMadeNothingInstallsAgain(t *testing.T) {
	h, s, _ := newSensorHost(t)
	for _, d := range sensorComponent.created {
		h.mkdir(t, d, 0o755)
	}
	h.mkdir(t, path.Dir(auditdWants), 0o755)
	h.put(t, auditdWants, []byte("x\n"), 0o644)
	if err := h.installSensor(t, s); err != nil {
		t.Fatal(err)
	}
	// The empty usr/local/lib/balistid without a made file reads as one a stopped install made (stoppedMadeDir).
	if got := string(readFile(t, h, madeFile)); got != madeSensor+"\ndir usr/local/lib/balistid\ngen "+augenrulesFiles[0]+
		"\ngen "+augenrulesFiles[1]+"\n"+madeFinished+"\n" {
		t.Fatalf("made %q", got)
	}
	if err := h.installSensor(t, s); err != nil {
		t.Fatalf("again: %v", err)
	}
}

// systemd decides auditd's enablement: every install asks it to enable, whatever links are there, and records nothing
// for the remove to undo (Codex reply round on 4c0fa0b, F3 and new 1).
func TestSensorAlwaysAsksSystemdToEnableAuditd(t *testing.T) {
	h, s, _ := newSensorHost(t)
	other := "etc/systemd/system/sysinit.target.wants"
	h.mkdir(t, "etc/systemd/system", 0o755)
	h.mkdir(t, other, 0o755)
	h.put(t, other+"/auditd.service", []byte("x\n"), 0o644)
	if err := h.installSensor(t, s); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(s.cmds, "/usr/bin/systemctl enable -- auditd.service") {
		t.Errorf("auditd not enabled: %q", s.cmds)
	}
	if made := string(readFile(t, h, madeFile)); strings.Contains(made, madeEnabled) || !strings.HasSuffix(made, madeFinished+"\n") {
		t.Errorf("made %q", made)
	}
}

// A failed enable, as for a masked auditd, or a failed last write leaves no finished line, and the decoys refuse the
// mode (Codex reply round on 4c0fa0b, F4).
func TestASensorInstallThatFailsLastIsNotFinished(t *testing.T) {
	h, s, _ := newSensorHost(t)
	inner := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		if slices.Contains(argv, "enable") {
			return errors.New("exit status 1")
		}
		return inner(ctx, argv)
	}
	if err := h.installSensor(t, s); err == nil {
		t.Fatal("a failed enable passed")
	}
	if made := string(readFile(t, h, madeFile)); strings.Contains(made, madeFinished) {
		t.Fatalf("made %q", made)
	}
}

// An empty made-file directory without the made file is what an install stopped after making it leaves: the next
// install records it, so the remove takes it back (Codex reply round on 4c0fa0b, F8).
func TestSensorRecordsTheMadeDirectoryAStopLeft(t *testing.T) {
	h, s, _ := newSensorHost(t)
	h.mkdir(t, path.Dir(madeFile), 0o755)
	if err := h.installSensor(t, s); err != nil {
		t.Fatal(err)
	}
	if made := string(readFile(t, h, madeFile)); !strings.Contains(made, "dir "+path.Dir(madeFile)+"\n") {
		t.Fatalf("made %q", made)
	}
}

// A sensor install stopped while it creates its directories has recorded them first: the made file names each it was
// about to create, so a remove can take back the ones a retry finds present (Codex MED on 3095a50).
func TestSensorRecordsItsDirectoriesBeforeMakingThem(t *testing.T) {
	h, s, _ := newSensorHost(t)
	h.chmod(t, "etc", 0o555) // the first directory under it cannot be made
	t.Cleanup(func() { h.chmod(t, "etc", 0o755) })
	if err := h.installSensor(t, s); err == nil || !strings.Contains(err.Error(), "step create /etc/") {
		t.Fatalf("%v", err)
	}
	made := string(readFile(t, h, madeFile))
	for _, d := range []string{"etc/laurel"} {
		if !strings.Contains(made, "dir "+d+"\n") {
			t.Errorf("made lacks %s: %q", d, made)
		}
	}
}

// A host's own audit.rules or its .prev refuses a first sensor install before any write: augenrules would replace them
// and the remove could not bring them back (Codex MED on 3095a50).
func TestSensorRefusesAHostsOwnAuditRules(t *testing.T) {
	for _, g := range augenrulesFiles {
		t.Run(path.Base(g), func(t *testing.T) {
			h, s, _ := newSensorHost(t)
			b := "-w /etc/shadow -k own\n" // a .prev refuses even in augenrules' own format (Codex reply round, F5)
			if g == augenrulesFiles[1] {
				b = augenrulesHeader + "\n" + b
			}
			h.put(t, g, []byte(b), 0o640)
			before := snapshot(t, h.cfg.Root)
			if err := h.installSensor(t, s); err == nil || !strings.Contains(err.Error(), "augenrules would") || len(s.cmds) != 0 {
				t.Fatalf("%v, commands %q", err, s.cmds)
			}
			unchanged(t, g, h.cfg.Root, before)
		})
	}
}

// augenrules' own output, from an Arch host that ran auditd before, holds only what rules.d held: the install takes
// it and records no generated file, so the remove leaves it for the next merge (Product on f965515).
func TestSensorTakesAugenrulesOwnOutput(t *testing.T) {
	h, s, _ := newSensorHost(t)
	h.put(t, augenrulesFiles[0], []byte(augenrulesHeader+"\n-D\n"), 0o640)
	if err := h.installSensor(t, s); err != nil {
		t.Fatal(err)
	}
	if made := string(readFile(t, h, madeFile)); strings.Contains(made, "gen "+augenrulesFiles[0]+"\n") {
		t.Errorf("made records a generated file: %q", made)
	}
}

// Outside cfg.Run, which every refusal test counts, the package launches only ssh-keygen -Y verify and logger: a new
// subprocess elsewhere fails here until its place in the refusal contract is decided (Codex MED on 3095a50).
func TestOnlyRunChangesTheHost(t *testing.T) {
	want := map[string]int{"checks.go exec.Command": 1, "verify.go exec.Command": 1, "decision.go runCommand(": 1}
	got := map[string]int{}
	names, err := filepath.Glob("*.go")
	must(t, err)
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n) //nolint:gosec // this package's own source
		must(t, err)
		for _, s := range []string{"exec.Command", "runCommand(", "os.StartProcess", "syscall.Exec"} {
			c := strings.Count(string(b), s)
			if s == "runCommand(" {
				c -= strings.Count(string(b), "func runCommand(")
			}
			if c > 0 {
				got[n+" "+s] = c
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("subprocesses outside cfg.Run: %v, want %v", got, want)
	}
	b, err := os.ReadFile("decision.go")
	must(t, err)
	if !strings.Contains(string(b), `runCommand(ctx, []string{"/usr/bin/logger",`) {
		t.Fatal("decision.go's runCommand is not logger's")
	}
}
