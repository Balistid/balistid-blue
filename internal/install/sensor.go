package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/wholefile"
)

// sensorRulesName is the sensor's audit settings in rulesDir (ADR 0104); the decoys' rules lie beside it.
const sensorRulesName = "balistid-sensor.rules"

// sensorTable is the sensor component (ADR 0104): auditd's and Laurel's configuration only, none of the recorder's
// daemons, users, sysctl or kernel command line, and auditd.conf as the distribution ships it.
var sensorTable = []target{
	{"sensor.rules", rulesDir + "/" + sensorRulesName, 0o640},
	{"laurel-plugin.conf", "etc/audit/plugins.d/laurel.conf", 0o640},
	{"laurel-config.toml", "etc/laurel/config.toml", 0o644},
	{signersName, path.Join(signersDir, signersName), 0o644},
	{"balistid-install", "usr/local/lib/balistid/balistid-install", 0o755},
}

// The audit package's tmpfiles.d makes rules.d (0755) and plugins.d (0750) at install and at every boot: they are
// the host's, checked and never made or removed (critic on 5b62ff4).
var sensorComponent = component{name: "sensor", table: sensorTable, carries: decoyCarried,
	trusted: []string{"usr/local/lib", "etc/audit", rulesDir, "etc/audit/plugins.d"},
	created: []string{"usr/local/lib/balistid", signersDir, "etc/laurel"},
}

// decoyCarried are the decoys' files the sensor's bundle carries: every name of decoyTable the sensor's has not.
var decoyCarried = func() []string {
	var names []string
	for _, f := range decoyTable {
		if !slices.ContainsFunc(sensorTable, func(s target) bool { return s.name == f.name }) {
			names = append(names, f.name)
		}
	}
	return names
}()

// stoppedMadeDir is absent, plus the made file's directory where it is there, empty and without the made file: an
// install stopped between making it and writing the made file left it, and the record takes it back (Codex reply
// round on 4c0fa0b, F8). Only the record reads it; nothing is made twice.
func stoppedMadeDir(cfg Config, host *os.Root, absent map[string]bool) (map[string]bool, error) {
	md := path.Dir(madeFile)
	if absent[md] {
		return absent, nil
	}
	switch ok, err := present(host, madeFile); {
	case err != nil || ok:
		return absent, err
	}
	if _, err := trustedPath(cfg, host, md); err != nil {
		return absent, err
	}
	dir, err := host.Open(md)
	if err != nil {
		return absent, fmt.Errorf("/%s: %w", md, err)
	}
	defer dir.Close() //nolint:errcheck // read-only
	if names, err := dir.Readdirnames(1); len(names) > 0 || err != nil && !errors.Is(err, io.EOF) {
		return absent, nil
	}
	rec := maps.Clone(absent)
	rec[md] = true
	return rec, nil
}

// createDirsMadeFirst makes the made file's directory, records made, then makes the other directories absent: the made
// file names each before it exists, so a run stopped between keeps its provenance; only the made file's own directory,
// made first, can be lost that way (Codex MED on 3095a50).
func (c component) createDirsMadeFirst(cfg Config, host *os.Root, absent map[string]bool, made []string) error {
	md := path.Dir(madeFile)
	if err := c.createDirs(host, map[string]bool{md: absent[md]}); err != nil {
		return err
	}
	if err := recordMade(cfg, host, made); err != nil {
		return err
	}
	rest := maps.Clone(absent)
	delete(rest, md)
	return c.createDirs(host, rest)
}

// decoyRulesHeld is whether the decoys' rules file is the text of the installed decoy state, both root's.
func decoyRulesHeld(cfg Config, host *os.Root) error {
	gid, err := cfg.LookupGroup(decoyGroup)
	if err != nil {
		return fmt.Errorf("/%s without the decoys' group %s: %w", decoyRules, decoyGroup, err)
	}
	st, err := decoy.LoadState(filepath.Join(cfg.Root, decoyState), decoy.Owner{UID: cfg.UID, GID: gid})
	if err != nil {
		return fmt.Errorf("/%s without an installed decoy state: %w", decoyRules, err)
	}
	rules, err := rootFile(cfg, host, decoyRules, 0o640, maxConfBytes)
	if err != nil {
		return err
	}
	if string(rules) != string(decoy.RulesText(st)) {
		return fmt.Errorf("/%s is not the installed decoy state's rules: move it out first", decoyRules)
	}
	return nil
}

// OverSensor is whether a sensor install finished here (sensorDone): the decoys are installed over the sensor.
func OverSensor(cfg Config) bool {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return false
	}
	defer host.Close() //nolint:errcheck // read-only
	return sensorDone(cfg, host) == nil
}

// sensorDone is nil where a sensor install got to its end: the made file says one ran, its rules and Laurel's files
// are root's, and auditd starts at boot. A rules file alone, from an install stopped early, selects no mode the decoy
// service depends on (Codex MED on 3095a50).
func sensorDone(cfg Config, host *os.Root) error {
	made, err := readMade(cfg, host)
	if err != nil {
		return err
	}
	if !slices.Contains(made, madeSensor) {
		return fmt.Errorf("/%s/%s without a sensor install in /%s: install the sensor again", rulesDir, sensorRulesName, madeFile)
	}
	for _, f := range append([]string{rulesDir + "/" + sensorRulesName}, laurelFiles...) {
		switch ok, err := rootPresent(cfg, host, f); {
		case err != nil:
			return err
		case !ok:
			return fmt.Errorf("the sensor install did not finish, /%s is missing: install the sensor again", f)
		}
	}
	if !slices.Contains(made, madeFinished) {
		return errors.New("the sensor install did not finish: install the sensor again")
	}
	return nil
}

// decoyRelease is the decoys' signed release in dir: their own bundle where it lies there, else the sensor's, which
// carries their files under the same signature (ADR 0104). Either is checked whole before anything is used.
func decoyRelease(ctx context.Context, cfg Config, host *os.Root, dir, fingerprint string, d *Decision) (Release, error) {
	if in, err := os.OpenRoot(dir); err == nil {
		_, own := in.Lstat(decoyComponent.bundle())
		_, carried := in.Lstat(sensorComponent.bundle())
		_ = in.Close() // read-only
		if errors.Is(own, fs.ErrNotExist) && carried == nil {
			return sensorComponent.released(ctx, cfg, host, dir, fingerprint, d)
		}
	}
	return decoyComponent.released(ctx, cfg, host, dir, fingerprint, d)
}

// madeFile lists what the sensor's and the decoys' installs over the sensor made that the host had not: each directory
// they created and auditd's enablement. The remove takes back exactly these (ADR 0104); a line is added once.
const (
	madeFile    = "usr/local/lib/balistid/made"
	madeEnabled = "enabled auditd.service" // written by installs before 4c0fa0b's reply round; read, never acted on
	// madeFinished is the line a sensor install records after its last step (Codex reply round on 4c0fa0b, F4).
	madeFinished = "finished sensor"
	// madeSensor is the line every sensor install records before its first write, so a reinstall knows the Laurel
	// files there are its own even when it made nothing else (/code-review on 6c48cdd).
	madeSensor  = "installed sensor"
	auditdWants = "etc/systemd/system/multi-user.target.wants/auditd.service"
)

// madeDirs are the directories a made line may name: those the sensor and the decoy component create.
var madeDirs = slices.Compact(slices.Sorted(slices.Values(slices.Concat(sensorComponent.created, decoyComponent.created))))

// augenrulesFiles are what augenrules writes at each boot once auditd runs; a host without them before the sensor
// gets a "gen" line, so the remove takes them (critic on 5b62ff4).
var augenrulesFiles = []string{"etc/audit/audit.rules", "etc/audit/audit.rules.prev"}

// augenrulesHeader is the first line augenrules writes to every audit.rules it merges from rules.d.
const augenrulesHeader = "## This file is automatically generated from /etc/audit/rules.d"

// laurelFiles are the sensor's Laurel configuration: a host's own, which no sensor install wrote, is refused, as the
// install would replace it and the remove delete it (critic on 5b62ff4).
var laurelFiles = []string{"etc/audit/plugins.d/laurel.conf", "etc/laurel/config.toml"}

// readMade reads madeFile, root's 0644, every line one the installs write; none when it is absent.
func readMade(cfg Config, host *os.Root) ([]string, error) {
	if ok, err := present(host, madeFile); err != nil || !ok {
		return nil, err
	}
	b, err := rootFile(cfg, host, madeFile, 0o644, 4<<10)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for _, l := range lines {
		d, dir := strings.CutPrefix(l, "dir ")
		g, gen := strings.CutPrefix(l, "gen ")
		known := dir && slices.Contains(madeDirs, d) || gen && slices.Contains(augenrulesFiles, g) || l == madeEnabled || l == madeFinished ||
			l == madeSensor
		if !known {
			return nil, fmt.Errorf("/%s: %+q is no line an install writes", madeFile, l)
		}
	}
	return lines, nil
}

// recordMade adds lines to madeFile that it does not hold yet.
func recordMade(cfg Config, host *os.Root, add []string) error {
	lines, err := readMade(cfg, host)
	if err != nil {
		return err
	}
	n := len(lines)
	for _, l := range add {
		if !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	if len(lines) == n {
		return nil
	}
	if err := wholefile.WriteIn(host, madeFile, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return fmt.Errorf("step write /%s: %w", madeFile, err)
	}
	return nil
}

// madeDirsOf is a made line for each of dirs that preflight found absent.
func madeDirsOf(dirs []string, absent map[string]bool) []string {
	var lines []string
	for _, d := range dirs {
		if absent[d] {
			lines = append(lines, "dir "+d)
		}
	}
	return lines
}

// recorderMarks are files only the recorder installs: one present is a recorder host, which the sensor refuses.
var recorderMarks = []string{rulesDir + "/balistid.rules", "usr/local/lib/balistid/balistid-collector",
	"etc/systemd/system/balistid-collector.service", auditdOrig}

// Sensor installs the sensor component from dir (ADR 0104). Every check, the signature first, runs before the first
// write; a refusal changes nothing: before it only ssh-keygen -Y verify and the decision's logger run, every host-changing command after it, through cfg.Run (TestOnlyRunChangesTheHost). A failed step stops with what was written in place. It enables auditd and starts
// nothing: the reboot loads the rules. Every outcome is logged.
func Sensor(ctx context.Context, cfg Config, dir, fingerprint string) error {
	d := Decision{Outcome: "installed", Component: "sensor", Version: buildinfo.Version}
	writing := false
	err := sensor(ctx, cfg, dir, fingerprint, &d, &writing)
	switch {
	case err != nil && writing:
		d.Outcome, d.Reason = "stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "refused", err.Error()
	}
	cfg.Log(ctx, d)
	return err
}

func sensor(ctx context.Context, cfg Config, dir, fingerprint string, d *Decision, writing *bool) error {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every write is synced by WriteIn
	c := sensorComponent
	r, err := c.released(ctx, cfg, host, dir, fingerprint, d)
	if err != nil {
		return err
	}
	if err := sensorHostReady(cfg, host); err != nil {
		return err
	}
	absent, err := preflight(cfg, host, c, r)
	if err != nil {
		return err
	}
	before, err := readMade(cfg, host)
	if err != nil {
		return err
	}
	again := slices.Contains(before, madeSensor) // a sensor install ran here: its Laurel files are its own
	for _, f := range laurelFiles {
		switch ok, err := present(host, f); {
		case err != nil:
			return err
		case ok && !again:
			return fmt.Errorf("/%s is there and no sensor install wrote it: move it away first", f)
		}
	}
	// augenrules replaces audit.rules at the next boot, and the remove could not bring a host's own back: a first install
	// takes a host without them, or with augenrules' own output, which holds only what rules.d held and the next merge
	// writes again (Codex MED on 3095a50; Product on f965515: an Arch host that ever ran auditd has one).
	for _, g := range augenrulesFiles {
		switch ok, err := present(host, g); {
		case err != nil:
			return err
		case ok && !again:
			b, err := rootFile(cfg, host, g, 0o640, maxConfBytes)
			if err != nil {
				return err
			}
			if g == augenrulesFiles[1] { // an earlier ruleset augenrules kept, which its next merge overwrites (F5)
				return fmt.Errorf("/%s is there, an earlier ruleset augenrules would overwrite at the next boot: "+
					"move it away first", g)
			}
			if !strings.HasPrefix(string(b), augenrulesHeader+"\n") {
				return fmt.Errorf("/%s is there, not augenrules' output, and augenrules would replace it at the next boot: "+
					"move it away first", g)
			}
		}
	}
	rec, err := stoppedMadeDir(cfg, host, absent)
	if err != nil {
		return err
	}
	made := append([]string{madeSensor}, madeDirsOf(c.created, rec)...)
	for _, g := range augenrulesFiles {
		switch ok, err := present(host, g); {
		case err != nil:
			return err
		case !ok && !again:
			made = append(made, "gen "+g)
		}
	}
	*writing = true
	// The made file is written before the directories it names exist, so a run stopped between keeps their provenance;
	// only its own directory, made first, can be lost that way (Codex MED on 3095a50).
	if err := c.createDirsMadeFirst(cfg, host, absent, made); err != nil {
		return err
	}
	if err := c.writeFiles(host, r, absent, false); err != nil {
		return err
	}
	// systemd decides: enable refuses a masked unit and does nothing more for one already enabled. The remove never
	// disables auditd, since no link tells what the host had before (Codex reply round on 4c0fa0b, F3 and new 1).
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "enable", "--", "auditd.service"}); err != nil {
		return err
	}
	if err := c.writeInstaller(host, r); err != nil {
		return err
	}
	// Recorded after the last step succeeded: only a finished install selects the sensor mode (F4).
	return recordMade(cfg, host, []string{madeFinished})
}

// sensorHostReady refuses a host the sensor cannot run on as installed: its programs missing or writable by others,
// no _laurel, the recorder installed, or rules augenrules would merge that are not the decoys' (ADR 0104). It reads no
// kernel command line: the sensor needs no audit=1.
func sensorHostReady(cfg Config, host *os.Root) error {
	for _, p := range slices.Concat(hostPrograms, []string{"usr/bin/systemctl"}) {
		if err := rootProgram(cfg, host, p); err != nil {
			return err
		}
	}
	for _, p := range optionalPrograms {
		p = usrMerged(host, p)
		if _, err := host.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := rootProgram(cfg, host, p); err != nil {
			return err
		}
	}
	if err := bootPath(cfg, host); err != nil {
		return err
	}
	if _, err := cfg.LookupUser("_laurel"); err != nil {
		return fmt.Errorf("no user _laurel: install Laurel from packaging/laurel first: %w", err)
	}
	for _, m := range recorderMarks {
		switch _, err := host.Lstat(m); {
		case err == nil:
			return fmt.Errorf("the recorder is installed (/%s): the sensor goes on a host without it", m)
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("cannot stat /%s: %w", m, err)
		}
	}
	names, err := dirNames(cfg, host, rulesDir)
	if err != nil {
		return err
	}
	// A rules file passes by its provenance, not its name (Codex HIGH on 3095a50): the sensor's own only where a sensor
	// install ran, the decoys' only as the text of the installed decoy state.
	made, err := readMade(cfg, host)
	if err != nil {
		return err
	}
	var other []string
	for _, n := range names {
		switch {
		case !strings.HasSuffix(n, ".rules"):
		case n == sensorRulesName && slices.Contains(made, madeSensor):
		case n == decoyRulesName:
			if err := decoyRulesHeld(cfg, host); err != nil {
				return err
			}
		default:
			other = append(other, n)
		}
	}
	if len(other) > 0 {
		slices.Sort(other)
		return fmt.Errorf("/%s holds rules the sensor does not own, which its -D would delete; move them out first: %s",
			rulesDir, strings.Join(other, " "))
	}
	return nil
}
