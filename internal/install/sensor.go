package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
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

var sensorComponent = component{name: "sensor", table: sensorTable,
	trusted: []string{"usr/local/lib", "etc/audit", rulesDir, "etc/audit/plugins.d"},
	created: []string{"usr/local/lib/balistid", signersDir, "etc/laurel"},
}

// recorderMarks are files only the recorder installs: one present is a recorder host, which the sensor refuses.
var recorderMarks = []string{rulesDir + "/balistid.rules", "usr/local/lib/balistid/balistid-collector",
	"etc/systemd/system/balistid-collector.service", auditdOrig}

// Sensor installs the sensor component from dir (ADR 0104). Every check, the signature first, runs before the first
// write; a refusal changes nothing and runs no command. A failed step stops with what was written in place. It
// enables auditd and starts nothing: the reboot loads the rules. Every outcome is logged.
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
	*writing = true
	if err := c.createDirs(host, absent); err != nil {
		return err
	}
	if err := c.writeFiles(host, r, absent, false); err != nil {
		return err
	}
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "enable", "--", "auditd.service"}); err != nil {
		return err
	}
	return c.writeInstaller(host, r)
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
	var other []string
	for _, n := range names {
		if strings.HasSuffix(n, ".rules") && n != sensorRulesName && n != decoyRulesName {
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
