package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
)

// runnerTable is the runner component (ADR 0011, 0058) in the order it is written; the installer goes last, so a
// stop leaves the one that ran in place.
var runnerTable = []target{
	{"balistid-runner", "usr/local/lib/balistid/balistid-runner", 0o755},
	{"balistid-runner-build.service", "etc/systemd/system/balistid-runner-build.service", 0o644},
	{"balistid-runner-tick.service", "etc/systemd/system/balistid-runner-tick.service", 0o644},
	{"balistid-runner-tick.timer", "etc/systemd/system/balistid-runner-tick.timer", 0o644},
	{"sysusers.conf", "etc/sysusers.d/balistid-runner.conf", 0o644},
	{"tmpfiles.conf", "etc/tmpfiles.d/balistid-runner.conf", 0o644},
	{signersName, path.Join(signersDir, signersName), 0o644},
	{"balistid-install", "usr/local/lib/balistid/balistid-install", 0o755},
}

var (
	// runnerComponent's created directories and stateDir are absent or exactly root:root 0755, whatever
	// tmpfiles.conf (which makes stateDir) says.
	runnerComponent = component{name: "runner", table: runnerTable,
		units:    []string{"balistid-runner-tick.timer", "balistid-runner-tick.service", "balistid-runner-build.service"},
		trusted:  []string{"etc/systemd/system", "usr/local/lib", "var/lib"},
		created:  []string{"usr/local/lib/balistid", "etc/sysusers.d", "etc/tmpfiles.d", signersDir},
		tmpfiles: []string{"tmpfiles.conf"}}
	maintainerDirs = []string{stateDir + "/inbox", stateDir + "/objects"}
)

const (
	runnerGroup = "balistid-runner"
	agentsGroup = "balistid-agents"
)

// Runner installs the runner component from dir for maintainer, who owns its inbox and objects (ADR 0011,
// point 5). Every check, the signature first, runs before the first write; a refusal changes nothing and runs
// no command. A failed step stops with what was written in place: there is no rollback, as before. It starts
// nothing. Every outcome is logged through cfg.Log.
func Runner(ctx context.Context, cfg Config, dir, maintainer, fingerprint string) error {
	d := Decision{Outcome: "installed", Component: "runner", Version: buildinfo.Version}
	writing := false
	err := runner(ctx, cfg, dir, maintainer, fingerprint, &d, &writing)
	switch {
	case err != nil && writing:
		d.Outcome, d.Reason = "stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "refused", err.Error()
	}
	cfg.Log(ctx, d)
	return err
}

func runner(ctx context.Context, cfg Config, dir, maintainer, fingerprint string, d *Decision, writing *bool) error {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every write is synced by WriteIn
	c := runnerComponent
	r, err := c.released(ctx, cfg, host, dir, fingerprint, d)
	if err != nil {
		return err
	}
	muid, err := maintainerUID(cfg, maintainer)
	if err != nil {
		return err
	}
	if err := unitsAsWritten(ctx, cfg, c.units, false); err != nil {
		return err
	}
	var extra []wantDir
	for _, dir := range maintainerDirs {
		extra = append(extra, wantDir{dir, maintainerOwner, runnerGroup, fs.ModeDir | fs.ModeSetgid | 0o750})
	}
	absent, err := preflight(cfg, host, c, muid, extra, r)
	if err != nil {
		return err
	}
	*writing = true
	return apply(ctx, cfg, host, r, maintainer, muid, absent)
}

// maintainerUID is the uid of a regular user by a plain name, never root or a system account.
func maintainerUID(cfg Config, name string) (int, error) {
	if !maintainerName.MatchString(name) || name == "root" {
		return 0, errors.New("bad maintainer name")
	}
	uid, err := cfg.LookupUser(name)
	if err != nil {
		return 0, fmt.Errorf("no user %s: %w", name, err)
	}
	if uid < 1000 || uid > 60000 {
		return 0, fmt.Errorf("%s is not a regular user", name)
	}
	return uid, nil
}

// apply writes as the shell installer did: directories, then each file whole, then systemd's users, directories
// and units; it checks the units again after the reload and writes itself last. Each error names its step.
func apply(ctx context.Context, cfg Config, host *os.Root, r Release, maintainer string, muid int, absent map[string]bool) error {
	c := runnerComponent
	if err := c.createDirs(host, absent); err != nil {
		return err
	}
	if err := c.writeFiles(host, r, absent, false); err != nil {
		return err
	}
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemd-sysusers", "/etc/sysusers.d/balistid-runner.conf"},
		[]string{"/usr/bin/systemd-tmpfiles", "--create", "/etc/tmpfiles.d/balistid-runner.conf"}); err != nil {
		return err
	}
	if err := createMaintainerDirs(cfg, host, muid, absent); err != nil {
		return err
	}
	if err := runAll(ctx, cfg, []string{"/usr/sbin/usermod", "-aG", agentsGroup, maintainer},
		[]string{"/usr/bin/systemctl", "daemon-reload"}); err != nil {
		return err
	}
	if err := unitsAsWritten(ctx, cfg, c.units, true); err != nil {
		return fmt.Errorf("step check after the reload: %w", err)
	}
	return c.writeInstaller(host, r)
}

// createMaintainerDirs creates inbox and objects where absent, owned by the maintainer and the group sysusers just
// made, in the directory tmpfiles just made, checked again first.
func createMaintainerDirs(cfg Config, host *os.Root, muid int, absent map[string]bool) error {
	if err := rootDir(cfg, host, stateDir); err != nil {
		return fmt.Errorf("step check after tmpfiles: %w", err)
	}
	gid, err := cfg.LookupGroup(runnerGroup)
	if err != nil {
		return fmt.Errorf("step look up %s: %w", runnerGroup, err)
	}
	for _, dir := range maintainerDirs {
		if !absent[dir] {
			continue
		}
		if err := errors.Join(host.Mkdir(dir, 0o700), host.Chown(dir, muid, gid), host.Chmod(dir, fs.ModeSetgid|0o750)); err != nil {
			return fmt.Errorf("step create /%s: %w", dir, err)
		}
	}
	return nil
}
