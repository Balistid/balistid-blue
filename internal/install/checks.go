package install

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// unitsAsWritten refuses a unit that runs, or that a drop-in or a file other than the one this install writes
// would change. systemd answers only for what it has loaded, so before the reload a unit with no file yet passes,
// and after it only the installed file does. Not checked: .wants/ and manager-wide settings; only root writes them.
func unitsAsWritten(ctx context.Context, cfg Config, units []string, reloaded bool) error {
	blocks, err := cfg.Show(ctx, units, unitProps)
	if err != nil {
		return fmt.Errorf("cannot query the units: %w", err)
	}
	if len(blocks) != len(units) {
		return errors.New("cannot query the units: an answer per unit is missing")
	}
	for i, u := range units {
		b := blocks[i]
		if a := b["ActiveState"]; !reloaded && a != "inactive" && a != "failed" {
			return fmt.Errorf("%s is %q, not stopped", u, a)
		}
		if b["DropInPaths"] != "" {
			return fmt.Errorf("%s has drop-ins", u)
		}
		if f := b["FragmentPath"]; f != unitDir+u && (reloaded || f != "") {
			return fmt.Errorf("%s is loaded from %q, not %s", u, f, unitDir+u)
		}
	}
	return nil
}

// preflight checks every path the install of c writes or creates, or tmpfiles makes, before the first
// write, and returns those absent. Absent means only "does not exist": any other error refuses. Nothing found is
// repaired, since others may have prepared it.
func preflight(cfg Config, host *os.Root, c component, r Release) (map[string]bool, error) {
	for _, dir := range c.trusted {
		if _, err := trustedPath(cfg, host, dir); err != nil {
			return nil, err
		}
	}
	var made []wantDir
	for _, name := range c.tmpfiles {
		var err error
		if made, err = tmpfilesDirs(cmp.Or(c.tmpRoot, stateDir), name, r.Files[name], made); err != nil {
			return nil, err
		}
	}
	var dirs []wantDir
	for _, dir := range append(slices.Clone(c.created), stateDir) {
		dirs = append(dirs, wantDir{dir, "root", "root", fs.ModeDir | 0o755})
	}
	absent := map[string]bool{}
	for _, d := range slices.Concat(dirs, made) {
		fi, err := host.Lstat(d.name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			absent[d.name] = true
			continue
		case err != nil:
			return nil, fmt.Errorf("cannot stat /%s: %w", d.name, err)
		}
		// Owners are looked up only for what exists: before sysusers they may not.
		uid, gid, err := d.owner(cfg)
		if err != nil {
			return nil, fmt.Errorf("/%s: %w", d.name, err)
		}
		// tmpfiles restores the mode of a directory it gives to a user other than root, who owns and may change it;
		// one writable by others is still refused, since anyone could plant a link there before tmpfiles runs.
		mode := d.mode
		if d.user != "root" && fi.IsDir() {
			mode = fi.Mode() &^ 0o002
		}
		if err := ownedAs(fi, uid, gid, mode); err != nil {
			return nil, fmt.Errorf("/%s: %w", d.name, err)
		}
	}
	for _, f := range c.table {
		if absent[path.Dir(f.dest)] {
			absent[f.dest] = true
			continue
		}
		fi, err := host.Lstat(f.dest)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			absent[f.dest] = true
		case err != nil:
			return nil, fmt.Errorf("cannot stat /%s: %w", f.dest, err)
		case !fi.Mode().IsRegular():
			return nil, fmt.Errorf("/%s is not a regular file", f.dest)
		}
	}
	return absent, nil
}

// wantDir is a directory the install creates, or tmpfiles makes, as it must be when it exists already.
type wantDir struct {
	name, user, group string
	mode              fs.FileMode
}

func (d wantDir) owner(cfg Config) (uid, gid int, err error) {
	uid, gid = cfg.UID, cfg.GID
	if d.user != "root" {
		if uid, err = cfg.LookupUser(d.user); err != nil {
			return 0, 0, fmt.Errorf("no user %s: %w", d.user, err)
		}
	}
	if d.group != "root" {
		if gid, err = cfg.LookupGroup(d.group); err != nil {
			return 0, 0, fmt.Errorf("no group %s: %w", d.group, err)
		}
	}
	return uid, gid, nil
}

var tmpfilesLine = regexp.MustCompile(`^d (/var/lib/[a-z0-9_-]+(?:/[a-z0-9_-]+)*) ([0-7]{4}) ([a-z_][a-z0-9_-]*) ([a-z_][a-z0-9_-]*) -$`)

// tmpfilesDirs appends to dirs the directories the release's tmpfiles.conf named name makes, all at or under root,
// the component's own directory. Any other line but a comment or a blank one is refused: the installer checks before
// tmpfiles runs only what it can read here. Each file is read alone, as tmpfiles reads it.
func tmpfilesDirs(root, name string, conf []byte, dirs []wantDir) ([]wantDir, error) {
	for i, line := range strings.Split(strings.TrimSuffix(string(conf), "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := tmpfilesLine.FindStringSubmatch(line)
		if m == nil || m[1] != "/"+root && !strings.HasPrefix(m[1], "/"+root+"/") {
			return nil, fmt.Errorf("%s: line %d is not a directory the installer can check", name, i+1)
		}
		bits, err := strconv.ParseUint(m[2], 8, 32)
		if err != nil || bits&^0o2777 != 0 {
			return nil, fmt.Errorf("%s: line %d: a mode other than permissions and setgid", name, i+1)
		}
		mode := fs.ModeDir | fs.FileMode(bits&0o777)
		if bits&0o2000 != 0 {
			mode |= fs.ModeSetgid
		}
		dir := strings.TrimPrefix(m[1], "/")
		// Preflight checks what tmpfiles will make; a directory whose parent it does not make is not checked whole.
		if parent := path.Dir(dir); dir != root && parent != root &&
			!slices.ContainsFunc(dirs, func(d wantDir) bool { return d.name == parent }) {
			return nil, fmt.Errorf("%s: line %d: its parent directory is not listed before it", name, i+1)
		}
		dirs = append(dirs, wantDir{dir, m[3], m[4], mode})
	}
	return dirs, nil
}

func runAll(ctx context.Context, cfg Config, argvs ...[]string) error {
	for _, argv := range argvs {
		if err := cfg.Run(ctx, argv); err != nil {
			return fmt.Errorf("step %s: %w", path.Base(argv[0]), err)
		}
	}
	return nil
}

// runCommand runs argv with nothing of the caller's environment but the C locale; its output goes to stderr.
// Every command that changes the host runs through cfg.Run, so a refusal, which returns before the first, changes
// nothing. Outside it only two read-only programs run: ssh-keygen -Y verify (verify.go) and logger for the decision
// (decision.go); TestOnlyRunChangesTheHost holds that (Codex MED on 3095a50).
func runCommand(ctx context.Context, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // fixed absolute binaries and argv from this package
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}

func lookupUID(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("look up %s: %w", name, err)
	}
	return strconv.Atoi(u.Uid) //nolint:wrapcheck // a number the passwd file holds
}

func lookupGID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("look up %s: %w", name, err)
	}
	return strconv.Atoi(g.Gid) //nolint:wrapcheck // a number the group file holds
}
