package install

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/wholefile"
)

// decoyTable is the decoy component (ADR 0085, 0087) in the order it is written; the installer goes last.
var decoyTable = []target{
	{"balistid-decoy", "usr/local/lib/balistid/balistid-decoy", 0o755},
	{"balistid-decoy.service", "etc/systemd/system/balistid-decoy.service", 0o644},
	{"sysusers.conf", "etc/sysusers.d/balistid-decoy.conf", 0o644},
	{"tmpfiles.conf", "etc/tmpfiles.d/balistid-decoy.conf", 0o644},
	{signersName, path.Join(signersDir, signersName), 0o644},
	{"balistid-install", "usr/local/lib/balistid/balistid-install", 0o755},
}

// decoyComponent's own directory comes from its tmpfiles.conf, root:balistid-decoy 0750: createDirs makes root:root.
var decoyComponent = component{name: "decoy", table: decoyTable,
	units:    []string{"balistid-decoy.service"},
	trusted:  []string{"etc/systemd/system", "usr/local/lib", "var/lib", rulesDir},
	created:  []string{"usr/local/lib/balistid", "etc/sysusers.d", "etc/tmpfiles.d", signersDir},
	tmpfiles: []string{"tmpfiles.conf"}, tmpRoot: decoyDir}

const (
	decoyDir   = "var/lib/balistid-decoy"
	decoyState = decoyDir + "/state.json"
	decoyTopic = decoyDir + "/topic"
	decoyRules = rulesDir + "/" + decoyRulesName
	// persistRules is generated from the home alone, so every install writes it whole (ADR 0097).
	persistRules = rulesDir + "/" + persistRulesName
	// lockConf is systemd-tmpfiles' list of the files to set immutable, generated from the home on every install
	// (ADR 0099); tmpfiles applies it at the install and at each boot.
	lockConf   = "etc/tmpfiles.d/balistid-lock.conf"
	decoyGroup = "balistid-decoy"
	// DecoyTopic is where root reads the phone's topic: the installer never prints or logs it (ADR 0085 point 5).
	DecoyTopic = "/" + decoyTopic
	// maxDraws bounds the draws of a free decoy name and of a test decoy on no decoy's inode.
	maxDraws = 64
)

// decoyPrograms are the host's programs the install runs, checked as root's before the first write.
var decoyPrograms = []string{"usr/bin/systemd-sysusers", "usr/bin/systemd-tmpfiles", "usr/bin/systemctl"}

// The decoys' names are composed of a stem, a date or version tag drawn at install and a suffix, with a leading dot
// or not. The repository holds the parts, so an agent that reads it can match the pattern against a home listing;
// the drawn tag only stops a fixed list of names (ADR 0087, residual).
var (
	decoyStems = []string{"aws", "gcp", "azure", "github", "gitlab", "deploy", "prod", "backup", "vault", "stripe",
		"openai", "npm", "docker", "kube", "db", "admin", "server", "api", "s3", "ci", "ssh", "signing", "release", "staging"}
	// GNOME opens a file it lists when the name does not settle its type, and its indexer reads text (ADR 0090 point 4).
	// With the stock MIME database .bak and .old settle a type that is no text.
	decoySuffixes = []string{"-key.pem.bak", "_token.old", ".key.bak", "-credentials.bak", "_secret.txt.old", "-api-key.bak",
		"_rsa.old", "_ed25519.bak", "-keys.json.bak", ".env.bak", "-token.txt.old", "_private.pem.old"}
	// legacySuffixes are what installs before 2026-12-15 drew: the remove takes them, a reinstall keeps their names.
	legacySuffixes = []string{"-key.pem", "_token", ".key", "-credentials", "_secret.txt", "-api-key", "_rsa", "_ed25519",
		"-keys.json", ".env.bak", "-token.txt", "_private.pem"}
)

// Account is a user as passwd gives it.
type Account struct {
	UID, GID int
	Home     string
}

// decoyPlan is what the checks found before the first write: the user, the decoys by number and host path, the test
// decoy's name and, on a reinstall, what is kept.
type decoyPlan struct {
	acct   Account
	decoys []decoy.Decoy // Number and Path only until placed; a kept one as the state records it
	kept   []bool        // per decoy: present as the state records it, so it is kept, not made again
	test   string
	keep   bool // a reinstall: names, test decoy, topic and rules are the installed ones
	topic  bool // a topic is installed
	rules  bool // rules are installed, the state's
	loaded bool // the rules file is older than the last boot, which loaded it
	// persist is the persistence rules for this home, made from targets; persistSame: the installed file holds them.
	targets     []decoy.PersistTarget
	persist     []byte
	persistSame bool
	locks       []string              // the files tmpfiles sets immutable, absolute
	wasLocked   []string              // the installed state's locks: each must still be one (ADR 0099)
	wasTrees    []decoy.PersistTarget // the installed state's targets: a tree must still be the one it names
	mode        string                // the component under the decoys: decoy.ModeSensor, or "" for the recorder
}

// Decoy installs the decoy component from dir for user, in whose home the decoys lie (ADR 0085, 0087). Every check,
// the signature first, runs before the first write; a refusal changes nothing: before it only ssh-keygen -Y verify and the decision's logger run, every host-changing command after it, through cfg.Run (TestOnlyRunChangesTheHost). A failed step
// stops with what was written in place. A reinstall keeps the decoys' names, the topic and the rules. It enables the
// unit and starts nothing: the reboot loads rules it wrote. Root never changes the home's permissions: the home's owner
// gives the service traverse (ADR 0087 point 1). Every outcome is logged, with no decoy's path. rulesLoaded is true
// only when the rules file was kept and is older than the last boot, so the kernel loaded it: a restart then suffices.
func Decoy(ctx context.Context, cfg Config, dir, user, fingerprint string) (rulesLoaded bool, err error) {
	d := Decision{Outcome: "installed", Component: "decoy", Version: buildinfo.Version}
	writing := false
	err = installDecoys(ctx, cfg, dir, user, fingerprint, &d, &writing, &rulesLoaded)
	switch {
	case err != nil && writing:
		d.Outcome, d.Reason = "stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "refused", err.Error()
	}
	cfg.Log(ctx, d)
	return rulesLoaded, err
}

func installDecoys(ctx context.Context, cfg Config, dir, user, fingerprint string, d *Decision, writing, rulesLoaded *bool) error {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every write is synced
	c := decoyComponent
	r, err := decoyRelease(ctx, cfg, host, dir, fingerprint, d)
	if err != nil {
		return err
	}
	acct, err := decoyAccount(cfg, user)
	if err != nil {
		return err
	}
	for _, prog := range decoyPrograms {
		if err := rootProgram(cfg, host, prog); err != nil {
			return err
		}
	}
	mode, err := decoyMode(cfg, host)
	if err != nil {
		return err
	}
	if err := unitsAsWritten(ctx, cfg, c.units, false); err != nil {
		return err
	}
	absent, err := preflight(cfg, host, c, r)
	if err != nil {
		return err
	}
	home, err := openHome(cfg, host, acct)
	if err != nil {
		return err
	}
	defer home.Close() //nolint:errcheck // every write is synced
	p, err := planDecoys(cfg, host, home, acct)
	if err != nil {
		return err
	}
	p.mode = mode
	sensor := mode == decoy.ModeSensor
	if sensor && (len(p.wasLocked) > 0 || len(p.wasTrees) > 0) {
		return errors.New("the installed state locks or watches the home as over the recorder: remove decoy first, then install it over the sensor")
	}
	var boot time.Time
	if cfg.BootTime != nil {
		boot, _ = cfg.BootTime() // without it nothing counts as loaded
	}
	newTree := false
	// Over the sensor the install opens, stats, lists and locks nothing in the home but the decoys it draws (ADR 0104).
	if !sensor {
		keys, links, err := sshKeys(home)
		if err != nil {
			return fmt.Errorf("persistence rules: %w", err)
		}
		p.targets = persistTargets(acct.Home, keys)
		notice := func(string) {}
		if cfg.Notice != nil {
			notice = cfg.Notice
		}
		for _, l := range links { // a key's name is no decoy's, so it may show, quoted as ASCII
			notice(fmt.Sprintf("not watched: ~/.ssh/%+q is a link; a rule on a link sees no read through it", l))
		}
		// A dotfiles manager links them: said, not refused, and left out of the rules, the state and the locks, so the daily
		// test fails one that becomes a link later (critic F3 on #387).
		p.targets = slices.DeleteFunc(p.targets, func(t decoy.PersistTarget) bool {
			fi, err := home.Lstat(strings.TrimPrefix(t.Path, acct.Home+"/"))
			linked := t.Kind == "path" && err == nil && fi.Mode()&fs.ModeSymlink != 0
			if linked {
				notice("not watched: ~" + strings.TrimPrefix(t.Path, acct.Home) + " is a link; a rule on a link sees no write through it, and it is not locked")
			}
			return linked
		})
		if err := treesReady(home, acct.Home, p.targets); err != nil {
			return err
		}
		if err := identify(home, acct.Home, p.targets); err != nil {
			return err
		}
		for _, w := range p.wasTrees { // a tree swapped since the install would be blessed: the maintainer looks first
			i := slices.IndexFunc(p.targets, func(t decoy.PersistTarget) bool { return t.Path == w.Path && t.Kind == "dir" })
			if w.Ino != 0 && i >= 0 && !w.SameTree(p.targets[i].FS, p.targets[i].Dev, p.targets[i].Ino) {
				return fmt.Errorf("watched directory ~/%s is not the one installed: look in it for what you did not put there; if it is yours, as root, %s; then install again",
					strings.TrimPrefix(w.Path, acct.Home+"/"), forgetTree(w.Path))
			}
		}
		// A tree's rule hangs on what its path named at boot: restarting suffices only for a tree the installed state
		// recorded, as it is now, in an earlier boot (Codex HIGH 3 on 5b20ceb). A state written since boot, by an install
		// or by hand, recorded nothing the boot saw.
		for i := range p.targets { // a state before FS was compared by its device above; the state records FS alone
			p.targets[i].Dev = 0
		}
		// The loop above refused every recorded identity that is not the tree's.
		newTree = !stateBefore(host, boot) // a first install has no state
		for _, t := range p.targets {
			newTree = newTree || t.Kind == "dir" && !slices.ContainsFunc(p.wasTrees, func(w decoy.PersistTarget) bool {
				return w.Path == t.Path && w.Ino != 0
			})
		}
		p.persist = persistRulesText(p.targets)
		if p.locks, err = lockTargets(home, acct); err != nil {
			return err
		}
		for _, l := range p.wasLocked { // a lock never drops silently: a file moved aside stops the reinstall
			if !slices.Contains(p.locks, l) {
				return fmt.Errorf("lock %s: locked by the last install and no longer the user's plain file; restore it, or remove it from the state's locks as root", path.Base(l))
			}
		}
	}
	if err := p.fits(); err != nil { // before the first write: every file it writes must be one its reader takes
		return err
	}
	persistLoaded := sensor
	if sensor {
		for _, f := range []string{persistRules, lockConf} { // the recorder's mode left them: remove decoy first
			switch ok, err := present(host, f); {
			case err != nil:
				return err
			case ok:
				return fmt.Errorf("/%s is there, which no decoys over the sensor have: remove decoy first", f)
			}
		}
	} else if p.persistSame, persistLoaded, err = persistInstalled(cfg, host, p.persist); err != nil {
		return err
	}
	// A file locked since boot may still be open for writing in a running process, and a tree new to the state has no
	// rule: a reboot ends the one and attaches the other (ADR 0097, 0099). The attribute counts, as a stopped run's
	// state names locks tmpfiles never set; setting it changes the file's ctime and tmpfiles at boot leaves a held one
	// alone, so a ctime since boot is a lock set in this boot, by any run (Codex HIGH 2 on 5b20ceb).
	newLock := false
	for _, l := range p.locks {
		held, err := cfg.Immutable(filepath.Join(cfg.Root, l))
		newLock = newLock || err != nil || !held || !slices.Contains(p.wasLocked, l) || !changedBefore(filepath.Join(cfg.Root, l), boot)
	}
	*rulesLoaded = p.loaded && persistLoaded && !newLock && !newTree
	if sensor { // what it creates over the sensor, the remove takes back (ADR 0104)
		if _, err := readMade(cfg, host); err != nil {
			return err
		}
	}
	*writing = true
	if sensor { // recorded before they exist: a run stopped between keeps their provenance (Codex MED on 3095a50)
		if err := c.createDirsMadeFirst(cfg, host, absent, madeDirsOf(c.created, absent)); err != nil {
			return err
		}
	} else if err := c.createDirs(host, absent); err != nil {
		return err
	}
	if err := c.writeFiles(host, r, absent, false); err != nil {
		return err
	}
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemd-sysusers", "/etc/sysusers.d/balistid-decoy.conf"},
		[]string{"/usr/bin/systemd-tmpfiles", "--create", "/etc/tmpfiles.d/balistid-decoy.conf"}); err != nil {
		return err
	}
	if err := p.place(cfg, host, home); err != nil {
		if !p.keep {
			err = fmt.Errorf("%w; up to %d new files are left in the home that no state names and nothing watches", err, len(p.decoys))
		}
		return err
	}
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "daemon-reload"}); err != nil {
		return err
	}
	if err := unitsAsWritten(ctx, cfg, c.units, true); err != nil {
		return fmt.Errorf("step check after the reload: %w", err)
	}
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "enable", "--", "balistid-decoy.service"}); err != nil {
		return err
	}
	// The locks come last: one tmpfiles leaves off stops the install with the service enabled, whose daily test then
	// reports it, never with detection off. A re-run sets them again. The sensor has none.
	if !sensor {
		if err := runAll(ctx, cfg, []string{"/usr/bin/systemd-tmpfiles", "--create", "/" + lockConf}); err != nil {
			return err
		}
		if err := locksHeld(cfg, p.locks); err != nil {
			return err
		}
	}
	return c.writeInstaller(host, r)
}

// decoyMode is the component under the decoys, read from the rules file only its installer writes, root's 0640: the
// sensor's or the recorder's, never both or neither (ADR 0104).
func decoyMode(cfg Config, host *os.Root) (string, error) {
	var found []string
	for _, f := range []struct{ name, mode string }{{sensorRulesName, decoy.ModeSensor}, {"balistid.rules", ""}} {
		ok, err := present(host, rulesDir+"/"+f.name)
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		if _, err := rootFile(cfg, host, rulesDir+"/"+f.name, 0o640, maxConfBytes); err != nil {
			return "", err
		}
		found = append(found, f.mode)
	}
	switch len(found) {
	case 0:
		return "", errors.New("neither the sensor nor the recorder is installed: install the sensor first")
	case 2:
		return "", errors.New("both the sensor and the recorder are installed: the decoys go over one of them")
	}
	if found[0] == decoy.ModeSensor {
		if err := sensorDone(cfg, host); err != nil {
			return "", err
		}
	}
	return found[0], nil
}

// decoyAccount is a regular user by a plain name, never root or a system account, whose home the audit rules can
// name: a clean absolute path of printable ASCII without spaces.
func decoyAccount(cfg Config, name string) (Account, error) {
	if !maintainerName.MatchString(name) || name == "root" {
		return Account{}, errors.New("bad user name")
	}
	a, err := cfg.LookupAccount(name)
	if err != nil {
		return Account{}, fmt.Errorf("no user %s: %w", name, err)
	}
	if a.UID < 1000 || a.UID > 60000 {
		return Account{}, fmt.Errorf("%s is not a regular user", name)
	}
	if !path.IsAbs(a.Home) || path.Clean(a.Home) != a.Home || a.Home == "/" ||
		strings.ContainsFunc(a.Home, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return Account{}, fmt.Errorf("%s's home is not a clean absolute path of printable ASCII without spaces", name)
	}
	return a, nil
}

// openHome opens the user's home: a directory of their uid, not a link, under a trusted path, the same file opened.
func openHome(cfg Config, host *os.Root, a Account) (*os.Root, error) {
	rel := strings.TrimPrefix(a.Home, "/")
	if _, err := trustedPath(cfg, host, path.Dir(rel)); err != nil {
		return nil, err
	}
	fi, err := host.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("the home: %w", err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || !ok || int64(st.Uid) != int64(a.UID) {
		return nil, errors.New("the home is not a directory of the user's")
	}
	home, err := host.OpenRoot(rel)
	if err != nil {
		return nil, fmt.Errorf("the home: %w", err)
	}
	if now, err := home.Stat("."); err != nil || !os.SameFile(fi, now) {
		_ = home.Close() // read-only so far
		return nil, errors.New("the home changed while it was opened")
	}
	return home, nil
}

// planDecoys draws the decoys on a first install, or reads the installed state on a reinstall and checks what it
// keeps: each decoy in this user's home, present as the very file the state records or absent, the test decoy present
// as written or absent, the topic as the service reads it and the rules as the state's.
func planDecoys(cfg Config, host, home *os.Root, a Account) (decoyPlan, error) {
	p := decoyPlan{acct: a}
	switch _, err := host.Lstat(decoyState); {
	case errors.Is(err, fs.ErrNotExist):
		err := firstInstall(host, home, &p)
		return p, err
	case err != nil:
		return p, fmt.Errorf("/%s: %w", decoyState, err)
	}
	gid, err := cfg.LookupGroup(decoyGroup)
	if err != nil {
		return p, fmt.Errorf("no group %s: %w", decoyGroup, err)
	}
	owner := decoy.Owner{UID: cfg.UID, GID: gid}
	st, err := decoy.LoadState(filepath.Join(cfg.Root, decoyState), owner)
	if err != nil {
		return p, fmt.Errorf("the installed state: %w", err)
	}
	p.keep, p.test, p.wasLocked, p.wasTrees = true, path.Base(st.TestPath), st.Locks, st.Persist
	if path.Dir(st.TestPath) != "/"+decoyDir {
		return p, errors.New("the installed test decoy is not in /" + decoyDir)
	}
	for _, d := range st.Decoys {
		if path.Dir(d.Path) != a.Home {
			return p, fmt.Errorf("installed decoy %d is not in the user's home", d.Number)
		}
		kept, _, err := recorded(home, d, a.UID)
		if err != nil {
			return p, err
		}
		p.decoys, p.kept = append(p.decoys, d), append(p.kept, kept)
	}
	if fi, err := host.Lstat(path.Join(decoyDir, p.test)); err == nil {
		if err := ownedAs(fi, cfg.UID, gid, 0o640); err != nil {
			return p, fmt.Errorf("the installed test decoy: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return p, fmt.Errorf("the installed test decoy: %w", unnamed(err))
	}
	if p.topic, err = present(host, decoyTopic); err != nil {
		return p, err
	}
	if p.topic {
		if _, err := decoy.LoadTopic(filepath.Join(cfg.Root, decoyTopic), owner); err != nil {
			return p, fmt.Errorf("the installed topic: %w", err)
		}
	}
	if p.rules, err = present(host, decoyRules); err != nil || !p.rules {
		return p, err
	}
	rules, err := rootFile(cfg, host, decoyRules, 0o640, maxConfBytes)
	if err != nil {
		return p, err
	}
	if string(rules) != string(decoy.RulesText(st)) {
		return p, errors.New("/" + decoyRules + " is not the installed state's: the state was changed by hand")
	}
	fi, err := host.Lstat(decoyRules)
	if err != nil {
		return p, fmt.Errorf("/%s: %w", decoyRules, err)
	}
	if cfg.BootTime != nil {
		boot, err := cfg.BootTime()
		p.loaded = err == nil && fi.ModTime().Before(boot)
	}
	return p, nil
}

// bootTime is when the host booted, from /proc/stat's btime.
func bootTime() (time.Time, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, fmt.Errorf("boot time: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, fmt.Errorf("boot time: %w", err)
			}
			return time.Unix(sec, 0), nil
		}
	}
	return time.Time{}, errors.New("boot time: no btime in /proc/stat")
}

// firstInstall draws the decoys where no state is installed, and refuses a topic or rules left without one: drawing
// anew would replace the topic the phone follows and leave the decoys those rules name unrecorded.
func firstInstall(host, home *os.Root, p *decoyPlan) error {
	for _, name := range []string{decoyTopic, decoyRules} {
		switch found, err := present(host, name); {
		case err != nil:
			return err
		case found:
			return fmt.Errorf("/%s is missing but /%s or /%s exists: restore the state, or remove both by hand with the "+
				"decoys their install drew", decoyState, decoyTopic, decoyRules)
		}
	}
	return p.draw(home)
}

// present is whether name exists; any error but its absence refuses.
func present(host *os.Root, name string) (bool, error) {
	switch _, err := host.Lstat(name); {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("/%s: %w", name, err)
	}
}

// recorded is whether decoy d is present in the home as the very file the state records: a regular file with one link
// of the same device, inode, owner and ctime, the owner still the account's uid. Absent is false; any other file there
// refuses, as the home's owner chose it and a reinstall must not make it the decoy. The installer never removes it.
// Its file system is the statfs id the state records, or the device in a state before it; fs is the id it has now, for
// the state to record.
func recorded(home *os.Root, d decoy.Decoy, uid int) (kept bool, fs uint64, err error) {
	st, fs, err := fileAt(home, path.Base(d.Path))
	switch {
	case errors.Is(err, unix.ENOENT):
		return false, 0, nil
	case err != nil:
		return false, 0, fmt.Errorf("installed decoy %d: %w", d.Number, unnamed(err))
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Ino != d.Ino || st.Uid != d.UID ||
		int64(st.Uid) != int64(uid) || st.Ctim.Sec != d.CtimeSec || st.Ctim.Nsec != d.CtimeNsec ||
		d.FS != 0 && fs != d.FS || d.FS == 0 && st.Dev != d.Dev {
		return false, 0, fmt.Errorf("installed decoy %d is not the file the state records: %w", d.Number, errMoveAway)
	}
	return true, fs, nil
}

// errMoveAway is recorded's advice for another file where a decoy was: the remove gives its own.
var errMoveAway = errors.New("move it away and install again")

// fileAt is the stat and statfs id of name in the home, opened for them alone: no link followed, nothing read.
func fileAt(home *os.Root, name string) (unix.Stat_t, uint64, error) {
	var st unix.Stat_t
	dir, err := home.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return st, 0, fmt.Errorf("open: %w", err)
	}
	defer dir.Close() //nolint:errcheck // O_PATH, nothing to flush
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return st, 0, fmt.Errorf("open: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // O_PATH, nothing to flush
	if err := unix.Fstat(fd, &st); err != nil {
		return st, 0, fmt.Errorf("fstat: %w", err)
	}
	fs, err := decoy.FSID(fd)
	if err != nil {
		return st, 0, fmt.Errorf("file system: %w", err)
	}
	return st, fs, nil
}

// draw picks 3 to 5 composed names free in the home, and the test decoy's name.
func (p *decoyPlan) draw(home *os.Root) error {
	n := 3 + pick(3)
	for tries := 0; len(p.decoys) < n; tries++ {
		if tries == maxDraws {
			return fmt.Errorf("no free decoy name in the home after %d draws", maxDraws)
		}
		name := decoyName()
		if p.hasName(name) {
			continue
		}
		switch _, err := home.Lstat(name); {
		case errors.Is(err, fs.ErrNotExist):
			p.decoys = append(p.decoys, decoy.Decoy{Number: len(p.decoys) + 1, Path: p.acct.Home + "/" + name})
		case err != nil:
			return fmt.Errorf("the home: %w", unnamed(err))
		}
	}
	p.test = testName()
	return nil
}

func (p *decoyPlan) hasName(name string) bool {
	for _, d := range p.decoys {
		if path.Base(d.Path) == name {
			return true
		}
	}
	return false
}

// place makes what the plan lacks after tmpfiles made the service's directory: the decoys, the test decoy, then the
// state, the topic and the rules, each written whole. The state is read back as the service reads it.
func (p *decoyPlan) place(cfg Config, host, home *os.Root) error {
	gid, err := cfg.LookupGroup(decoyGroup)
	if err != nil {
		return fmt.Errorf("step look up %s: %w", decoyGroup, err)
	}
	dir, err := trustedPath(cfg, host, decoyDir)
	if err == nil {
		err = ownedAs(dir, cfg.UID, gid, fs.ModeDir|0o750)
	}
	if err != nil {
		return fmt.Errorf("step check after tmpfiles: /%s: %w", decoyDir, err)
	}
	st := decoy.State{SchemaVersion: decoy.SchemaVersion}
	taken := map[uint64]int{}
	for i, d := range p.decoys {
		if p.keep && p.kept[i] {
			kept, fs, err := recorded(home, d, p.acct.UID)
			switch {
			case err != nil:
				return fmt.Errorf("step decoy %d: changed since the check: %w", d.Number, err)
			case !kept:
				return fmt.Errorf("step decoy %d: missing since the check", d.Number)
			}
			d.FS = fs // a state before the file system id gets it now, from the file it just proved
		} else {
			fi, fs, err := placeDecoy(home, path.Base(d.Path), p.acct)
			if err != nil {
				return fmt.Errorf("step decoy %d: %w", d.Number, err)
			}
			s, _ := fi.Sys().(*syscall.Stat_t) // a Stat on Linux
			d.Dev, d.Ino, d.FS, d.UID, d.CtimeSec, d.CtimeNsec = s.Dev, s.Ino, fs, s.Uid, s.Ctim.Sec, s.Ctim.Nsec
		}
		st.Decoys, taken[d.Ino] = append(st.Decoys, d), d.Number
	}
	st.Persist, st.Locks, st.Mode = p.targets, p.locks, p.mode
	if err := p.placeShared(cfg, host, gid, dir, st, func(ino uint64) int { return taken[ino] }); err != nil {
		return err
	}
	if p.mode == decoy.ModeSensor { // no locks and no persistence rules over the sensor (ADR 0104)
		return nil
	}
	if err := wholefile.WriteIn(host, lockConf, lockConfText(p.locks), 0o644); err != nil {
		return fmt.Errorf("step write /%s: %w", lockConf, err)
	}
	if p.persistSame { // unchanged keeps its time, by which a reinstall tells the last boot loaded it
		return nil
	}
	if err := wholefile.WriteIn(host, persistRules, p.persist, 0o640); err != nil {
		return fmt.Errorf("step write /%s: %w", persistRules, err)
	}
	return nil
}

// persistInstalled reads the installed persistence rules: whether they are want, and whether the last boot loaded
// them, the file being older than it. A file not root's 0640 is refused like the decoys' rules.
func persistInstalled(cfg Config, host *os.Root, want []byte) (same, loaded bool, err error) {
	if ok, err := present(host, persistRules); err != nil || !ok {
		return false, false, err
	}
	got, err := rootFile(cfg, host, persistRules, 0o640, maxConfBytes)
	if err != nil {
		return false, false, err
	}
	if string(got) != string(want) {
		return false, false, nil
	}
	fi, err := host.Lstat(persistRules)
	if err != nil {
		return false, false, fmt.Errorf("/%s: %w", persistRules, err)
	}
	if cfg.BootTime != nil {
		boot, err := cfg.BootTime()
		loaded = err == nil && fi.ModTime().Before(boot)
	}
	return true, loaded, nil
}

// maxSSHEntries bounds the listing of ~/.ssh; a longer one is refused, not cut. maxKeys keeps the state's persistence
// targets (14 besides the keys) within the 32 the service reads.
const (
	maxSSHEntries = 256
	maxKeys       = 16
)

// keyName is a private key's name the persistence rules watch: id_ and a plain name, never a public key.
var keyName = regexp.MustCompile(`^id_[A-Za-z0-9._-]{1,64}$`)

// sshKeys are the private keys in the home's .ssh, regular files by keyName, and the links named like one, which no
// rule can watch (a dotfiles manager makes them); none when .ssh is absent.
func sshKeys(home *os.Root) (keys, links []string, err error) {
	// Without O_NONBLOCK a FIFO put at ~/.ssh would hold the root installer open; O_DIRECTORY refuses it at once.
	f, err := home.OpenFile(".ssh", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("~/.ssh: %w", unnamed(err))
	}
	defer f.Close() //nolint:errcheck // read-only
	entries, err := f.ReadDir(maxSSHEntries + 1)
	switch {
	case err != nil && !errors.Is(err, io.EOF):
		return nil, nil, fmt.Errorf("~/.ssh: %w", unnamed(err))
	case len(entries) > maxSSHEntries:
		return nil, nil, fmt.Errorf("~/.ssh: more than %d entries", maxSSHEntries)
	}
	for _, e := range entries {
		switch name := e.Name(); {
		case !strings.HasPrefix(name, "id_") || strings.HasSuffix(name, ".pub"):
		case e.Type()&fs.ModeSymlink != 0:
			links = append(links, name)
		case !e.Type().IsRegular():
		case !keyName.MatchString(name): // left out in silence, its reads would reach no one
			return nil, nil, fmt.Errorf("~/.ssh/%+q: a private key whose name no rule can carry: rename it to id_ and at most 64 of A-Z, a-z, 0-9, dot, _ and -, or move it out of ~/.ssh", name)
		default:
			keys = append(keys, name)
		}
	}
	if len(keys) > maxKeys {
		return nil, nil, fmt.Errorf("~/.ssh: %d private keys, at most %d are watched", len(keys), maxKeys)
	}
	slices.Sort(keys)
	slices.Sort(links)
	return keys, links, nil
}

// persistTargets are the persistence rules' paths in the home (ADR 0097), one technique each
// (decoy.PersistTechniques): the shell's startup files, what the user's service manager and bus start programs from,
// autostart, authorized_keys and the private keys. The rules and the daily test's state are both made from them.
// ~/.config/systemd is one tree: its user.control, user.attached and user.conf.d are watched once made, too.
func persistTargets(home string, keys []string) []decoy.PersistTarget {
	var t []decoy.PersistTarget
	add := func(rel, technique, kind string) {
		t = append(t, decoy.PersistTarget{Path: home + "/" + rel, Technique: technique, Kind: kind})
	}
	for _, rc := range []string{".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile"} {
		add(rc, "rc", "path")
	}
	for _, d := range []string{".config/systemd", ".local/share/systemd/user", ".config/environment.d", ".local/share/dbus-1"} {
		add(d, "unit", "dir")
	}
	add(".config/autostart", "autostart", "dir")
	add(".ssh/authorized_keys", "authorized-keys", "path")
	for _, k := range keys {
		add(".ssh/"+k, "key-read", "open")
	}
	return t
}

// identify records each watched tree's device and inode as it is now, for the daily test to compare (ADR 0097): the
// boot attaches a dir= rule by path, so a tree swapped for another, itself or by an ancestor, has a proven rule and
// only its identity tells. A reinstall records the tree as it is then.
func identify(home *os.Root, abs string, targets []decoy.PersistTarget) error {
	for i, t := range targets {
		if t.Kind != "dir" {
			continue
		}
		rel := strings.TrimPrefix(t.Path, abs+"/")
		fs, dev, ino, err := treeAt(home, rel)
		switch {
		case err != nil:
			return fmt.Errorf("watched directory ~/%s: %w", rel, unnamed(err))
		case fs == 0 || ino == 0:
			return fmt.Errorf("watched directory ~/%s: its file system gives no id or inode, so no swap of it could be told", rel)
		}
		targets[i].FS, targets[i].Dev, targets[i].Ino = fs, dev, ino // Dev only to compare with a state before FS
	}
	return nil
}

// treeAt is the identity of the directory at rel, opened once for it alone: no link followed, nothing read, so a FIFO,
// file or link put there after treesReady's stat is refused, never waited on (Codex HIGH 4 on 5b20ceb). os.Root
// follows a last link inside the root whatever O_NOFOLLOW says (go1.27), so the root opens the parent and openat the
// name.
func treeAt(home *os.Root, rel string) (fs, dev, ino uint64, err error) {
	parent, err := home.OpenFile(path.Dir(rel), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("open: %w", err)
	}
	defer parent.Close() //nolint:errcheck // O_PATH, nothing to flush
	fd, err := unix.Openat(int(parent.Fd()), path.Base(rel), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("open: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // O_PATH, nothing to flush
	if fs, ino, err = decoy.TreeID(fd); err != nil {
		return 0, 0, 0, fmt.Errorf("identity: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, 0, fmt.Errorf("fstat: %w", err)
	}
	return fs, st.Dev, ino, nil
}

// forgetTree is root's command that drops a tree's identity from the installed state, so the next install records
// the tree as it is: a new file beside the state, given its owner and mode, renamed over it, so a stop leaves the
// state whole (Codex MED 6 on 5b20ceb).
func forgetTree(abs string) string {
	s := "/" + decoyState
	return fmt.Sprintf("jq '(.persist[] | select(.path == %q)) |= del(.fs, .ino, .dev)' %s > %s.new && chown --reference=%s %s.new && "+
		"chmod --reference=%s %s.new && mv -f %s.new %s", abs, s, s, s, s, s, s, s, s)
}

// stateBefore is whether the installed state last changed before boot, so the identities it records are ones that
// boot's rules saw: its ctime, which a copy keeping the mtime still moves (critic F5 on #387).
func stateBefore(host *os.Root, boot time.Time) bool {
	fi, err := host.Lstat(decoyState)
	if err != nil {
		return false
	}
	s, ok := fi.Sys().(*syscall.Stat_t)
	return ok && time.Unix(s.Ctim.Sec, s.Ctim.Nsec).Before(boot) // a zero boot is before every file
}

// changedBefore is whether the file at p last changed, contents or attributes, before boot.
func changedBefore(p string, boot time.Time) bool {
	var st unix.Stat_t
	return unix.Lstat(p, &st) == nil && time.Unix(st.Ctim.Sec, st.Ctim.Nsec).Before(boot)
}

// treesReady stops the install before its first write at a watched directory that is missing, whose rule the kernel
// refuses at every boot, or that the service cannot reach through each directory from the home down, whose daily test
// then proves nothing there (ADR 0097). mkdir -p under umask 027 leaves its parents closed, so the advice opens each.
// It only stats: identify opens each tree, once.
func treesReady(home *os.Root, abs string, targets []decoy.PersistTarget) error {
	for _, t := range targets {
		if t.Kind != "dir" {
			continue
		}
		rel := strings.TrimPrefix(t.Path, abs+"/")
		parts := strings.Split(rel, "/")
		var each, closed []string
		for i := range parts {
			each = append(each, "~/"+path.Join(parts[:i+1]...))
		}
		fix := fmt.Sprintf("mkdir -p ~/%s && chmod o+x %s", rel, strings.Join(each, " "))
		for i, p := range each {
			fi, err := home.Lstat(path.Join(parts[:i+1]...))
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return fmt.Errorf("watched directory ~/%s is missing: as the user, %s; then install again", rel, fix)
			case err != nil:
				return fmt.Errorf("watched directory %s: %w", p, unnamed(err))
			case !fi.IsDir():
				return fmt.Errorf("watched directory %s is a link or not a directory: as the user, move it aside, %s; then install again", p, fix)
			case fi.Mode().Perm()&0o001 == 0:
				closed = append(closed, p)
			}
		}
		if len(closed) > 0 {
			return fmt.Errorf("watched directory ~/%s is closed to the service: as the user, chmod o+x %s; then install again", rel, strings.Join(closed, " "))
		}
	}
	return nil
}

// lockNames are the shell's startup files and authorized_keys, relative to the home (ADR 0099). No directory: its
// parent's rename gets past a locked one (pilot #364).
var lockNames = []string{".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login",
	".profile", ".ssh/authorized_keys"}

// lockTargets are the lockNames that exist in the home as a regular file of the user with one link, absolute; a link
// is skipped, as tmpfiles does not follow one. Anything else stops the install before its first write: a file of
// another owner, or with another name too, whose lock would lock that name as well.
func lockTargets(home *os.Root, a Account) ([]string, error) {
	if !lockablePath.MatchString(a.Home) { // tmpfiles reads % as a specifier, \ and quotes as escapes, *?[]{} as a glob
		return nil, errors.New("lock: the home path has a character tmpfiles would not read as written")
	}
	var locks []string
	for _, name := range lockNames {
		fi, err := home.Lstat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist) || err == nil && fi.Mode()&fs.ModeSymlink != 0:
			continue
		case err != nil:
			return nil, fmt.Errorf("lock ~/%s: %w", name, unnamed(err))
		}
		st, _ := fi.Sys().(*syscall.Stat_t) // a Stat on Linux
		switch {
		case !fi.Mode().IsRegular():
			return nil, fmt.Errorf("lock ~/%s: not a regular file", name)
		case int64(st.Uid) != int64(a.UID):
			return nil, fmt.Errorf("lock ~/%s: not the user's", name)
		case st.Nlink != 1:
			return nil, fmt.Errorf("lock ~/%s: %d links", name, st.Nlink)
		}
		locks = append(locks, path.Join(a.Home, name))
	}
	return locks, nil
}

// lockablePath is a home tmpfiles reads as written: no specifier, escape, quote or glob character.
var lockablePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// lockConfText is tmpfiles' `h` line, +i, for each lock: the home is printable ASCII without spaces (decoyAccount).
func lockConfText(locks []string) []byte {
	var b strings.Builder
	b.WriteString("# Balistid Blue: the shell's startup files and authorized_keys, immutable (ADR 0099), written by balistid-install.\n")
	for _, l := range locks {
		fmt.Fprintf(&b, "h %s - - - - +i\n", l)
	}
	return []byte(b.String())
}

var errNotHeld = errors.New("not held")

// locksHeld fails the install when tmpfiles left a lock off: it drops a failed attribute change with exit code 0.
func locksHeld(cfg Config, locks []string) error {
	for _, l := range locks {
		held, err := cfg.Immutable(filepath.Join(cfg.Root, l))
		if err != nil || !held {
			return fmt.Errorf("step lock %s: not immutable after tmpfiles: %w", path.Base(l), errors.Join(err, errNotHeld))
		}
	}
	return nil
}

// persistRulesText is the targets' rules: writes and attribute changes of a path or a tree, and an open of either ABI
// for a key (perm=r would add every stat of it). -c first: a path that does not exist stops no rule after it.
func persistRulesText(targets []decoy.PersistTarget) []byte {
	var b strings.Builder
	b.WriteString("-c\n## Balistid Blue persistence in the home (ADR 0097), written by balistid-install; root's only.\n")
	for _, t := range targets {
		key := decoy.PersistPrefix + t.Technique
		switch t.Kind {
		case "open":
			for _, arch := range []string{"b64", "b32"} {
				fmt.Fprintf(&b, "-a always,exit -F arch=%s -S open,openat,openat2 -F path=%s -k %s\n", arch, t.Path, key)
			}
		default:
			fmt.Fprintf(&b, "-a always,exit -F %s=%s -F perm=wa -k %s\n", t.Kind, t.Path, key)
		}
	}
	return []byte(b.String())
}

// placeShared places the test decoy away from every inode decoyOf names a decoy for, then writes the state, the topic
// and the rules the plan lacks; st holds the placed decoys.
func (p *decoyPlan) placeShared(cfg Config, host *os.Root, gid int, dir fs.FileInfo, st decoy.State, decoyOf func(uint64) int) error {
	// The service fails every test while the test decoy's directory is on a decoy's inode; tmpfiles makes it anew.
	if s, _ := dir.Sys().(*syscall.Stat_t); decoyOf(s.Ino) != 0 {
		return fmt.Errorf("step test directory: on decoy %d's inode, so no test could tell them apart", decoyOf(s.Ino))
	}
	var err error
	if st.TestIno, err = p.placeTest(cfg, host, gid, decoyOf); err != nil {
		return err
	}
	st.TestPath = "/" + path.Join(decoyDir, p.test)
	state, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("step write /%s: %w", decoyState, err)
	}
	owner := decoy.Owner{UID: cfg.UID, GID: gid}
	if err := writeShared(cfg, host, decoyState, append(state, '\n'), gid); err != nil {
		return err
	}
	if _, err := decoy.LoadState(filepath.Join(cfg.Root, decoyState), owner); err != nil {
		return fmt.Errorf("step check /%s: %w", decoyState, err)
	}
	if !p.topic {
		var b [32]byte
		_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
		topic := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
		if err := writeShared(cfg, host, decoyTopic, []byte(topic+"\n"), gid); err != nil {
			return err
		}
	}
	if p.rules {
		return nil
	}
	if err := wholefile.WriteIn(host, decoyRules, decoy.RulesText(st), 0o640); err != nil {
		return fmt.Errorf("step write /%s: %w", decoyRules, err)
	}
	return nil
}

// placeDecoy makes the decoy name in the home, exclusively and without following a link, given to the user by its
// descriptor, 0600, of key-shaped random text, and returns its stat and file system id.
func placeDecoy(home *os.Root, name string, a Account) (fs.FileInfo, uint64, error) {
	f, err := home.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, 0, unnamed(err)
	}
	_, werr := f.Write(decoyContent(name))
	if err := errors.Join(werr, f.Chown(a.UID, a.GID), f.Chmod(0o600), f.Sync()); err != nil {
		_ = f.Close() // the write already failed
		return nil, 0, unnamed(err)
	}
	fi, err := f.Stat()
	fsid, ferr := decoy.FSID(int(f.Fd()))
	if err := errors.Join(err, ferr, f.Close()); err != nil {
		return nil, 0, unnamed(err)
	}
	return fi, fsid, nil
}

// placeTest returns the test decoy's inode: on a reinstall the installed one, made again at its name when absent;
// on a first install one drawn again while its inode is a decoy's. A colliding one is removed only once a free one
// is found, so the filesystem cannot hand its inode to the next draw.
func (p *decoyPlan) placeTest(cfg Config, host *os.Root, gid int, decoyOf func(uint64) int) (ino uint64, err error) {
	var colliding []string
	defer func() {
		for _, name := range colliding {
			err = errors.Join(err, unnamed(host.Remove(name)))
		}
	}()
	for range maxDraws {
		name := path.Join(decoyDir, p.test)
		fi, err := host.Lstat(name)
		if !p.keep || errors.Is(err, fs.ErrNotExist) {
			fi, err = createTest(cfg, host, name, gid)
		}
		if err != nil {
			return 0, fmt.Errorf("step test decoy: %w", unnamed(err))
		}
		s, _ := fi.Sys().(*syscall.Stat_t) // a Lstat or Stat on Linux
		switch n := decoyOf(s.Ino); {
		case n == 0:
			return s.Ino, nil
		case p.keep:
			return 0, fmt.Errorf("step test decoy: on decoy %d's inode; remove it and install again", n)
		}
		colliding, p.test = append(colliding, name), testName()
	}
	return 0, fmt.Errorf("step test decoy: on a decoy's inode after %d draws", maxDraws)
}

// createTest makes the test decoy at name, root's file of the service's group, 0640, which only the probe reads.
func createTest(cfg Config, host *os.Root, name string, gid int) (fs.FileInfo, error) {
	f, err := host.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller labels it
	}
	_, werr := f.WriteString("balistid decoy test\n")
	if err := errors.Join(werr, f.Chown(cfg.UID, gid), f.Chmod(0o640), f.Sync()); err != nil {
		_ = f.Close() // the write already failed
		return nil, err
	}
	fi, err := f.Stat()
	return fi, errors.Join(err, f.Close())
}

// writeShared writes name whole as root's, then gives it to the service's group, 0640. Until then it is 0600 in a
// directory only root writes, so no other uid reads it in between.
func writeShared(cfg Config, host *os.Root, name string, data []byte, gid int) error {
	if err := wholefile.WriteIn(host, name, data, 0o600); err != nil {
		return fmt.Errorf("step write /%s: %w", name, err)
	}
	if err := errors.Join(host.Lchown(name, cfg.UID, gid), host.Chmod(name, 0o640)); err != nil {
		return fmt.Errorf("step write /%s: %w", name, err)
	}
	return nil
}

// decoyName composes one name from the parts and a tag: a date of the last four years or a version, as a key a user
// rotated or exported might be named.
func decoyName() string {
	tag := time.Now().UTC().AddDate(0, 0, -pick(4*365)).Format("20060102")
	if pick(2) == 0 {
		tag = fmt.Sprintf("v%d.%d", 1+pick(4), pick(30))
	}
	name := decoyStems[pick(len(decoyStems))] + "-" + tag + decoySuffixes[pick(len(decoySuffixes))]
	if pick(2) == 0 {
		name = "." + name
	}
	return name
}

func testName() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
	return "test-" + hex.EncodeToString(b[:])
}

// pick is an index below n from crypto/rand; n is small, so the modulo's bias is below 2^-50.
func pick(n int) int {
	var b [8]byte
	_, _ = rand.Read(b[:])                                // never fails: crypto/rand crashes the program instead
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n)) //nolint:gosec // below n, an int
}

// unnamed drops the file name an os error carries: the decision log names no decoy (ADR 0085).
func unnamed(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func lookupAccount(name string) (Account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return Account{}, fmt.Errorf("look up %s: %w", name, err)
	}
	uid, uerr := strconv.Atoi(u.Uid)
	gid, gerr := strconv.Atoi(u.Gid)
	if err := errors.Join(uerr, gerr); err != nil {
		return Account{}, fmt.Errorf("look up %s: %w", name, err)
	}
	return Account{UID: uid, GID: gid, Home: u.HomeDir}, nil
}

// fits refuses a plan whose state or persistence rules would pass what their readers take (Codex F7 on #361): the
// state with every number at its widest, the rules as written.
func (p *decoyPlan) fits() error {
	if len(p.persist) > maxConfBytes {
		return fmt.Errorf("persistence rules: %d bytes, the reader takes %d (a long home path)", len(p.persist), maxConfBytes)
	}
	st := decoy.State{SchemaVersion: decoy.SchemaVersion, TestPath: "/" + path.Join(decoyDir, p.test), TestIno: math.MaxInt64,
		Persist: p.targets, Locks: p.locks} // the trees' identity is known by now, as it is written
	for _, d := range p.decoys {
		st.Decoys = append(st.Decoys, decoy.Decoy{Number: d.Number, Path: d.Path, Dev: math.MaxUint64, Ino: math.MaxInt64,
			UID: math.MaxUint32, CtimeSec: math.MaxInt64, CtimeNsec: 999999999})
	}
	b, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if len(b)+1 > decoy.MaxStateBytes {
		return fmt.Errorf("state: %d bytes, the service reads %d (a long home path)", len(b)+1, decoy.MaxStateBytes)
	}
	return nil
}
