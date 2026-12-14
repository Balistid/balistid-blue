package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/decoy"
)

// The remove's files for systemd-tmpfiles, which carries every change by a fixed path (ADR 0103): unlockConf drops the
// lock list and each lock's +i, removeConf the component's files and directories. Root's /run, removed after the run.
const (
	unlockConf = "run/balistid-decoy-unlock.conf"
	removeConf = "run/balistid-decoy-remove.conf"
	followDir  = "var/lib/balistid-decoy-follow" // the service's StateDirectory: its cursor
	decoyUnit  = "etc/systemd/system/balistid-decoy.service"
)

// removePrograms are the host's programs the remove runs, checked as root's before the first change.
var removePrograms = []string{"usr/bin/systemctl", "usr/bin/systemd-tmpfiles", "usr/bin/userdel", "usr/bin/groupdel"}

// removeFiles are the decoy component's own files by fixed name, removed after the decoys; the lock list goes first.
var removeFiles = []string{decoyRules, persistRules, decoyUnit, "etc/sysusers.d/balistid-decoy.conf",
	"etc/tmpfiles.d/balistid-decoy.conf", "usr/local/lib/balistid/balistid-decoy"}

// sharedFiles are the installer and the signers, which another component's install writes too.
var sharedFiles = []string{"usr/local/lib/balistid/balistid-install", path.Join(signersDir, signersName)}

// drawnName is a name decoyName draws: the remove deletes no other file in the home, whatever the state says.
var drawnName = regexp.MustCompile(`^\.?(` + strings.Join(decoyStems, "|") + `)-([0-9]{8}|v[1-4]\.[0-9]{1,2})(` +
	strings.Join(quoted(decoySuffixes), "|") + `)$`)

func quoted(ss []string) []string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = regexp.QuoteMeta(s)
	}
	return q
}

// Removal is what the remove found before its first change; Lines says it to root, never with a decoy's name.
type Removal struct {
	Lines   []string
	Nothing bool // nothing of the component is installed: the run changes nothing
	Home    string
	UID     int // the service's uid, for the home's ACL: -1 when its user is already gone
	acct    Account
	unit    bool
	conf    bool          // the lock list is installed
	locks   []string      // absolute: the state's locks that are the user's plain file now
	gone    []decoy.Decoy // the state's decoys present as recorded, to delete
	files   []string      // present, in removeFiles then sharedFiles order
	alone   bool          // no recorder file is installed: the shared files go too
	group   bool          // the service's own group is left without its user, as a stopped userdel leaves it
	dirs    []string      // decoyDir and followDir, present
}

// RemoveDecoy removes the decoy component that Decoy installed for user. Every check runs before the first change and
// a refusal changes nothing; without yes it only checks and says what it would do. It deletes only the component's
// files by fixed name and the decoys the state records, each still the file recorded and by a name the install draws:
// never a startup file, a lock or anything else the state names. The service stops first, as each later step would
// alert; then the lock list and the locks, checked off, the decoys, the files and the service's user. The group
// balistid-read, which Laurel and the recorder share, stays. A re-run after a stop goes on (ADR 0103).
func RemoveDecoy(ctx context.Context, cfg Config, user string, yes bool) (Removal, error) {
	d := Decision{Outcome: "remove planned", Component: "decoy", Version: buildinfo.Version}
	changing := false
	r, err := removeDecoy(ctx, cfg, user, yes, &changing)
	switch {
	case err != nil && changing:
		d.Outcome, d.Reason = "remove stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "remove refused", err.Error()
	case yes:
		d.Outcome = "removed"
	}
	cfg.Log(ctx, d)
	return r, err
}

func removeDecoy(ctx context.Context, cfg Config, user string, yes bool, changing *bool) (Removal, error) {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return Removal{}, fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every change is checked after it
	r, home, err := planRemove(cfg, host, user)
	if err != nil {
		return r, err
	}
	defer home.Close() //nolint:errcheck // read and unlink only
	if !yes {
		return r, nil
	}
	*changing = true
	if r.unit {
		if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "disable", "--now", "--", "balistid-decoy.service"}); err != nil {
			return r, err
		}
	}
	if err := r.unlock(ctx, cfg, host); err != nil {
		return r, err
	}
	for _, d := range r.gone { // checked again just before: another file put there since stops the remove
		if err := removable(home, d, r.acct.UID); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return r, err
		}
		if err := home.Remove(path.Base(d.Path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return r, fmt.Errorf("step decoy %d: %w", d.Number, unnamed(err))
		}
	}
	if err := r.removeFixed(ctx, cfg, host); err != nil {
		return r, err
	}
	return r, dropAccount(ctx, cfg)
}

// planRemove runs every check of the remove and makes its plan; it changes nothing.
func planRemove(cfg Config, host *os.Root, user string) (Removal, *os.Root, error) {
	acct, err := decoyAccount(cfg, user)
	if err != nil {
		return Removal{}, nil, err
	}
	r := Removal{acct: acct, Home: acct.Home, UID: -1}
	for _, prog := range removePrograms {
		if err := rootProgram(cfg, host, prog); err != nil {
			return r, nil, err
		}
	}
	if _, err := trustedPath(cfg, host, "run"); err != nil {
		return r, nil, err
	}
	home, err := openHome(cfg, host, acct)
	if err != nil {
		return r, nil, err
	}
	if err := errors.Join(r.planState(cfg, host, home), r.planFixed(cfg, host)); err != nil {
		_ = home.Close() // read-only so far
		return r, nil, err
	}
	if uid, err := cfg.LookupUser(decoyGroup); err == nil {
		r.UID = uid
	} else if _, err := cfg.LookupGroup(decoyGroup); err == nil {
		r.group = true
	}
	r.Lines = r.say()
	return r, home, nil
}

// planState reads the installed state for the decoys and the locks; without one there are none to know.
func (r *Removal) planState(cfg Config, host, home *os.Root) error {
	var err error
	if r.conf, err = rootPresent(cfg, host, lockConf); err != nil {
		return err
	}
	switch _, err := host.Lstat(decoyState); {
	case errors.Is(err, fs.ErrNotExist):
		if r.conf {
			return errors.New("/" + lockConf + " is installed without /" + decoyState + ": as root, chattr -i each file " +
				"it names, remove it, and run remove again")
		}
		return nil
	case err != nil:
		return fmt.Errorf("/%s: %w", decoyState, err)
	}
	gid, err := cfg.LookupGroup(decoyGroup)
	if err != nil {
		return fmt.Errorf("no group %s: %w", decoyGroup, err)
	}
	st, err := decoy.LoadState(filepath.Join(cfg.Root, decoyState), decoy.Owner{UID: cfg.UID, GID: gid})
	if err != nil {
		return fmt.Errorf("the installed state: %w", err)
	}
	for _, d := range st.Decoys {
		switch err := removable(home, d, r.acct.UID); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return err
		default:
			r.gone = append(r.gone, d)
		}
	}
	for _, l := range st.Locks {
		name, ok := strings.CutPrefix(l, r.acct.Home+"/")
		if !ok || !slices.Contains(lockNames, name) || !lockablePath.MatchString(l) {
			return fmt.Errorf("the installed state names a lock that is no startup file of the user's: %+q", l)
		}
		switch fi, err := home.Lstat(name); {
		case err == nil && fi.Mode().IsRegular(): // tmpfiles locked no link nor other type
			r.locks = append(r.locks, l)
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("lock ~/%s: %w", name, unnamed(err))
		}
	}
	return nil
}

// removable is nil for decoy d in the user's home by a drawn name, present as the very file the state records;
// fs.ErrNotExist when it is gone. Any other file there refuses, as the home's owner put it there.
func removable(home *os.Root, d decoy.Decoy, uid int) error {
	if !drawnName.MatchString(path.Base(d.Path)) {
		return fmt.Errorf("installed decoy %d has no name the install draws: nothing is removed; restore the state", d.Number)
	}
	switch kept, _, err := recorded(home, d, uid); {
	case errors.Is(err, errMoveAway):
		return fmt.Errorf("installed decoy %d is not the file the state records, so it stays: move it away if it is "+
			"not yours, then run remove again", d.Number)
	case err != nil:
		return err
	case !kept:
		return fs.ErrNotExist
	}
	return nil
}

// planFixed finds the component's files and directories present, each root's regular file or a plain directory.
func (r *Removal) planFixed(cfg Config, host *os.Root) error {
	var err error
	if r.unit, err = rootPresent(cfg, host, decoyUnit); err != nil {
		return err
	}
	names := removeFiles
	if r.alone, err = lastComponent(host); err != nil {
		return err
	}
	if r.alone {
		names = append(slices.Clone(removeFiles), sharedFiles...)
	}
	for _, n := range names {
		found, err := rootPresent(cfg, host, n)
		if err != nil {
			return err
		}
		if found {
			r.files = append(r.files, n)
		}
	}
	for _, n := range []string{decoyDir, followDir} {
		if _, err := trustedPath(cfg, host, path.Dir(n)); err != nil {
			return err
		}
		switch fi, err := host.Lstat(n); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fmt.Errorf("/%s: %w", n, err)
		case !fi.IsDir():
			return fmt.Errorf("/%s is not a directory: nothing is removed", n)
		default:
			r.dirs = append(r.dirs, n)
		}
	}
	return nil
}

// lastComponent is whether no file of the recorder's own is installed, so the installer and the signers go too.
func lastComponent(host *os.Root) (bool, error) {
	for _, t := range recorderTable {
		if slices.Contains(sharedFiles, t.dest) {
			continue
		}
		if found, err := present(host, t.dest); err != nil || found {
			return false, err
		}
	}
	return true, nil
}

// rootPresent is whether name exists, as a regular file of root's in a trusted directory; anything else refuses.
func rootPresent(cfg Config, host *os.Root, name string) (bool, error) {
	fi, err := host.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("/%s: %w", name, err)
	}
	if _, err := trustedPath(cfg, host, path.Dir(name)); err != nil {
		return false, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || !ok || int64(st.Uid) != int64(cfg.UID) {
		return false, fmt.Errorf("/%s is not a regular file of root's: nothing is removed", name)
	}
	return true, nil
}

// unlock drops the lock list, so no boot sets a lock again, and each lock's +i, then checks every lock is off:
// tmpfiles drops a failed attribute change with exit code 0 (ADR 0099), so a lock left on stops the remove.
func (r *Removal) unlock(ctx context.Context, cfg Config, host *os.Root) error {
	if !r.conf && len(r.locks) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Balistid Blue: balistid-install remove decoy (ADR 0103).\nr /" + lockConf + "\n")
	for _, l := range r.locks {
		fmt.Fprintf(&b, "h %s - - - - -i\n", l)
	}
	if err := runConf(ctx, cfg, host, unlockConf, b.String(), "--create", "--remove"); err != nil {
		return err
	}
	if found, err := present(host, lockConf); err != nil || found {
		return fmt.Errorf("step unlock: /%s is still there after tmpfiles: %w", lockConf, errors.Join(err, errNotGone))
	}
	for _, l := range r.locks {
		if held, err := cfg.Immutable(filepath.Join(cfg.Root, l)); err != nil || held {
			return fmt.Errorf("step unlock ~/%s: still immutable after tmpfiles, so nothing more is removed: %w",
				strings.TrimPrefix(l, r.acct.Home+"/"), errors.Join(err, errNotGone))
		}
	}
	return nil
}

var errNotGone = errors.New("not gone")

// removeFixed removes the component's files and directories through tmpfiles, checks each is gone, then reloads.
func (r *Removal) removeFixed(ctx context.Context, cfg Config, host *os.Root) error {
	if len(r.files)+len(r.dirs) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Balistid Blue: balistid-install remove decoy (ADR 0103).\n")
	for _, f := range r.files {
		b.WriteString("r /" + f + "\n")
	}
	for _, d := range r.dirs {
		b.WriteString("R /" + d + "\n")
	}
	if err := runConf(ctx, cfg, host, removeConf, b.String(), "--remove"); err != nil {
		return err
	}
	for _, n := range append(slices.Clone(r.files), r.dirs...) {
		if found, err := present(host, n); err != nil || found {
			return fmt.Errorf("step remove: /%s is still there after tmpfiles: %w", n, errors.Join(err, errNotGone))
		}
	}
	if !r.unit {
		return nil
	}
	return runAll(ctx, cfg, []string{"/usr/bin/systemctl", "daemon-reload"})
}

// dropAccount deletes the service's user, then its own group should userdel leave it; balistid-read stays.
func dropAccount(ctx context.Context, cfg Config) error {
	if _, err := cfg.LookupUser(decoyGroup); err == nil {
		if err := runAll(ctx, cfg, []string{"/usr/bin/userdel", "--", decoyGroup}); err != nil {
			return err
		}
	}
	if _, err := cfg.LookupGroup(decoyGroup); err == nil {
		return runAll(ctx, cfg, []string{"/usr/bin/groupdel", "--", decoyGroup})
	}
	return nil
}

// runConf writes text to name in root's /run, runs tmpfiles on it with ops and removes it again.
func runConf(ctx context.Context, cfg Config, host *os.Root, name, text string, ops ...string) error {
	f, err := host.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("step /%s: %w", name, err)
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("step /%s: %w", name, err)
	}
	err = runAll(ctx, cfg, append(append([]string{"/usr/bin/systemd-tmpfiles"}, ops...), "/"+name))
	if rmErr := host.Remove(name); rmErr != nil && err == nil {
		return fmt.Errorf("step /%s: %w", name, rmErr)
	}
	return err
}

// say is the plan for root: what goes and what stays; the decoys by count only.
func (r *Removal) say() []string {
	var lines []string
	if r.unit {
		lines = append(lines, "stop and disable balistid-decoy.service")
	}
	if r.conf {
		lines = append(lines, "remove /"+lockConf)
	}
	for _, l := range r.locks {
		lines = append(lines, "unlock ~/"+strings.TrimPrefix(l, r.acct.Home+"/")+", its content kept")
	}
	if len(r.gone) > 0 {
		lines = append(lines, "remove "+strconv.Itoa(len(r.gone))+" decoys from the home, each the file the state records")
	}
	for _, f := range r.files {
		lines = append(lines, "remove /"+f)
	}
	for _, d := range r.dirs {
		lines = append(lines, "remove /"+d+" with what is in it")
	}
	if r.UID >= 0 {
		lines = append(lines, "delete user "+decoyGroup)
	}
	if r.group {
		lines = append(lines, "delete group "+decoyGroup)
	}
	if r.Nothing = len(lines) == 0; r.Nothing {
		return []string{"nothing of the decoy component is installed"}
	}
	if !r.alone {
		lines = append(lines, "keep /"+sharedFiles[0]+" and /"+sharedFiles[1]+": the recorder uses them")
	}
	return append(lines, "keep group balistid-read: Laurel and the recorder read with it")
}
