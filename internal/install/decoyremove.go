package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/wholefile"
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

// sharedFiles are the installer and the signers, which another component's install writes too; they go last.
var sharedFiles = []string{"usr/local/lib/balistid/balistid-install", path.Join(signersDir, signersName)}

// removeFiles are the decoy component's own files by fixed name: the generated rules and the install's table but the
// shared files, so a file the install adds is removed too. The lock list goes earlier, with the locks.
var removeFiles = func() []string {
	files := []string{decoyRules, persistRules}
	for _, t := range decoyTable {
		if !slices.Contains(sharedFiles, t.dest) {
			files = append(files, t.dest)
		}
	}
	return files
}()

// drawnName is a name decoyName draws or once drew: the remove deletes no other file in the home, whatever the state
// says.
// The tag is optional for the legacy suffixes alone: installs before 55eb8ca drew stem and suffix, and a reinstall keeps
// those names (Codex on 79522ea); the recorded identity still has to match.
var drawnName = func() *regexp.Regexp {
	const tag = `-([0-9]{8}|v[1-4]\.[0-9]{1,2})`
	return regexp.MustCompile(`^\.?(` + strings.Join(decoyStems, "|") + `)((` + tag + `)?(` +
		strings.Join(quoted(legacySuffixes), "|") + `)|` + tag + `(` + strings.Join(quoted(decoySuffixes), "|") + `))$`)
}()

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
	files   []string      // removeFiles present
	shared  []string      // sharedFiles present, when no recorder is installed
	alone   bool          // no other component is installed: the shared files and the sensor go too
	keeper  string        // the component they stay for, when not alone
	missing []string      // the state's locks no longer in the home: tmpfiles cannot reach them
	unheld  []string      // the state's locks whose path holds no +i: the locked file may have moved (Codex on 79522ea)
	stale   []string      // a run's tmpfiles file in /run that a stop left behind
	noState bool          // no installed state: decoys a stopped first install drew are unknown
	group   bool          // the service's own group is left without its user, as a stopped userdel leaves it
	dirs    []string      // decoyDir and followDir, present
	made    []string      // madeFile's lines when no recorder is installed: what the installs made, taken back
	read    bool          // the group Laurel reads with is there and no recorder is: it goes too
	away    int           // the state's decoys not at their path, moved or deleted: they stay and the remove fails
	// generated are augenrules' files the made file says no host had before the sensor, present.
	generated []string
}

// readGroup is the group Laurel's file is readable by: the decoys' sysusers.conf makes it, the recorder shares it.
const readGroup = "balistid-read"

// ErrDecoysAway ends a remove that took everything else while decoys of the state were not where the install put
// them: moved or deleted, they stay, and the remove says how many, never where (ADR 0103, Product's bar M1).
var ErrDecoysAway = errors.New("decoys are not where the install put them")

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
	case r.Nothing:
		d.Outcome = "nothing to remove"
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
	r, home, err := planRemove(ctx, cfg, host, user)
	if err != nil {
		return r, err
	}
	defer home.Close() //nolint:errcheck // read and unlink only
	if !yes || r.Nothing {
		return r, nil
	}
	*changing = true
	for _, s := range r.stale { // a stopped run's own file: root's, in root's /run
		if err := host.Remove(s); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return r, fmt.Errorf("step /%s: %w", s, err)
		}
	}
	if r.unit {
		if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "disable", "--now", "--", "balistid-decoy.service"}); err != nil {
			return r, err
		}
	}
	if err := r.unlock(ctx, cfg, host); err != nil {
		return r, err
	}
	for _, d := range r.gone { // checked again just before: another file put there since stops the remove
		// A decoy moved away after the plan counts as one moved before it (Codex MED on 3095a50).
		switch err := removable(home, d, r.acct.UID); {
		case errors.Is(err, fs.ErrNotExist):
			r.away++
			continue
		case err != nil:
			return r, err
		}
		switch err := home.Remove(path.Base(d.Path)); {
		case errors.Is(err, fs.ErrNotExist):
			r.away++
		case err != nil:
			return r, fmt.Errorf("step decoy %d: %w", d.Number, unnamed(err))
		}
	}
	// The state goes with its decoys: a run stopped after them would count them as moved away (critic on 5b62ff4).
	if err := host.Remove(decoyState); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, fmt.Errorf("step /%s: %w", decoyState, err)
	}
	if err := removeFixed(ctx, cfg, host, r.files, r.dirs); err != nil {
		return r, err
	}
	// Every run that changes something reloads, so a run stopped at the reload reloads when run again.
	if err := runAll(ctx, cfg, []string{"/usr/bin/systemctl", "daemon-reload"}); err != nil {
		return r, err
	}
	if err := dropAccount(ctx, cfg); err != nil {
		return r, err
	}
	if r.read {
		if err := runAll(ctx, cfg, []string{"/usr/bin/groupdel", "--", readGroup}); err != nil {
			return r, err
		}
		if _, err := cfg.LookupGroup(readGroup); !absentGroup(err) {
			return r, fmt.Errorf("step groupdel: %s is still there: %w", readGroup, err)
		}
	}
	if err := removeFixed(ctx, cfg, host, r.generated, nil); err != nil { // augenrules' files from the sensor's boots
		return r, err
	}
	// The signers, checked gone; the directories the installs made but the installer's; then madeFile, which names
	// them, and the installer alone; its directory last. A run stopped before the installer goes can run again.
	installerDir := path.Dir(sharedFiles[0])
	// The made file, before the installer goes, keeps only the installer's directory: a run stopped between them still
	// knows to take that directory back (Codex MED on 3095a50).
	installerMade := slices.Contains(deepestFirst(r.made), installerDir)
	installerGone := false
	for _, s := range []string{sharedFiles[1], "", "keep", sharedFiles[0], madeFile, installerDir} {
		err := error(nil)
		switch {
		case s == "keep":
			if installerMade && slices.Contains(r.shared, madeFile) {
				if err := wholefile.WriteIn(host, madeFile, []byte("dir "+installerDir+"\n"), 0o644); err != nil {
					return r, fmt.Errorf("step write /%s: %w", madeFile, err)
				}
			}
		case s == "":
			for _, d := range deepestFirst(r.made) {
				if d != installerDir {
					if err := r.rmdir(host, d); err != nil {
						return r, err
					}
				}
			}
		case s == installerDir:
			if installerMade {
				err = r.rmdir(host, s)
			}
		case slices.Contains(r.shared, s):
			err = removeFixed(ctx, cfg, host, []string{s}, nil)
		}
		// Past the installer, a stop leaves no installer at its path: the download's copy finishes the remove
		// (TestAStopAfterTheInstallerAnotherRemoveFinishes; Codex reply round on 4c0fa0b, new MED 2).
		if err != nil && installerGone {
			return r, fmt.Errorf("%w; the installer is gone: run the downloaded balistid-install remove decoy %s --yes "+
				"again to finish", err, user)
		} else if err != nil {
			return r, err
		}
		installerGone = installerGone || s == sharedFiles[0] && slices.Contains(r.shared, s)
	}
	if r.away > 0 {
		return r, fmt.Errorf("%w: %d of them, moved or deleted, stay", ErrDecoysAway, r.away)
	}
	return r, nil
}

// rmdir removes directory d of the made file only when it is empty; one holding another file stays and is named.
func (r *Removal) rmdir(host *os.Root, d string) error {
	switch fi, err := host.Lstat(d); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("step /%s: %w", d, err)
	case !fi.IsDir():
		return fmt.Errorf("step /%s: not a directory", d)
	}
	switch err := host.Remove(d); {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST):
		r.Lines = append(r.Lines, "kept /"+d+": it holds what no install of this component made")
		return nil
	default:
		return fmt.Errorf("step /%s: %w", d, err)
	}
}

// deepestFirst is the directories of made lines, a child before its parent.
func deepestFirst(made []string) []string {
	var dirs []string
	for _, l := range made {
		if d, ok := strings.CutPrefix(l, "dir "); ok {
			dirs = append(dirs, d)
		}
	}
	slices.SortStableFunc(dirs, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	return dirs
}

// planRemove runs every check of the remove and makes its plan; it changes nothing.
func planRemove(ctx context.Context, cfg Config, host *os.Root, user string) (Removal, *os.Root, error) {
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
	// The unit first: a running service refuses before any decoy is opened (Codex on 79522ea).
	err = r.planFixed(ctx, cfg, host)
	if err == nil {
		err = r.planState(cfg, host, home)
	}
	if err == nil {
		err = r.planAccount(cfg)
	}
	if err != nil {
		_ = home.Close() // read-only so far
		return r, nil, err
	}
	r.Lines = r.say()
	return r, home, nil
}

// planAccount finds the service's user and its own group. Only passwd's and group's own "unknown" is absence: any
// other lookup failure refuses, as it would otherwise read as nothing to delete (Codex on 79522ea).
func (r *Removal) planAccount(cfg Config) error {
	uid, err := cfg.LookupUser(decoyGroup)
	switch {
	case err == nil:
		r.UID = uid
	case !absentUser(err):
		return fmt.Errorf("cannot tell whether user %s exists: %w", decoyGroup, err)
	}
	switch _, err := cfg.LookupGroup(decoyGroup); { // asked with the user too: groupdel may follow userdel
	case err == nil:
		r.group = r.UID < 0
	case !absentGroup(err):
		return fmt.Errorf("cannot tell whether group %s exists: %w", decoyGroup, err)
	}
	if !r.alone { // the recorder reads Laurel's file with it; without it the group is the decoys' own sysusers'
		return nil
	}
	switch _, err := cfg.LookupGroup(readGroup); {
	case err == nil:
		r.read = true
	case !absentGroup(err):
		return fmt.Errorf("cannot tell whether group %s exists: %w", readGroup, err)
	}
	return nil
}

func absentUser(err error) bool {
	var u user.UnknownUserError
	return errors.As(err, &u)
}

func absentGroup(err error) bool {
	var g user.UnknownGroupError
	return errors.As(err, &g)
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
		r.noState = true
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
		if path.Dir(d.Path) != r.acct.Home { // as the install: the remove of another user's would forget these
			return fmt.Errorf("installed decoy %d is not in the home of %s", d.Number, path.Base(r.acct.Home))
		}
		switch err := removable(home, d, r.acct.UID); {
		case errors.Is(err, fs.ErrNotExist):
			r.away++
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
		case errors.Is(err, fs.ErrNotExist):
			r.missing = append(r.missing, name)
			continue
		case err != nil:
			return fmt.Errorf("lock ~/%s: %w", name, unnamed(err))
		case fi.Mode()&fs.ModeSymlink != 0: // tmpfiles sets no bit through a link: nothing here to take off
			r.unheld = append(r.unheld, name)
			continue
		}
		// Only a file that holds the bit now is unlocked: a file put at the path after the locked one moved holds
		// none, and taking nothing off it would read as done (Codex on 79522ea). The bit alone, as tmpfiles sets it on
		// a file with a second name too (Codex on 4ee3cd9); statx, nothing is opened; not telling refuses.
		switch held, err := cfg.ImmutableBit(filepath.Join(cfg.Root, l)); {
		case err != nil:
			return fmt.Errorf("lock ~/%s: %w", name, err)
		case held:
			r.locks = append(r.locks, l)
		default:
			r.unheld = append(r.unheld, name)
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
		return fmt.Errorf("installed decoy %d is not the file the state records (a chmod or chown of it is enough), so "+
			"it stays: move it away, then run remove again", d.Number)
	case err != nil:
		return err
	case !kept:
		return fs.ErrNotExist
	}
	return nil
}

// planFixed finds the component's files and directories present, each root's regular file or a plain directory.
func (r *Removal) planFixed(ctx context.Context, cfg Config, host *os.Root) error {
	var err error
	if r.unit, err = rootPresent(cfg, host, decoyUnit); err != nil {
		return err
	}
	if r.unit { // the checks open each decoy, which its rule records: a running service would alert on them
		blocks, err := cfg.Show(ctx, decoyComponent.units, unitProps)
		if err != nil {
			return fmt.Errorf("cannot query the unit: %w", err)
		}
		for _, b := range blocks {
			if s := b["ActiveState"]; s != "inactive" && s != "failed" {
				return errors.New("balistid-decoy.service is " + s + ": stop it first, as the remove's checks open each " +
					"decoy and the service would alert on that: systemctl stop balistid-decoy.service")
			}
		}
	}
	if r.keeper, err = otherComponent(host); err != nil {
		return err
	}
	r.alone = r.keeper == ""
	for _, c := range []string{unlockConf, removeConf} { // a directory there refuses here, before any change
		found, err := rootPresent(cfg, host, c)
		if err != nil {
			return err
		}
		if found {
			r.stale = append(r.stale, c)
		}
	}
	for _, n := range removeFiles {
		found, err := rootPresent(cfg, host, n)
		if err != nil {
			return err
		}
		if found {
			r.files = append(r.files, n)
		}
	}
	for _, n := range sharedFiles {
		found, err := rootPresent(cfg, host, n)
		if err != nil {
			return err
		}
		if found && r.alone {
			r.shared = append(r.shared, n)
		}
	}
	if r.alone { // over the sensor: its files and what the installs made go too (ADR 0104)
		if r.made, err = readMade(cfg, host); err != nil {
			return err
		}
		for _, f := range sensorTable {
			// Only a host the made file says a sensor install ran on loses the sensor's files: a host's own Laurel
			// configuration, which the install refused, stays (Codex CRIT on 3095a50).
			if slices.Contains(sharedFiles, f.dest) || !slices.Contains(r.made, madeSensor) {
				continue
			}
			found, err := rootPresent(cfg, host, f.dest)
			if err != nil {
				return err
			}
			if found {
				r.files = append(r.files, f.dest)
			}
		}
		if len(r.made) > 0 {
			r.shared = append(r.shared, madeFile)
		}
		for _, l := range r.made {
			g, ok := strings.CutPrefix(l, "gen ")
			if !ok {
				continue
			}
			found, err := rootPresent(cfg, host, g)
			if err != nil {
				return err
			}
			if found {
				r.generated = append(r.generated, g)
			}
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

// otherComponent is the component that needs the installer and the signers still: the recorder, by any of its own
// programs and units, or the cage; "" when the remove takes them too. The recorder's configs do not count: the audit package ships
// /etc/audit/auditd.conf (critic on 4fdafed). The cage's remove runs on the installer (ADR 0105), its state alone
// too: setup ran, and only the installer gets the script back to remove it (Codex on 34dc0ef).
func otherComponent(host *os.Root) (string, error) {
	for _, t := range recorderTable {
		if slices.Contains(sharedFiles, t.dest) || !strings.HasPrefix(t.dest, "usr/local/") && !strings.HasPrefix(t.dest, "etc/systemd/") {
			continue
		}
		if found, err := present(host, t.dest); err != nil || found {
			return "recorder", err
		}
	}
	// Not the script: another program is named cage, and ours has its record before it and after it.
	for _, f := range []string{cageRecord, cageState} {
		if found, err := present(host, f); err != nil || found {
			return "cage", err
		}
	}
	return "", nil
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
		if held, err := cfg.ImmutableBit(filepath.Join(cfg.Root, l)); err != nil || held {
			return fmt.Errorf("step unlock ~/%s: still immutable after tmpfiles, so nothing more is removed: %w",
				strings.TrimPrefix(l, r.acct.Home+"/"), errors.Join(err, errNotGone))
		}
	}
	return nil
}

var errNotGone = errors.New("not gone")

// removeFixed removes the component's files and directories through tmpfiles, checks each is gone, then reloads.
func removeFixed(ctx context.Context, cfg Config, host *os.Root, files, dirs []string) error {
	if len(files)+len(dirs) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Balistid Blue: balistid-install remove decoy (ADR 0103).\n")
	for _, f := range files {
		b.WriteString("r /" + f + "\n")
	}
	for _, d := range dirs {
		b.WriteString("R /" + d + "\n")
	}
	if err := runConf(ctx, cfg, host, removeConf, b.String(), "--remove"); err != nil {
		return err
	}
	for _, n := range append(slices.Clone(files), dirs...) {
		if found, err := present(host, n); err != nil || found {
			return fmt.Errorf("step remove: /%s is still there after tmpfiles: %w", n, errors.Join(err, errNotGone))
		}
	}
	return nil
}

// dropAccount deletes the service's user, then its own group should userdel leave it; balistid-read stays.
func dropAccount(ctx context.Context, cfg Config) error {
	for _, a := range []struct {
		lookup func(string) (int, error)
		absent func(error) bool
		prog   string
	}{{cfg.LookupUser, absentUser, "/usr/bin/userdel"}, {cfg.LookupGroup, absentGroup, "/usr/bin/groupdel"}} {
		_, err := a.lookup(decoyGroup)
		if err == nil {
			err = runAll(ctx, cfg, []string{a.prog, "--", decoyGroup})
			if err == nil {
				_, err = a.lookup(decoyGroup)
				if err == nil {
					return fmt.Errorf("step %s: %s is still there", path.Base(a.prog), decoyGroup)
				}
			}
		}
		if err != nil && !a.absent(err) { // only passwd's and group's own "unknown" is gone (Codex on 79522ea)
			return fmt.Errorf("step %s: %w", path.Base(a.prog), err)
		}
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

const noStateLine = "no installed state: decoys a stopped first install drew, if any, are not known and stay in the home"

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
	for _, f := range r.shared {
		lines = append(lines, "remove /"+f+", last: no other component uses it")
	}
	for _, s := range r.stale {
		lines = append(lines, "remove /"+s+", left by a run that stopped")
	}
	if r.alone && slices.Contains(r.made, madeSensor) { // no link tells what the host had (Codex reply round on 4c0fa0b)
		lines = append(lines, "auditd.service stays enabled: if this host did not run it before the sensor, "+
			"systemctl disable auditd.service before the reboot, or auditd writes /etc/audit/audit.rules again")
	}
	if r.read {
		lines = append(lines, "delete group "+readGroup)
	}
	for _, g := range r.generated {
		lines = append(lines, "remove /"+g+": augenrules wrote it at a boot after the sensor's install")
	}
	for _, d := range deepestFirst(r.made) {
		lines = append(lines, "remove /"+d+" if it is empty: an install made it")
	}
	if r.Nothing = len(lines) == 0; r.Nothing {
		lines = []string{"nothing of the decoy component is installed"}
		if r.noState { // a stopped first install may have left decoys no state names (Codex on 4ee3cd9, F7)
			lines = append(lines, noStateLine)
		}
		return append(lines, r.keeps()...)
	}
	for _, u := range r.unheld { // the state records a lock's path only: lsattr finds where the locked file went
		lines = append(lines, "~/"+u+" holds no lock now, so it is not counted as unlocked: if you moved the locked file, "+
			"find it with lsattr -aR ~ 2>/dev/null | grep -- '----i' and as root: chattr -i <that file>")
	}
	if r.noState {
		lines = append(lines, noStateLine)
	}
	if r.away > 0 { // a count, never a name or a path (ADR 0085)
		lines = append(lines, strconv.Itoa(r.away)+" decoys are not where the install put them, moved or deleted: "+
			"they stay, and the remove ends with an error; a moved one is a fake key file you may delete yourself")
	}
	for _, m := range r.missing { // its +i went where it went: tmpfiles takes it off only here
		lines = append(lines, "~/"+m+" is not there: if you moved it, as root take its lock off: chattr -i <where it is now>")
	}
	return append(lines, r.keeps()...)
}

// keeps is what stays for another component, said on every run, also one that finds nothing to remove.
func (r *Removal) keeps() []string {
	switch keep := "keep /" + sharedFiles[0] + " and /" + sharedFiles[1] + ": the " + r.keeper + " uses them"; r.keeper {
	case "recorder":
		return []string{keep, "keep group " + readGroup + ": Laurel and the recorder read with it"}
	case "cage": // the sensor, if one is there, goes with the installer, which the cage's remove needs (ADR 0105)
		return []string{keep, "keep the sensor, if one is installed, and group " + readGroup + ": first /" + sharedFiles[0] +
			" remove cage --yes, then this remove again takes them"}
	}
	return nil
}
