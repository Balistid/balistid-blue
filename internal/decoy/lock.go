package decoy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Balistid/balistid-blue/internal/detect"
)

// LockKey is the key of the rules on FS_IOC_SETFLAGS (ADR 0099). It begins with auditKey for the follower's marker.
// Its records name no file (an ioctl has no path), so they only say who changed attributes when a lock goes.
const LockKey = auditKey + "-lock"

// lockWait is how long a gone lock waits for the ioctl record that says who removed it; setWindow is how far back that
// record may be.
const (
	lockWait  = 10 * time.Second
	setWindow = time.Minute
)

var lockKeyRule = detect.Rule{Leaves: []detect.Leaf{{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: LockKey}}}

// lock is a locked file as the service last saw it: held while immutable and the same inode; gone from a tick on.
type lock struct {
	Locked
	held bool
	due  time.Time // the gone lock's message waits until then for its ioctl record
	w    watched
}

// setflags is an attribute change by exe as uid, when the service read its record.
type setflags struct {
	exe, uid string
	at       time.Time
}

// setFlags keeps a successful attribute change as the latest; a refused one is logged, as no lock is gone.
func (s *service) setFlags(ctx context.Context, ev map[string]any) {
	sc, _ := ev["SYSCALL"].(map[string]any)
	exe, _ := sc["exe"].(string)
	uid := fmt.Sprint(sc["uid"])
	if ok, _ := sc["success"].(string); ok != "yes" {
		slog.InfoContext(ctx, "decoy: an attribute change refused", "rule_version", ruleVersion, "exe", shown(exe), "uid", uid)
		return
	}
	s.lastSet = setflags{exe: shown(exe), uid: uid, at: s.c.Now()}
}

// checkLocks finds a lock gone, its immutable attribute cleared or its file replaced or removed, and sends it once
// the wait for who removed it is over; a lock set again on the same file is held again without a message.
func (s *service) checkLocks(ctx context.Context, now time.Time) {
	if s.c.Immutable == nil {
		return
	}
	for i := range s.locks {
		l := &s.locks[i]
		ino, immutable, err := s.c.Immutable(l.Path)
		held := err == nil && immutable && ino == l.Ino
		switch {
		case held && !l.held:
			slog.InfoContext(ctx, "decoy: lock set again", "rule_version", ruleVersion, "path", shown(l.Path))
			l.held, l.due = true, time.Time{}
		case !held && l.held:
			slog.WarnContext(ctx, "decoy: lock removed", "rule_version", ruleVersion, "path", shown(l.Path))
			l.held, l.due = false, now.Add(lockWait)
		case !l.due.IsZero() && !now.Before(l.due): // due is zero while held
			by := " by an unrecorded process"
			if now.Sub(s.lastSet.at) <= setWindow { // a zero time is long past
				by = " by " + s.lastSet.exe + " (uid " + s.lastSet.uid + ")"
			}
			l.due = time.Time{}
			s.touched(ctx, &l.w, by)
		}
	}
}

// tilde is name with the home, where the decoys lie, as ~.
func (s *service) tilde(name string) string {
	for _, d := range s.c.State.Decoys {
		if rest, ok := strings.CutPrefix(name, filepath.Dir(d.Path)+"/"); ok {
			return shown("~/" + rest)
		}
	}
	return shown(name)
}

// StatxImmutable is a file's inode and immutable attribute by statx, which needs no read of the file, not following
// a link.
func StatxImmutable(path string) (uint64, bool, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_INO, &st); err != nil {
		return 0, false, fmt.Errorf("statx: %w", err)
	}
	immutable, err := immutableOf(st.Attributes_mask, st.Attributes)
	return st.Ino, immutable, err
}

// immutableOf is statx's immutable attribute, an error when the file system does not report it.
func immutableOf(mask, attributes uint64) (bool, error) {
	if mask&unix.STATX_ATTR_IMMUTABLE == 0 {
		return false, errors.New("statx: the file system reports no immutable attribute")
	}
	return attributes&unix.STATX_ATTR_IMMUTABLE != 0, nil
}

// maxShown bounds a path in a message and the cursor.
const maxShown = 80

// shown is a path as a message and the cursor may carry it: printable ASCII but what JSON escapes, at most maxShown
// bytes, "?" when empty. (#361 brings the same; one goes when both merge.)
func shown(p string) string {
	b := []byte(p)
	for i, c := range b {
		if c < ' ' || c > '~' || strings.IndexByte(`"\<>&`, c) >= 0 {
			b[i] = '?'
		}
	}
	if len(b) > maxShown {
		b = append(b[:maxShown-3], "..."...)
	}
	if len(b) == 0 {
		return "?"
	}
	return string(b)
}
