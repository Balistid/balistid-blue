// Package decoy is balistid-decoy (ADR 0085): it follows Laurel's file on the host, matches each record that
// names a decoy with the lab's rules (internal/detect), and tells the phone over ntfy. It writes no file.
package decoy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
)

// MaxStateBytes is the most of state.json the service reads; the installer checks its state against it first.
const MaxStateBytes = 16 << 10

// SchemaVersion is the major version of state.json this service reads.
const SchemaVersion = 1

const (
	maxStateBytes        = MaxStateBytes
	maxTopicBytes        = 128
	maxPath              = 4096
	minDecoys, maxDecoys = 3, 5 // ADR 0085 point 1
	// allowedPerm is 0640 at most: the topic is the channel's secret, so no other uid reads either file.
	allowedPerm fs.FileMode = 0o640
)

// topicGrammar is ntfy's topic alphabet, at least 32 characters long: the topic is the channel's only secret.
var topicGrammar = regexp.MustCompile(`^[A-Za-z0-9_-]{32,64}$`)

// Decoy is one decoy key file as the installer drew it: its number in messages, its path and the file it was.
type Decoy struct {
	Number int    `json:"number"`
	Path   string `json:"path"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	// FS is its file system's statfs id (FSID), which holds across boots where Dev, btrfs's allocator's number, need not
	// (Codex MED 5 on 5b20ceb); compared in Dev's place when set. A state before it has none.
	FS  uint64 `json:"fs,omitempty"`
	UID uint32 `json:"uid"`
	// CtimeSec and CtimeNsec are its status change time: a write, chmod, link or xattr moves it, and no user sets it.
	CtimeSec  int64 `json:"ctime_sec"`
	CtimeNsec int64 `json:"ctime_nsec"`
}

// State is what the installer leaves the service in state.json: the decoys, the test decoy's path and inode, and the
// persistence rules' targets the daily test proves (ADR 0097).
type State struct {
	SchemaVersion int             `json:"schema_version"`
	Decoys        []Decoy         `json:"decoys"`
	TestPath      string          `json:"test_path"`
	TestIno       uint64          `json:"test_ino"`
	Persist       []PersistTarget `json:"persist,omitempty"`
	// Locks are the files the installer had systemd-tmpfiles set immutable (ADR 0099); the daily test checks each.
	Locks []string `json:"locks,omitempty"`
	// Mode is the component under the decoys (ADR 0104): ModeSensor, which records no exec, so no silence is a gap
	// and nothing is locked or watched for persistence; empty over the recorder.
	Mode string `json:"mode,omitempty"`
}

// ModeSensor is the state's mode over the sensor component (ADR 0104).
const ModeSensor = "sensor"

// PersistTarget is one persistence rule's path: Kind "path" (a file, write or attribute change), "dir" (a tree) or
// "open" (a private key's open), under the rule's technique key.
type PersistTarget struct {
	Path      string `json:"path"`
	Technique string `json:"technique"`
	Kind      string `json:"kind"`
	// FS and Ino are a tree's file system id and inode at the install (TreeID): the boot attaches its rule by path, so
	// a tree swapped for another, itself or by an ancestor, has a proven rule and only these tell (ADR 0097). Zero for
	// a file or key.
	FS  uint64 `json:"fs,omitempty"`
	Ino uint64 `json:"ino,omitempty"`
	// Dev is the device a state of #383, before FS, recorded in its place: compared once, then the install records FS
	// (Codex on #387, MED 2). Zero in every state written since.
	Dev uint64 `json:"dev,omitempty"`
}

// SameTree is whether a tree of file system fs, device dev and inode ino is the one t records: by FS when t has it,
// else by the device a state before FS recorded.
func (t PersistTarget) SameTree(fs, dev, ino uint64) bool {
	if t.FS != 0 {
		return fs == t.FS && ino == t.Ino
	}
	return t.Dev != 0 && dev == t.Dev && ino == t.Ino
}

// maxPersistTargets bounds the targets: eight startup files, four directories services start from, autostart, authorized_keys, keys.
const maxPersistTargets = 32

// maxLocks bounds the locked files: eight shell startup files and authorized_keys (ADR 0099).
const maxLocks = 9

// Owner is who may own the installer's files: the uid, root on the host, and the group, the service's own.
type Owner struct{ UID, GID int }

// LoadState reads state.json at path, which must be a regular file of owner, at most 0640 and small.
func LoadState(path string, owner Owner) (State, error) {
	b, err := readOwned(path, maxStateBytes, owner)
	if err != nil {
		return State{}, fmt.Errorf("decoy: state: %w", err)
	}
	return decodeState(b)
}

// LoadTopic reads the ntfy topic at path, checked as LoadState checks the state; one final newline is allowed.
func LoadTopic(path string, owner Owner) (string, error) {
	b, err := readOwned(path, maxTopicBytes, owner)
	if err != nil {
		return "", fmt.Errorf("decoy: topic: %w", err)
	}
	topic := string(bytes.TrimSuffix(b, []byte("\n")))
	if !topicGrammar.MatchString(topic) {
		return "", errors.New("decoy: topic: not 32 to 64 of A-Z, a-z, 0-9, _ and -")
	}
	return topic, nil
}

func decodeState(b []byte) (State, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var s State
	if err := dec.Decode(&s); err != nil {
		return State{}, fmt.Errorf("decoy: state: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return State{}, errors.New("decoy: state: data after the object")
	}
	if s.SchemaVersion != SchemaVersion {
		return State{}, fmt.Errorf("decoy: state: schema_version %d, want %d", s.SchemaVersion, SchemaVersion)
	}
	if len(s.Decoys) < minDecoys || len(s.Decoys) > maxDecoys {
		return State{}, fmt.Errorf("decoy: state: %d decoys, want %d to %d", len(s.Decoys), minDecoys, maxDecoys)
	}
	if !plainPath(s.TestPath) {
		return State{}, errors.New("decoy: state: the test path is not a clean absolute path")
	}
	if s.TestIno == 0 || s.TestIno > math.MaxInt64 {
		return State{}, errors.New("decoy: state: test_ino 0 or past int64 (a rule's integer)")
	}
	// The installer draws the test decoy again until its inode is no decoy's, so its record never names one.
	numbers, paths, inodes := map[int]bool{}, map[string]bool{s.TestPath: true}, map[uint64]bool{s.TestIno: true}
	for i, d := range s.Decoys {
		switch {
		case d.Number < 1 || d.Number > maxDecoys || numbers[d.Number]:
			return State{}, fmt.Errorf("decoy: state: decoy %d: number not 1 to %d or repeated", i, maxDecoys)
		case !plainPath(d.Path) || paths[d.Path]:
			return State{}, fmt.Errorf("decoy: state: decoy %d: path not clean and absolute, or repeated", d.Number)
		case d.Ino == 0 || d.Ino > math.MaxInt64 || inodes[d.Ino]:
			return State{}, fmt.Errorf("decoy: state: decoy %d: inode 0, past int64 (a rule's integer), repeated or the test decoy's", d.Number)
		case d.CtimeSec < 1 || d.CtimeNsec < 0 || d.CtimeNsec >= 1e9:
			return State{}, fmt.Errorf("decoy: state: decoy %d: no ctime, or nanoseconds not 0 to 999999999", d.Number)
		}
		numbers[d.Number], paths[d.Path], inodes[d.Ino] = true, true, true
	}
	if len(s.Persist) > maxPersistTargets {
		return State{}, fmt.Errorf("decoy: state: %d persistence targets, at most %d", len(s.Persist), maxPersistTargets)
	}
	switch {
	case s.Mode != "" && s.Mode != ModeSensor:
		return State{}, fmt.Errorf("decoy: state: mode %q, want %q or none", s.Mode, ModeSensor)
	case s.Mode == ModeSensor && (len(s.Persist) > 0 || len(s.Locks) > 0):
		return State{}, errors.New("decoy: state: persistence targets or locks over the sensor, which has neither")
	}
	for i, t := range s.Persist {
		switch {
		case !plainPath(t.Path) || paths[t.Path]:
			return State{}, fmt.Errorf("decoy: state: persistence target %d: path not clean and absolute, or repeated", i)
		case !slices.Contains(PersistTechniques, t.Technique) || !slices.Contains([]string{"path", "dir", "open"}, t.Kind):
			return State{}, fmt.Errorf("decoy: state: persistence target %d: unknown technique or kind", i)
		case t.Kind != "dir" && t.Ino != 0:
			return State{}, fmt.Errorf("decoy: state: persistence target %d: an identity on a file", i)
		case (t.FS == 0 && t.Dev == 0) != (t.Ino == 0) || t.FS != 0 && t.Dev != 0:
			return State{}, fmt.Errorf("decoy: state: persistence target %d: half an identity", i)
		}
		paths[t.Path] = true
	}
	if len(s.Locks) > maxLocks {
		return State{}, fmt.Errorf("decoy: state: %d locked files, at most %d", len(s.Locks), maxLocks)
	}
	for i, l := range s.Locks {
		if !plainPath(l) || slices.Contains(s.Locks[:i], l) || slices.ContainsFunc(s.Decoys, func(d Decoy) bool { return d.Path == l }) {
			return State{}, fmt.Errorf("decoy: state: locked file %d: path not clean and absolute, repeated or a decoy's", i)
		}
	}
	return s, nil
}

// plainPath reports whether p is a clean absolute path of printable ASCII without spaces, as the audit rule names it.
func plainPath(p string) bool {
	if len(p) > maxPath || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	for _, c := range []byte(p) {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

// readOwned reads the regular file at path, of owner's uid and of a group groupOK takes, at most allowedPerm and limit
// bytes, not through a symlink and without waiting on a FIFO.
func readOwned(path string, limit int64, owner Owner) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // main's fixed paths
	if err != nil {
		return nil, bare(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	fi, err := f.Stat()
	if err != nil {
		return nil, bare(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, errors.New("not a regular file")
	case !ok || int64(st.Uid) != int64(owner.UID):
		return nil, fmt.Errorf("not of uid %d", owner.UID)
	case !groupOK(st.Gid, owner.GID):
		return nil, fmt.Errorf("group %d, not the service's", st.Gid)
	case fi.Mode().Perm()&^allowedPerm != 0:
		return nil, fmt.Errorf("mode %v, more than %v", fi.Mode().Perm(), allowedPerm)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	switch {
	case err != nil:
		return nil, bare(err)
	case int64(len(b)) > limit:
		return nil, fmt.Errorf("over %d bytes", limit)
	}
	return b, nil
}

// groupOK reports whether gid may own the installer's files: only the service's own, so no other group, root's
// included, holds a reader that is not the service.
func groupOK(gid uint32, own int) bool { return int64(gid) == int64(own) }

// bare drops the path an os error names and the URL an HTTP error names: the service logs neither a decoy's path
// nor the topic.
func bare(err error) error {
	var pe *fs.PathError
	var ue *url.Error
	switch {
	case errors.As(err, &pe):
		return pe.Err
	case errors.As(err, &ue):
		return ue.Err
	}
	return err
}
