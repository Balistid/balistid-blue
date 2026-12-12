package decoy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// cursorSchema is the version of the cursor file; another version is unreadable, a gap like a missing generation.
const cursorSchema = 1

const (
	cursorName  = "cursor.json"
	maxCursor   = 4 << 10
	cursorEvery = 10 * time.Second // a crash re-reads at most this much: a message twice, never one lost
	keepStarts  = 5
	maxHeld     = 64 // labels held back: decoys, the unmatched record, gaps, persistence, labelled readers (38 at most)
	maxGaps     = 8  // follow.go names eight causes
	stormStarts = 3
	stormWindow = 10 * time.Minute
)

// cursor is where the service stopped in Laurel's file (ADR 0087 point 4, amended 2026-12-03): the inode of the file
// and the end of the last whole line it handed on, what those lines still owe the phone (reads held back or not sent,
// per message label, and whether a send failed), and its last starts. Only the service's uid writes it, in its own
// StateDirectory. Ino 0 is no place: the service started before Laurel's file existed.
type cursor struct {
	SchemaVersion int            `json:"schema_version"`
	Ino           uint64         `json:"ino"`
	Offset        int64          `json:"offset"`
	Held          map[string]int `json:"held,omitempty"`
	Unsent        []string       `json:"unsent,omitempty"`  // the labels in Held whose own message never went out
	Present       []string       `json:"present,omitempty"` // the persistence targets seen there, by targetID
	Gaps          []string       `json:"gaps,omitempty"`    // causes no daily test has named yet
	Failed        bool           `json:"failed,omitempty"`
	Starts        []int64        `json:"starts"` // unix seconds, the newest last
}

// loadCursor reads dir's cursor: nil and no error when there is none (the first start after an install).
func loadCursor(dir string) (*cursor, error) {
	f, err := os.OpenFile(filepath.Join(dir, cursorName), os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // the unit's own StateDirectory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	defer f.Close() //nolint:errcheck // read-only
	b, err := io.ReadAll(io.LimitReader(f, maxCursor+1))
	if err != nil || len(b) > maxCursor {
		return nil, errors.New("decoy: cursor: unreadable or over its cap")
	}
	var c cursor
	if err := json.Unmarshal(b, &c); err != nil || c.SchemaVersion != cursorSchema || c.Offset < 0 ||
		len(c.Starts) > keepStarts || len(c.Held) > maxHeld || len(c.Gaps) > maxGaps {
		return nil, errors.New("decoy: cursor: not this service's")
	}
	for i, label := range c.Unsent { // each names one label of Held, once
		if _, ok := c.Held[label]; !ok || slices.Contains(c.Unsent[:i], label) {
			return nil, errors.New("decoy: cursor: not this service's")
		}
	}
	for _, n := range c.Held {
		if n < 1 {
			return nil, errors.New("decoy: cursor: not this service's")
		}
	}
	return &c, nil
}

// save writes c to dir whole or not at all: a new file renamed over the old one.
func (c *cursor) save(dir string) error {
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("decoy: cursor: %w", err)
	}
	tmp := filepath.Join(dir, cursorName+".new")
	_ = os.Remove(tmp)                                                                      // a crash's leftover in the service's own directory
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // as above
	if err != nil {
		return fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	if err := os.Rename(tmp, filepath.Join(dir, cursorName)); err != nil {
		return fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	d, err := os.Open(dir) //nolint:gosec // as above
	if err != nil {
		return fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil { // the rename survives a power cut
		return fmt.Errorf("decoy: cursor: %w", bare(err))
	}
	return nil
}

// started records a start at now and reports whether the kept starts make a restart storm: stormStarts within
// stormWindow. A storm resumes nothing: a line that crashes the service would otherwise be read on every start.
func (c *cursor) started(now time.Time) (storm bool) {
	c.Starts = append(c.Starts, now.Unix())
	if len(c.Starts) > keepStarts {
		c.Starts = c.Starts[len(c.Starts)-keepStarts:]
	}
	n := 0
	for _, t := range c.Starts {
		if now.Unix()-t < int64(stormWindow/time.Second) {
			n++
		}
	}
	return n >= stormStarts
}
