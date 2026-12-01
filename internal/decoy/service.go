package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/detect"
)

// auditKey is the key of the decoy audit rules the installer writes (ADR 0085 point 1).
const auditKey = "balistid-decoy"

const (
	// spacing is the least time between two messages for one decoy; the next carries the reads held back.
	spacing = 10 * time.Minute
	// testHour is the daily test's hour, UTC, on the wall clock, so a suspend over it is caught up on resume.
	testHour = 11
	// day is how far the wall clock may move back before the schedule follows it.
	day          = 24 * time.Hour
	testWait     = 60 * time.Second
	probeTimeout = 10 * time.Second
)

// Config is the service's world; tests replace each part.
type Config struct {
	State State
	Log   string // Laurel's file
	Bin   string // the service's own absolute path, run as `Bin probe <nonce>` by the daily test
	Now   func() time.Time
	Poll  time.Duration
	Send  Sender
	Exec  func(ctx context.Context, bin, nonce string) error // RunProbe on the host
}

// watched is what one message names: a decoy, a record of the decoy rules that matches none, or a gap's cause; only
// a decoy has a number.
type watched struct {
	number     int
	label      string
	rule       detect.Rule
	last       time.Time
	sent       bool
	suppressed int
}

type pending struct {
	nonce  string
	rule   detect.Rule
	start  time.Time
	causes []string
	seen   bool
}

type service struct {
	c         Config
	decoys    []watched
	unmatched watched
	gapWins   []watched // one per cause seen, of the four a gap has
	keyOnly   detect.Rule
	testPath  detect.Rule // a record of the test decoy's path
	next      time.Time   // the next test, wall clock
	restarted bool        // no test finished since the service started
	test      *pending
	gaps      []string // since the last test
}

// Run sends "shadow: started", then follows Laurel's file from its end until ctx ends.
func Run(ctx context.Context, c Config) error {
	fl, err := openFollower(c.Log)
	if err != nil {
		return err
	}
	defer fl.close()
	s := newService(c)
	s.send(ctx, "shadow: started")
	t := time.NewTicker(c.Poll)
	defer t.Stop()
	for {
		if err := fl.poll(ctx, func(l []byte) { s.record(ctx, l) }, func(c string) { s.gap(ctx, c) }); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func newService(c Config) *service {
	s := &service{c: c, keyOnly: detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf()}},
		unmatched: watched{label: "decoy record unmatched"}, next: nextTest(c.Now()), restarted: true,
		testPath: detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(), nameLeaf(c.State.TestPath)}}}
	for _, d := range c.State.Decoys {
		s.decoys = append(s.decoys, watched{number: d.Number, label: fmt.Sprintf("decoy %d touched", d.Number), rule: decoyRule(d.Ino)})
	}
	return s
}

func keyLeaf() detect.Leaf {
	return detect.Leaf{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: auditKey}
}

func nameLeaf(path string) detect.Leaf {
	return detect.Leaf{Field: []string{"PATH", "name"}, Op: detect.OpEq, Value: path}
}

// decoyRule holds on a record of the decoy audit rules for inode ino, by whatever name the process opened it: a
// relative name (`cd ~; cat .x`) is the kernel's record too. No device: on btrfs the record carries the
// filesystem's, stat each subvolume's. The decoys share the home's subvolume, so their inodes differ.
func decoyRule(ino uint64) detect.Rule {
	return detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(),
		{Field: []string{"PATH", "inode"}, Op: detect.OpEq, Value: json.Number(strconv.FormatUint(ino, 10))}}}
}

// testRule holds on the test decoy's record, opened by its absolute path, of its inode, whose process title carries
// nonce: only the test's child reads it so.
func testRule(path string, ino uint64, nonce string) detect.Rule {
	r := decoyRule(ino)
	r.Leaves = append(r.Leaves, nameLeaf(path), detect.Leaf{Field: []string{"PROCTITLE", "ARGV"}, Op: detect.OpContains, Value: nonce})
	return r
}

func (s *service) record(ctx context.Context, line []byte) {
	if !bytes.Contains(line, marker) {
		return
	}
	ev, err := detect.DecodeRecord(line)
	if err != nil {
		s.gap(ctx, gapDecode)
		return
	}
	seen := s.test != nil && s.test.rule.Holds(ev)
	if seen {
		s.test.seen = true
	}
	matched := false
	for i := range s.decoys {
		if s.decoys[i].rule.Holds(ev) {
			matched = true
			slog.InfoContext(ctx, "decoy: touched", "decoy", s.decoys[i].number)
			s.touched(ctx, &s.decoys[i])
		}
	}
	switch {
	case matched || seen:
	case s.testPath.Holds(ev):
		slog.WarnContext(ctx, "decoy: a read of the test decoy outside its test")
	case s.keyOnly.Holds(ev):
		slog.WarnContext(ctx, "decoy: a record of the decoy rules names no decoy")
		s.touched(ctx, &s.unmatched)
	}
}

// touched counts one occurrence of d: its message goes out at once, or within its window counted for the window's end.
func (s *service) touched(ctx context.Context, d *watched) {
	now := s.c.Now()
	if d.sent && now.Sub(d.last) < spacing {
		d.suppressed++
		return
	}
	n := d.suppressed // a window that ended before a tick sent it
	if n > 0 {
		n++
	}
	s.notify(ctx, d, now, n)
}

// notify sends d's message, with n reads since its last one when n is not 0, and opens its window.
func (s *service) notify(ctx context.Context, d *watched, now time.Time, n int) {
	text := "shadow: " + d.label
	switch {
	case n == 1:
		text += " 1 more time"
	case n > 1:
		text += fmt.Sprintf(" %d more times", n)
	}
	d.last, d.sent, d.suppressed = now, true, 0
	s.send(ctx, text)
}

// flush sends the reads held back in each window that has ended.
func (s *service) flush(ctx context.Context, now time.Time) {
	ended := func(d *watched) {
		if d.suppressed > 0 && now.Sub(d.last) >= spacing {
			s.notify(ctx, d, now, d.suppressed)
		}
	}
	for i := range s.decoys {
		ended(&s.decoys[i])
	}
	ended(&s.unmatched)
	for i := range s.gapWins {
		ended(&s.gapWins[i])
	}
}

// gap fails the next test and is sent at once: a restart loses only what "shadow: started" already announces.
func (s *service) gap(ctx context.Context, cause string) {
	slog.WarnContext(ctx, "decoy: gap in laurel's file", "cause", cause)
	if !slices.Contains(s.gaps, cause) {
		s.gaps = append(s.gaps, cause)
	}
	label := "gap in laurel's file " + cause
	i := slices.IndexFunc(s.gapWins, func(w watched) bool { return w.label == label })
	if i < 0 {
		s.gapWins = append(s.gapWins, watched{label: label})
		i = len(s.gapWins) - 1
	}
	s.touched(ctx, &s.gapWins[i])
}

// tick sends what ended windows held back, then ends a running test once its record came or its wait passed, or starts the next one at its time.
func (s *service) tick(ctx context.Context) {
	now := s.c.Now()
	s.flush(ctx, now)
	if s.test != nil {
		if s.test.seen || now.Sub(s.test.start) >= testWait {
			s.finish(ctx)
		}
		return
	}
	switch wall := now.Round(0); {
	case s.next.Sub(wall) > day: // the wall clock went back: follow it, not wait for the old date
		s.next = nextTest(now)
	case !wall.Before(s.next):
		s.next = nextTest(now)
		s.start(ctx, now)
	}
}

// nextTest is the first testHour:00 UTC strictly after t, on the wall clock.
func nextTest(t time.Time) time.Time {
	t = t.UTC().Round(0)
	n := time.Date(t.Year(), t.Month(), t.Day(), testHour, 0, 0, 0, time.UTC)
	if !n.After(t) {
		n = n.AddDate(0, 0, 1)
	}
	return n
}

func (s *service) start(ctx context.Context, now time.Time) {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails: crypto/rand crashes the program instead
	nonce := hex.EncodeToString(b)
	t := &pending{nonce: nonce, rule: testRule(s.c.State.TestPath, s.c.State.TestIno, nonce), start: now}
	s.test = t
	slog.InfoContext(ctx, "decoy: test started", "nonce", t.nonce)
	for _, d := range s.c.State.Decoys {
		if why := changed(d); why != "" {
			slog.WarnContext(ctx, "decoy: "+why, "decoy", d.Number)
			t.causes = append(t.causes, fmt.Sprintf("decoy %d %s", d.Number, why))
		}
	}
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := s.c.Exec(pctx, s.c.Bin, t.nonce); err != nil {
		slog.WarnContext(ctx, "decoy: probe failed", "nonce", t.nonce, "err", err)
		t.causes = append(t.causes, "probe failed")
	}
}

// changed is why the decoy is no longer the regular file of the same device, inode and owner, or "". Both devices
// come from stat, so a btrfs subvolume's device compares with itself. EACCES is the home's traverse ACL gone (ADR
// 0085), not a changed decoy.
func changed(d Decoy) string {
	fi, err := os.Lstat(d.Path)
	switch {
	case errors.Is(err, syscall.EACCES):
		return "unreachable (acl)"
	case err != nil:
		return "changed"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || !ok || st.Dev != d.Dev || st.Ino != d.Ino || st.Uid != d.UID {
		return "changed"
	}
	return ""
}

func (s *service) finish(ctx context.Context) {
	t := s.test
	s.test = nil
	causes := t.causes
	if !t.seen {
		causes = append(causes, "no record")
	}
	for _, g := range s.gaps {
		causes = append(causes, "gap: "+g)
	}
	s.gaps = nil
	// Nothing before the start was read: the first test after it says so.
	suffix := ""
	if s.restarted {
		suffix, s.restarted = " (restarted)", false
	}
	if len(causes) == 0 {
		slog.InfoContext(ctx, "decoy: test passed", "nonce", t.nonce, "restarted", suffix != "")
		s.send(ctx, "shadow: test passed "+t.nonce+suffix)
		return
	}
	cause := strings.Join(causes, ", ")
	slog.WarnContext(ctx, "decoy: test failed", "nonce", t.nonce, "cause", cause, "restarted", suffix != "")
	s.send(ctx, "shadow: test failed "+t.nonce+" "+cause+suffix)
}

func (s *service) send(ctx context.Context, text string) {
	if err := s.c.Send.Send(ctx, text); err != nil {
		slog.ErrorContext(ctx, "decoy: message not sent", "msg", text, "err", err)
	}
}
