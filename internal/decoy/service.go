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
	"maps"
	"os"
	"path/filepath"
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
	UID   int    // the service's own uid, which the probe's records carry
	Now   func() time.Time
	Poll  time.Duration
	// Silence is how long Laurel's file may get no byte, on the monotonic clock, before it is a gap: SilenceLimit.
	Silence time.Duration
	Send    Sender
	// Exec runs the probe, RunProbe on the host, and returns the numbers of the decoys its child could open.
	Exec func(ctx context.Context, bin, nonce string) (readable []int, err error)
	// Cursor is the service's own StateDirectory, where it keeps its place in Laurel's file across a restart; ""
	// keeps none, and a start begins at the file's end.
	Cursor string
}

// watched is what one message names: a decoy, a record of the decoy rules that matches none, or a gap's cause; only
// a decoy has a number.
type watched struct {
	number     int
	label      string
	rule       detect.Rule
	last       time.Time // zero until its first message, which is past any spacing
	suppressed int
	also       []int // other decoys the same reader read inside this window, counted in suppressed
}

// readerWindow is the file dialog whose read of a decoy sent its message at once, that decoy and when: the same
// dialog process reading another decoy inside it joins it instead of sending a message of its own (ADR 0090 point 2).
// Only a labelled read (a file dialog's or the file manager's) joins: any other process's read of each decoy sends at
// once, as a thief's would.
type readerWindow struct {
	reader string // pid, exe and uid of the record; empty never joins
	decoy  int    // index in decoys
	start  time.Time
}

type pending struct {
	nonce  string
	rule   detect.Rule
	start  time.Time
	causes []string
	seen   bool
	proofs []detect.Rule // per decoy: the probe's own attempt to open it, which proves its rule is loaded
	proven []bool
}

type service struct {
	c         Config
	decoys    []watched
	unmatched watched
	gapWins   []watched // one per cause seen, of the four a gap has
	window    readerWindow
	keyOnly   detect.Rule
	own       detect.Rule // a record of the decoy rules made by the service's uid
	testPath  detect.Rule // a record of the test decoy's path
	next      time.Time   // the next test, wall clock
	restarted bool        // no test finished since the service started
	test      *pending
	gaps      []string  // since the last test
	failed    bool      // a send failed since the last test message ntfy accepted
	lastByte  time.Time // when Laurel's file last gave a byte, or the start
	saved     time.Time // when the cursor was last written
}

// SilenceLimit is how long a host that records every exec may leave Laurel's file without a byte.
const SilenceLimit = 60 * time.Second

// ruleVersion names these rules in every decision's log line (ENGINEERING.md 3).
const ruleVersion = "decoy/1"

// Run opens Laurel's file where its cursor stopped, or at its end, sends "shadow: started", then follows the file
// until ctx ends: the reads it missed while stopped, and those its last run still owed the phone, are reported after
// the start (ADR 0087 point 4, amended 2026-12-03). A cursor it cannot resume, and a restart storm, are gaps. A file
// it cannot open is a gap, tried again at every poll, so the service starts before the recorder and says so.
func Run(ctx context.Context, c Config) error {
	s := newService(c)
	resume, cerr := (*cursor)(nil), error(nil)
	if c.Cursor != "" {
		resume, cerr = loadCursor(c.Cursor)
	}
	keep := &cursor{SchemaVersion: cursorSchema}
	if resume != nil {
		k := *resume // its place stays until a follower has one
		keep = &k
		s.owe(resume)
	}
	storm := keep.started(c.Now()) // a run with no cursor keeps one start: never a storm
	if storm {
		resume = nil
	}
	fl, cause, _ := openFollowerAt(c.Log, resume) // nil when it cannot open; the loop's retry makes that the gap
	if c.Cursor == "" {
		s.send(ctx, "shadow: started, no cursor") // a restart of this run will not read back what it missed
	} else {
		s.send(ctx, "shadow: started")
	}
	s.flush(ctx, c.Now()) // what the last run owed, at once: its windows ended with it
	switch {
	case storm:
		cause = gapStorm
	case cerr != nil:
		slog.WarnContext(ctx, "decoy: cursor", "rule_version", ruleVersion, "err", cerr)
		cause = gapOutage
	}
	if cause != "" {
		s.gap(ctx, cause)
	}
	s.keep(ctx, fl, keep)
	defer func() {
		if fl != nil {
			s.keep(ctx, fl, keep)
			fl.close()
		}
	}()
	t := time.NewTicker(c.Poll)
	defer t.Stop()
	for {
		if fl == nil {
			var err error
			if fl, cause, err = openFollowerAt(c.Log, resume); err != nil {
				s.gap(ctx, gapUnread)
			} else if cause != "" {
				s.gap(ctx, cause)
			}
		}
		if fl != nil {
			n, err := fl.poll(ctx, func(l []byte) { s.record(ctx, l) }, func(c string) { s.gap(ctx, c) })
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			if n > 0 {
				s.heard()
				if s.c.Now().Sub(s.saved) >= cursorEvery {
					s.keep(ctx, fl, keep)
				}
			}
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
	s := &service{c: c, keyOnly: detect.Rule{Leaves: []detect.Leaf{keyLeaf()}},
		own:       detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(), uidLeaf(c.UID)}},
		unmatched: watched{label: "decoy record unmatched"}, next: nextTest(c.Now()), restarted: true, lastByte: c.Now(),
		testPath: detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(), nameLeaf(c.State.TestPath)}}}
	for _, d := range c.State.Decoys {
		s.decoys = append(s.decoys, watched{number: d.Number, label: fmt.Sprintf("decoy %d touched", d.Number), rule: decoyRule(d.Ino)})
	}
	return s
}

func keyLeaf() detect.Leaf {
	return detect.Leaf{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: auditKey}
}

func uidLeaf(uid int) detect.Leaf {
	return detect.Leaf{Field: []string{"SYSCALL", "uid"}, Op: detect.OpEq, Value: json.Number(strconv.Itoa(uid))}
}

func nameLeaf(path string) detect.Leaf {
	return detect.Leaf{Field: []string{"PATH", "name"}, Op: detect.OpEq, Value: path}
}

// dialogRule holds on a record of a desktop's file dialog: the portal that lists and reads files for a dialog runs as
// one of these, so a dialog over the home reads the decoys. Its read alarms like any other and only gets a label: any
// process of the user can open a dialog over D-Bus, so a pass by exe would be a silent path past the decoys. The exe
// can be forged too (a bind mount in a user namespace), so the label asks and never reassures. " (deleted)" is the
// kernel's suffix for a portal still running after an upgrade replaced its file.
var dialogRule = func() detect.Rule {
	r := detect.Rule{All: false}
	for _, p := range []string{"gtk", "gnome", "kde"} {
		exe := "/usr/lib/xdg-desktop-portal-" + p
		for _, v := range []string{exe, exe + " (deleted)"} {
			r.Leaves = append(r.Leaves, detect.Leaf{Field: []string{"SYSCALL", "exe"}, Op: detect.OpEq, Value: v})
		}
	}
	return r
}()

// dialogNote is the label a file dialog's read adds to its decoy's message, never a path.
const dialogNote = " (file dialog: did you just open a file?)"

// managerRule holds on a record of the desktop's file manager, which reads the files of a folder it shows through GIO
// as the portal does (Nautilus read decoys 1 and 2 on 2026-12-04 23:15, gate S2). Like dialogRule it only labels.
var managerRule = func() detect.Rule {
	r := detect.Rule{All: false}
	for _, v := range []string{"/usr/bin/nautilus", "/usr/bin/nautilus (deleted)"} {
		r.Leaves = append(r.Leaves, detect.Leaf{Field: []string{"SYSCALL", "exe"}, Op: detect.OpEq, Value: v})
	}
	return r
}()

// managerNote is the label a file manager's read adds to its decoy's message, never a path.
const managerNote = " (file manager: did you just browse your files?)"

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
	if len(line) > maxDecode {
		s.gap(ctx, gapOverlong)
		return
	}
	ev, err := detect.DecodeRecord(line)
	if err != nil {
		s.gap(ctx, gapDecode)
		return
	}
	// A decoy's inode alerts under any name, the test path's too (a user namespace can bind-mount a decoy there).
	// The test's own record never hits a decoy rule: test_ino is no decoy's, and a read makes no PARENT item.
	seen := s.test != nil && s.test.rule.Holds(ev)
	if seen {
		s.test.seen = true
	}
	// Only the probe runs as the service's uid: its records are proof during a test and never an alert, so one that
	// Laurel delivers after the test's wait is logged and dropped.
	if s.own.Holds(ev) {
		proven := false
		for i := range s.decoys {
			if s.test != nil && s.test.proofs[i].Holds(ev) {
				slog.InfoContext(ctx, "decoy: rule seen", "rule_version", ruleVersion, "decoy", s.decoys[i].number)
				s.test.proven[i], proven = true, true
			}
		}
		if !seen && !proven {
			slog.InfoContext(ctx, "decoy: a record of the service's own uid outside its test", "rule_version", ruleVersion)
		}
		return
	}
	matched, note, who := false, "", reader(ev)
	switch {
	case dialogRule.Holds(ev):
		note = dialogNote
	case managerRule.Holds(ev):
		note = managerNote
	}
	for i := range s.decoys {
		if s.decoys[i].rule.Holds(ev) {
			matched = true
			slog.InfoContext(ctx, "decoy: touched", "rule_version", ruleVersion, "decoy", s.decoys[i].number)
			s.touchedBy(ctx, i, note, who)
		}
	}
	switch {
	case matched || seen:
	case s.testPath.Holds(ev):
		slog.WarnContext(ctx, "decoy: a read of the test decoy outside its test", "rule_version", ruleVersion)
	case s.keyOnly.Holds(ev):
		slog.WarnContext(ctx, "decoy: a record of the decoy rules names no decoy", "rule_version", ruleVersion)
		s.touched(ctx, &s.unmatched, "")
	}
}

// reader is the process of a record: its pid, exe and uid, or empty when any is missing, so it never joins a window,
// and Laurel's event id of the process's exec when the record carries it (enrich pid, deploy/laurel/host.toml). Only
// a labelled reader joins, and the portal and the file manager are long-lived; without the event id a new process
// of the same binary, uid and recycled pid inside the 10-minute window would count as the same reader.
func reader(ev map[string]any) string {
	sc, _ := ev["SYSCALL"].(map[string]any)
	var parts []string
	for _, k := range []string{"pid", "exe", "uid"} {
		v := sc[k] // a missing key and JSON null are both nil
		if v == nil || fmt.Sprint(v) == "" {
			return ""
		}
		parts = append(parts, fmt.Sprint(v))
	}
	pid, _ := sc["PID"].(map[string]any)
	if id := pid["EVENT_ID"]; id != nil {
		parts = append(parts, fmt.Sprint(id))
	}
	return strings.Join(parts, "\x00")
}

// touchedBy counts one occurrence of decoy i read by who: within the decoy's own window it is held as before; a
// labelled read (note) by the process of the open reader window joins that window's decoy; any other read sends at
// once (touched).
func (s *service) touchedBy(ctx context.Context, i int, note, who string) {
	d, now, w := &s.decoys[i], s.c.Now(), s.window
	// Only a labelled reader with a full identity opens the window (below), and its key holds the exe the label is
	// for, so the same key is a labelled read again; the zero window has expired.
	if w.reader == who && now.Sub(w.start) < spacing && now.Sub(d.last) >= spacing {
		o := &s.decoys[w.decoy]
		o.suppressed++
		if !slices.Contains(o.also, d.number) {
			o.also = append(o.also, d.number)
		}
		return
	}
	before := d.last
	s.touched(ctx, d, note)
	// Only a message that went out opens a reader window: after a failed send the next read of another decoy must
	// still send at once (critic F1 on #358).
	if d.last != before && d.suppressed == 0 && who != "" && note != "" {
		s.window = readerWindow{reader: who, decoy: i, start: d.last}
	}
}

// touched counts one occurrence of d: its message goes out at once, or within its window counted for the window's end.
// note labels a message that reports this occurrence alone; a count of held reads may mix readers, so it has none.
func (s *service) touched(ctx context.Context, d *watched, note string) {
	now := s.c.Now()
	if now.Sub(d.last) < spacing {
		d.suppressed++
		return
	}
	n := d.suppressed // a window that ended before a tick sent it
	if n > 0 {
		n, note = n+1, ""
	}
	s.notify(ctx, d, now, n, note)
}

// notify sends d's message, with n reads since its last one when n is not 0 or else note, and opens its window.
func (s *service) notify(ctx context.Context, d *watched, now time.Time, n int, note string) {
	text := "shadow: " + d.label + note
	switch n {
	case 0:
	case 1:
		text += " 1 more time"
	default:
		text += fmt.Sprintf(" %d more times", n)
	}
	if len(d.also) > 0 { // only a held count has joined decoys
		text += alsoText(d.also)
	}
	d.last, d.suppressed = now, 0
	if !s.send(ctx, text) {
		d.suppressed = max(n, 1) // sent again at the window's end, by flush
		return
	}
	d.also = nil
}

// alsoText names the other decoys a window's reader read, by number: ", also decoy 2" or ", also decoys 2, 3".
func alsoText(numbers []int) string {
	s := make([]string, len(numbers))
	for i, n := range numbers {
		s[i] = strconv.Itoa(n)
	}
	if len(s) == 1 {
		return ", also decoy " + s[0]
	}
	return ", also decoys " + strings.Join(s, ", ")
}

// flush sends the reads held back in each window that has ended.
func (s *service) flush(ctx context.Context, now time.Time) {
	ended := func(d *watched) {
		if d.suppressed > 0 && now.Sub(d.last) >= spacing {
			s.notify(ctx, d, now, d.suppressed, "")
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

// keep writes the cursor at fl's place with what the lines before it still owe the phone: reads held back in a
// window or not sent, and a failed send. Lines handed on after the last write are read again by the next start. A
// failed write is logged; the next start then resumes from the last one written.
func (s *service) keep(ctx context.Context, fl *follower, c *cursor) {
	if s.c.Cursor == "" {
		return
	}
	if fl != nil {
		c.Ino, c.Offset = fl.committed()
	}
	c.Held, c.Also, c.Failed = nil, nil, s.failed
	for _, d := range s.watchedAll() { // labels are unique; at most the decoys, the unmatched record and the gap causes
		if d.suppressed > 0 {
			if c.Held == nil {
				c.Held = map[string]int{}
			}
			c.Held[d.label] = d.suppressed
			if len(d.also) > 0 {
				if c.Also == nil {
					c.Also = map[string][]int{}
				}
				c.Also[d.label] = slices.Clone(d.also)
			}
		}
	}
	s.saved = s.c.Now()
	if err := c.save(s.c.Cursor); err != nil {
		slog.WarnContext(ctx, "decoy: cursor not written", "rule_version", ruleVersion, "err", err)
	}
}

// watchedAll is every message's state: the decoys, the unmatched record and the gaps seen.
func (s *service) watchedAll() []*watched {
	var all []*watched
	for i := range s.decoys {
		all = append(all, &s.decoys[i])
	}
	all = append(all, &s.unmatched)
	for i := range s.gapWins {
		all = append(all, &s.gapWins[i])
	}
	return all
}

// owe takes what the last run still owed the phone: its held reads go out right after "started", and a failed send
// stays failed for the next test. A label this run does not know (the state changed) is kept as its own
// message.
func (s *service) owe(c *cursor) {
	s.failed = c.Failed // a fresh service has sent nothing yet
	for _, label := range slices.Sorted(maps.Keys(c.Held)) {
		all := s.watchedAll()
		if i := slices.IndexFunc(all, func(w *watched) bool { return w.label == label }); i >= 0 {
			all[i].suppressed, all[i].also = c.Held[label], c.Also[label]
			continue
		}
		s.gapWins = append(s.gapWins, watched{label: label, suppressed: c.Held[label]})
	}
}

// gap fails the next test and is sent at once: a restart is read back from the cursor (ADR 0087 point 4).
func (s *service) gap(ctx context.Context, cause string) {
	if !slices.Contains(s.gaps, cause) { // logged once until the next test: an unreadable file is a gap every poll
		slog.WarnContext(ctx, "decoy: gap in laurel's file", "rule_version", ruleVersion, "cause", cause)
		s.gaps = append(s.gaps, cause)
	}
	label := "gap in laurel's file " + cause
	i := slices.IndexFunc(s.gapWins, func(w watched) bool { return w.label == label })
	if i < 0 {
		s.gapWins = append(s.gapWins, watched{label: label})
		i = len(s.gapWins) - 1
	}
	s.touched(ctx, &s.gapWins[i], "")
}

// tick sends what ended windows held back, then ends a running test once its record came or its wait passed, or starts the next one at its time.
func (s *service) tick(ctx context.Context) {
	now := s.c.Now()
	if now.Sub(s.lastByte) >= s.c.Silence { // monotonic in production: a suspend is no silence
		s.lastByte = now
		s.gap(ctx, gapSilent)
	}
	s.flush(ctx, now)
	if s.test != nil {
		if s.test.seen && !slices.Contains(s.test.proven, false) || now.Sub(s.test.start) >= testWait {
			s.finish(ctx)
		}
		return
	}
	switch wall := now.UTC(); { // UTC drops the monotonic reading: the schedule is on the wall clock
	case s.next.Sub(wall) > day: // the wall clock went back: follow it, not wait for the old date
		s.next = nextTest(now)
	case !wall.Before(s.next):
		s.next = nextTest(now)
		s.start(ctx, now)
	}
}

// nextTest is the first testHour:00 UTC strictly after t, on the wall clock.
func nextTest(t time.Time) time.Time {
	t = t.UTC()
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
	t := &pending{nonce: nonce, rule: testRule(s.c.State.TestPath, s.c.State.TestIno, nonce), start: now,
		proven: make([]bool, len(s.decoys))}
	// Only a process of the service's uid with this nonce in its title makes the proof: the probe's child, whose open
	// the decoy's mode refuses. An open that succeeded proves the rule but not the decoy.
	for _, d := range s.decoys {
		r := d.rule
		r.Leaves = append(slices.Clone(r.Leaves), detect.Leaf{Field: []string{"PROCTITLE", "ARGV"}, Op: detect.OpContains, Value: nonce},
			uidLeaf(s.c.UID), detect.Leaf{Field: []string{"SYSCALL", "success"}, Op: detect.OpEq, Value: "no"})
		t.proofs = append(t.proofs, r)
	}
	s.test = t
	slog.InfoContext(ctx, "decoy: test started", "rule_version", ruleVersion, "nonce", t.nonce)
	for _, d := range s.c.State.Decoys {
		if why := changed(d); why != "" {
			slog.WarnContext(ctx, "decoy: "+why, "rule_version", ruleVersion, "decoy", d.Number)
			t.causes = append(t.causes, fmt.Sprintf("decoy %d %s", d.Number, why))
		}
	}
	// The test directory lies on another subvolume, where its inode could equal a decoy's; the installer keeps them
	// apart, and a collision fails the test.
	if dir, err := os.Lstat(filepath.Dir(s.c.State.TestPath)); err == nil && slices.ContainsFunc(s.c.State.Decoys,
		func(d Decoy) bool { return d.Ino == inode(dir) }) {
		slog.WarnContext(ctx, "decoy: test directory collides", "rule_version", ruleVersion)
		t.causes = append(t.causes, "test directory collides")
	}
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	readable, err := s.c.Exec(pctx, s.c.Bin, t.nonce)
	if err != nil {
		slog.WarnContext(ctx, "decoy: probe failed", "rule_version", ruleVersion, "nonce", t.nonce, "err", err)
		t.causes = append(t.causes, "probe failed")
	}
	for _, n := range readable {
		slog.WarnContext(ctx, "decoy: readable by the service", "rule_version", ruleVersion, "decoy", n)
		t.causes = append(t.causes, fmt.Sprintf("decoy %d readable", n))
	}
}

// changed is why the decoy is no longer the regular file of the same device, inode, owner and ctime, or "". Both
// devices come from stat, so a btrfs subvolume's device compares with itself. The ctime catches a change made while no
// rule was loaded, between the install and the reboot. EACCES is the home's traverse ACL gone (ADR 0085), not a
// changed decoy.
func changed(d Decoy) string {
	fi, err := os.Lstat(d.Path)
	switch {
	case errors.Is(err, syscall.EACCES):
		return "unreachable (acl)"
	case err != nil:
		return "changed"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || !ok || st.Dev != d.Dev || st.Ino != d.Ino || st.Uid != d.UID ||
		st.Ctim.Sec != d.CtimeSec || st.Ctim.Nsec != d.CtimeNsec {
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
	for i, ok := range t.proven {
		if !ok {
			causes = append(causes, fmt.Sprintf("decoy %d rule not seen", s.decoys[i].number))
		}
	}
	for _, g := range s.gaps {
		causes = append(causes, "gap: "+g)
	}
	if s.failed {
		causes = append(causes, "unsent message")
	}
	s.gaps = nil
	// Nothing before the start was read: the first test after it says so.
	suffix := ""
	if s.restarted {
		suffix, s.restarted = " (restarted)", false
	}
	if len(causes) == 0 {
		slog.InfoContext(ctx, "decoy: test passed", "rule_version", ruleVersion, "nonce", t.nonce, "restarted", suffix != "")
		s.failed = !s.post(ctx, "shadow: test passed "+t.nonce+suffix)
		return
	}
	cause := strings.Join(causes, ", ")
	slog.WarnContext(ctx, "decoy: test failed", "rule_version", ruleVersion, "nonce", t.nonce, "cause", cause, "restarted", suffix != "")
	s.failed = !s.post(ctx, "shadow: test failed "+t.nonce+" "+cause+suffix)
}

// send sends text; a failure fails the next test, whose own accepted message alone clears it.
func (s *service) send(ctx context.Context, text string) bool {
	ok := s.post(ctx, text)
	s.failed = s.failed || !ok
	return ok
}

// post sends text and reports whether ntfy took it.
func (s *service) post(ctx context.Context, text string) bool {
	if err := s.c.Send.Send(ctx, text); err != nil {
		slog.ErrorContext(ctx, "decoy: message not sent", "rule_version", ruleVersion, "text", text, "err", err)
		return false
	}
	slog.InfoContext(ctx, "decoy: message sent", "rule_version", ruleVersion, "text", text)
	return true
}

// heard resets the silence: Laurel's file gave a byte.
func (s *service) heard() { s.lastByte = s.c.Now() }
