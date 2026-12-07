package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Balistid/balistid-blue/internal/detect"
)

// auditKey is the key of the decoy audit rules the installer writes (ADR 0085 point 1).
const auditKey = "balistid-decoy"

// PersistPrefix begins the keys of the persistence rules the installer writes beside the decoys' (ADR 0097), one key
// per technique after it. It begins with auditKey, so the follower's marker passes these lines and their gaps too.
const PersistPrefix = auditKey + "-persist-"

// NetKey is the key of the user's connects (ADR 0098). It begins with auditKey for the follower's marker; its records
// raise nothing of their own and only name where an alarm's process connected within Config.NetWait.
const NetKey = auditKey + "-net"

// NetWait is how long an alarm waits for its process's connects; maxNets is how many it names.
const (
	NetWait = 10 * time.Second
	maxNets = 3
	// maxWaiting bounds the alarms waiting at once; one more goes out at once, naming no connect.
	maxWaiting = 16
	// netSlack is how far past an alarm's wait, by event time, a record must be before the wait's connects count as
	// read: Laurel may write a slightly earlier event after a later one.
	netSlack = 1.0
)

// PersistTechniques are the keys' suffixes, in the order the installer writes them.
var PersistTechniques = []string{"rc", "unit", "autostart", "authorized-keys", "key-read"}

const (
	persistLabel = "persistence "
	// maxShown caps a program path in a message: the record carries what the process chose.
	maxShown = 80
)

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
	// NetWait is how long a decoy's or a key read's message waits for the connects of its process and that process's
	// children, which it then names; 0 sends at once and names none.
	NetWait time.Duration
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
	unsent     string // the note of a message ntfy did not accept, which its retry carries
}

// netWait is an alarm's message held for Config.NetWait: the connects of pid and its children since the alarm's own
// record, at most maxNets named and the rest counted.
type netWait struct {
	d         *watched
	note, pid string
	at        float64 // the alarm record's event time
	due       time.Time
	dests     []string
	more      int
}

type pending struct {
	nonce  string
	rule   detect.Rule
	start  time.Time
	causes []string
	seen   bool
	proofs []detect.Rule // per decoy: the probe's own attempt to open it, which proves its rule is loaded
	proven []bool
	// persist: per persistence target present at the start, the probe's failed attempt that proves its rule attached
	persist []persistProof
}

type persistProof struct {
	label  string
	rule   detect.Rule
	proven bool
}

type service struct {
	c         Config
	decoys    []watched
	unmatched watched
	gapWins   []watched        // one per cause seen, of the four a gap has
	persist   []watched        // one per technique, unknown included: no label carries what a writer chose (T20)
	removed   []watched        // one per technique, for a removal of its rule
	sizes     map[string]int64 // per target: its size when the service last saw it, the explanation's base
	home      string           // where the decoys lie, shown as ~
	waiting   []netWait        // alarms whose message waits for their process's connects
	lastEvent float64          // the event time of the last record of the decoy rules read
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
	for _, d := range c.State.Decoys {
		s.home = filepath.Dir(d.Path) // the installer puts every decoy in the home
	}
	for _, t := range append(slices.Clone(PersistTechniques), "unknown") {
		s.persist = append(s.persist, watched{label: persistLabel + t})
		s.removed = append(s.removed, watched{label: persistLabel + "rule removed " + t})
	}
	s.sizes = map[string]int64{}
	for _, t := range c.State.Persist {
		if fi, err := os.Lstat(t.Path); err == nil {
			s.sizes[t.Path] = fi.Size()
		}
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
	s.deliver(ctx, s.c.Now(), false) // each line: a flood must not hold an alarm past its last chance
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
	s.lastEvent = eventTime(ev) // this line's, not the largest seen: a clock set back must not end every wait
	s.deliver(ctx, s.c.Now(), false)
	if netKeyRule.Holds(ev) { // a line inside one alarm's wait cannot also be past it, so the order does not matter
		s.connected(ev)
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
	if _, ok := persistKey(ev); ok && (detect.Rule{Leaves: []detect.Leaf{uidLeaf(s.c.UID)}}).Holds(ev) {
		s.persistProof(ctx, ev)
		return
	}
	if removed := removedRules(ev); removed != nil {
		for _, technique := range removed {
			slog.WarnContext(ctx, "decoy: persistence rule removed", "rule_version", ruleVersion, "technique", technique)
			s.touched(ctx, techniqueWindow(s.removed, technique), "")
		}
		return
	}
	if technique, ok := persistKey(ev); ok {
		s.persisted(ctx, ev, technique)
		return
	}
	matched, note := false, ""
	if dialogRule.Holds(ev) {
		note = dialogNote
	}
	for i := range s.decoys {
		if s.decoys[i].rule.Holds(ev) {
			matched = true
			slog.InfoContext(ctx, "decoy: touched", "rule_version", ruleVersion, "decoy", s.decoys[i].number)
			s.alarm(ctx, &s.decoys[i], note, ev)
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

// persistKey is the technique of a persistence rule's record.
func persistKey(ev map[string]any) (string, bool) {
	sc, _ := ev["SYSCALL"].(map[string]any)
	key, _ := sc["key"].(string)
	return techniqueOf(key)
}

// removedRules are the techniques of the persistence rules the kernel removed in one record: a move of a watched
// path's parent drops its path= rules even under -e 2 and leaves only this record. Laurel writes CONFIG_CHANGE as a
// list, and the kernel's text of this one lacks the space before op=, so op arrives inside ses. Adds at boot and watch
// updates are no alarm.
func removedRules(ev map[string]any) []string {
	items, _ := ev["CONFIG_CHANGE"].([]any)
	var techniques []string
	for _, it := range items {
		cc, _ := it.(map[string]any)
		op, _ := cc["op"].(string)
		if ses, ok := cc["ses"].(string); ok && op == "" {
			_, op, _ = strings.Cut(ses, "op=")
		}
		key, _ := cc["key"].(string)
		if t, ok := techniqueOf(key); ok && op == "remove_rule" && !slices.Contains(techniques, t) {
			techniques = append(techniques, t) // a moved ancestor removes a technique's rules in one record: one count
		}
	}
	return techniques
}

// techniqueOf is the technique a persistence key names. Laurel joins a second key after the first with \x01.
func techniqueOf(key string) (string, bool) {
	for k := range strings.SplitSeq(key, "\x01") {
		if t, ok := strings.CutPrefix(k, PersistPrefix); ok {
			if !slices.Contains(PersistTechniques, t) {
				t = "unknown"
			}
			return t, true
		}
	}
	return "", false
}

// persistProof takes a persistence record of the service's own uid: the probe's proof during a test, never an alert.
func (s *service) persistProof(ctx context.Context, ev map[string]any) {
	if s.test != nil {
		for i := range s.test.persist {
			if p := &s.test.persist[i]; p.rule.Holds(ev) {
				p.proven = true
				slog.InfoContext(ctx, "decoy: persistence rule seen", "rule_version", ruleVersion, "target", p.label)
				return
			}
		}
	}
	slog.InfoContext(ctx, "decoy: a persistence record of the service's own uid outside its proofs", "rule_version", ruleVersion)
}

// persisted counts a persistence record in its technique's window. Nothing passes by exe: a user's own edit alarms
// like a planted one and is told apart only by the program and its parent the window's first message names, since a
// process can choose both (dialogRule); a second program inside the window is counted, not named.
func (s *service) persisted(ctx context.Context, ev map[string]any, technique string) {
	sc, _ := ev["SYSCALL"].(map[string]any)
	exe, _ := sc["exe"].(string)
	parent := "?"
	if by, ok := sc["SPAWNED_BY"].(map[string]any); ok {
		if p, ok := by["exe"].(string); ok {
			parent = shown(p)
		}
	}
	slog.InfoContext(ctx, "decoy: persistence", "rule_version", ruleVersion, "technique", technique, "exe", shown(exe), "parent", parent)
	w, note := techniqueWindow(s.persist, technique), ""
	if s.c.Now().Sub(w.last) >= spacing && w.suppressed == 0 { // only a named message moves explain's size baseline
		note = " by " + shown(exe) + " (from " + parent + ")" + s.explain(ev, technique)
	}
	if technique == "key-read" {
		s.alarm(ctx, w, note, ev)
		return
	}
	s.touched(ctx, w, note)
}

// checks is the command per technique that shows a hit on the host; a key read has none to show.
// A tree's command names the tree, never the file in it: a file's name is the writer's and would be shell syntax.
var checks = map[string]string{"rc": "tail -n 5 ", "unit": "ls -la ", "autostart": "ls -la ", "authorized-keys": "ssh-keygen -lf "}

// explain is a persistence record's evidence for the phone, never content (the channel is a third party's server and
// startup files hold tokens): the watched file the record names, its size change since the service last saw it, and a
// command that shows it on the host. "" when the record names none of the targets.
func (s *service) explain(ev map[string]any, technique string) string {
	cwdv, _ := ev["CWD"].(map[string]any)
	cwd, _ := cwdv["cwd"].(string)
	items, _ := ev["PATH"].([]any)
	for _, it := range items {
		item, _ := it.(map[string]any)
		name, _ := item["name"].(string)
		if nametype, _ := item["nametype"].(string); name == "" || nametype == "PARENT" { // the directory, not the file
			continue
		}
		if !filepath.IsAbs(name) {
			name = filepath.Join(cwd, name)
		}
		name = filepath.Clean(name)
		for _, t := range s.c.State.Persist {
			if t.Technique == technique && (name == t.Path || t.Kind == "dir" && strings.HasPrefix(name, t.Path+"/")) {
				return " " + shown(s.tilde(name)) + s.sizeChange(name, t.Kind) + s.check(technique, t.Path)
			}
		}
	}
	return ""
}

// sizeChange is the file's size against the last one seen for a "path" target, or its size for a file in a tree.
func (s *service) sizeChange(name, kind string) string {
	fi, err := os.Lstat(name) //nolint:gosec,nolintlint // a stat of the record's cleaned name inside a target; G703 comes and goes
	if err != nil || !fi.Mode().IsRegular() || kind == "open" {
		return ""
	}
	if kind != "path" {
		return fmt.Sprintf(" %d B", fi.Size())
	}
	prev, seen := s.sizes[name]
	s.sizes[name] = fi.Size() // a path target's name is the target's: the map stays within the targets
	if !seen {
		return fmt.Sprintf(" %d B", fi.Size())
	}
	return fmt.Sprintf(" %+d B", fi.Size()-prev)
}

func (s *service) check(technique, name string) string {
	if c, ok := checks[technique]; ok {
		return "; check: " + c + shown(s.tilde(name))
	}
	return ""
}

// tilde is name with the home, where the decoys lie, as ~.
func (s *service) tilde(name string) string {
	if rest, ok := strings.CutPrefix(name, s.home+"/"); ok && s.home != "" {
		return "~/" + rest
	}
	return name
}

// techniqueWindow is a technique's window: newService makes one per technique in PersistTechniques' order, then the
// unknown technique's last.
func techniqueWindow(ws []watched, technique string) *watched {
	i := slices.Index(PersistTechniques, technique)
	if i < 0 {
		i = len(ws) - 1
	}
	return &ws[i]
}

// shown is a path as a message may carry it: printable ASCII but what JSON escapes and ':', so no text a writer chose
// reads as a message's "shadow:" or "check:", at most maxShown bytes, "?" when empty.
func shown(p string) string {
	b := []byte(p)
	for i, c := range b {
		if c < ' ' || c > '~' || strings.IndexByte(`"\<>&:`, c) >= 0 {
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

// touched counts one occurrence of d: its message goes out at once, or within its window counted for the window's end.
// note labels a message that reports this occurrence alone; a count of held reads may mix readers, so it has none.
func (s *service) touched(ctx context.Context, d *watched, note string) {
	now := s.c.Now()
	if now.Sub(d.last) < spacing {
		d.suppressed++
		return
	}
	n := d.suppressed // a window that ended before a tick sent it
	switch {
	case d.unsent != "": // the unsent message is named, the rest counted
		note = d.unsent
	case n > 0:
		n, note = n+1, ""
	}
	s.notify(ctx, d, now, n, note)
}

// notify sends d's message, note and then n more reads when n is not 0, and opens its window.
func (s *service) notify(ctx context.Context, d *watched, now time.Time, n int, note string) {
	text := "shadow: " + d.label + note
	switch n {
	case 0:
	case 1:
		text += " 1 more time"
	default:
		text += fmt.Sprintf(" %d more times", n)
	}
	d.last, d.suppressed, d.unsent = now, 0, ""
	if !s.send(ctx, text) { // sent again at the window's end, by flush
		d.suppressed = max(n, 1)
		if note != "" {
			d.suppressed, d.unsent = n+1, note
		}
	}
}

// flush sends the reads held back in each window that has ended.
func (s *service) flush(ctx context.Context, now time.Time) {
	ended := func(d *watched) {
		switch {
		case d.suppressed == 0 || now.Sub(d.last) < spacing:
		case d.unsent != "":
			s.notify(ctx, d, now, d.suppressed-1, d.unsent)
		default:
			s.notify(ctx, d, now, d.suppressed, "")
		}
	}
	for _, d := range s.watchedAll() {
		ended(d)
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
	c.Held, c.Failed = nil, s.failed
	owed := map[*watched]int{} // a waiting alarm is owed too: after a restart it goes out counted, without its connects
	for _, w := range s.waiting {
		owed[w.d]++
	}
	for _, d := range s.watchedAll() { // unique labels: the decoys, the unmatched record, gap causes, persistence windows
		if n := d.suppressed + owed[d]; n > 0 {
			if c.Held == nil {
				c.Held = map[string]int{}
			}
			c.Held[d.label] = n
		}
	}
	s.saved = s.c.Now()
	if err := c.save(s.c.Cursor); err != nil {
		slog.WarnContext(ctx, "decoy: cursor not written", "rule_version", ruleVersion, "err", err)
	}
}

// watchedAll is every message's state: the decoys, the unmatched record, the gaps and persistence windows seen.
func (s *service) watchedAll() []*watched {
	var all []*watched
	for i := range s.decoys {
		all = append(all, &s.decoys[i])
	}
	all = append(all, &s.unmatched)
	for i := range s.gapWins {
		all = append(all, &s.gapWins[i])
	}
	for i := range s.persist {
		all = append(all, &s.persist[i])
	}
	for i := range s.removed {
		all = append(all, &s.removed[i])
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
			all[i].suppressed = c.Held[label] // labels are unique and a fresh window holds nothing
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
	s.deliver(ctx, now, true) // Run ticks after a poll read the file to its end
	if s.test != nil {
		if s.test.seen && !slices.Contains(s.test.proven, false) && s.test.persistProven() || now.Sub(s.test.start) >= testWait {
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
	var unreachable []string
	t.persist, unreachable = persistProofs(s.c.State.Persist, nonce, s.c.UID)
	t.causes = append(t.causes, unreachable...)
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

// persistProofs are the proofs the probe's attempts on the present targets make: the target's key, the attempt's
// name, the nonce in the title, the service's uid and a refusal. An absent target makes no record, so none is expected.
// An absent target is skipped (its creation is recorded); any other failure to stat it is a cause: the test cannot
// tell its rule is attached (Codex F3 on #361).
func persistProofs(targets []PersistTarget, nonce string, uid int) ([]persistProof, []string) {
	var proofs []persistProof
	var causes []string
	for i, t := range targets {
		_, err := os.Lstat(t.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case errors.Is(err, syscall.EACCES):
			causes = append(causes, fmt.Sprintf("persistence %s %d unreachable (acl)", t.Technique, i+1))
			continue
		case err != nil:
			causes = append(causes, fmt.Sprintf("persistence %s %d unreachable (%s)", t.Technique, i+1, errnoName(err)))
			continue
		}
		name := t.Path
		if t.Kind == "dir" {
			name = PersistProbeName(t.Path, nonce)
		}
		proofs = append(proofs, persistProof{label: fmt.Sprintf("persistence %s %d", t.Technique, i+1), rule: detect.Rule{
			All: true, Leaves: []detect.Leaf{
				{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: PersistPrefix + t.Technique}, nameLeaf(name),
				{Field: []string{"PROCTITLE", "ARGV"}, Op: detect.OpContains, Value: nonce}, uidLeaf(uid),
				{Field: []string{"SYSCALL", "success"}, Op: detect.OpEq, Value: "no"}}}})
	}
	return proofs, causes
}

// errnoName is the errno's name of a stat failure ("ENOTDIR"); Lstat's failures all carry one.
func errnoName(err error) string {
	var errno syscall.Errno
	errors.As(err, &errno)
	return unix.ErrnoName(errno)
}

// persistProven reports whether every persistence proof came.
func (t *pending) persistProven() bool {
	return !slices.ContainsFunc(t.persist, func(p persistProof) bool { return !p.proven })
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
	for _, p := range t.persist {
		if !p.proven {
			causes = append(causes, p.label+" rule not seen")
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

var netKeyRule = detect.Rule{Leaves: []detect.Leaf{{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: NetKey}}}

// saddr is an inet or inet6 destination in Laurel's text of a SOCKADDR; a local socket names nothing.
var saddr = regexp.MustCompile(`saddr_fam=(inet6?) laddr=(\S+) lport=(\d+)`)

// alarm counts one occurrence of d like touched; a message that would go out now waits Config.NetWait for the
// connects of the record's process instead, opening d's window at once.
func (s *service) alarm(ctx context.Context, d *watched, note string, ev map[string]any) {
	pid, at := field(ev, "pid"), eventTime(ev)
	now := s.c.Now()
	if s.c.NetWait <= 0 || pid == "" || at == 0 || now.Sub(d.last) < spacing || d.suppressed > 0 {
		s.touched(ctx, d, note)
		return
	}
	if len(s.waiting) >= maxWaiting {
		s.touched(ctx, d, note+"; connects not watched")
		return
	}
	d.last = now
	s.waiting = append(s.waiting, netWait{d: d, note: note, pid: pid, at: at, due: now.Add(s.c.NetWait)})
}

// connected names a connect's destination in each waiting alarm of its process or that process's parent, made
// within the wait after the alarm's record.
func (s *service) connected(ev map[string]any) {
	pid, ppid, at := field(ev, "pid"), field(ev, "ppid"), eventTime(ev)
	m := saddr.FindStringSubmatch(sockaddrText(ev))
	if m == nil {
		return
	}
	addr, err := netip.ParseAddr(m[2])
	port, perr := strconv.ParseUint(m[3], 10, 16)
	if err != nil || perr != nil {
		return // not an address the kernel wrote: nothing of it reaches the phone
	}
	dest := netip.AddrPortFrom(addr, uint16(port)).String()
	for i := range s.waiting {
		w := &s.waiting[i]
		if (pid != w.pid && ppid != w.pid) || at < w.at || at > w.at+s.c.NetWait.Seconds() || slices.Contains(w.dests, dest) {
			continue
		}
		if len(w.dests) < maxNets {
			w.dests = append(w.dests, dest)
		} else {
			w.more++
		}
	}
}

// deliver sends each waiting alarm whose connects are read: a record of the decoy rules more than netSlack past its
// wait by event time (lastEvent), or the file read to its end once its wait is over (atEnd). One still waiting a
// NetWait after its wait goes out saying so. A send that fails is the window's like any other: flush tries it again.
func (s *service) deliver(ctx context.Context, now time.Time, atEnd bool) {
	kept := s.waiting[:0]
	for _, w := range s.waiting {
		text := w.note
		if len(w.dests) > 0 {
			text += "; then connected to " + strings.Join(w.dests, ", ")
			if w.more > 0 {
				text += fmt.Sprintf(" and %d more", w.more)
			}
		}
		switch {
		case s.lastEvent > w.at+s.c.NetWait.Seconds()+netSlack, atEnd && !now.Before(w.due):
		case !now.Before(w.due.Add(s.c.NetWait)):
			text += "; connects not all read"
		default:
			kept = append(kept, w)
			continue
		}
		if !s.send(ctx, "shadow: "+w.d.label+text) {
			w.d.suppressed++
			w.d.unsent = text
		}
	}
	s.waiting = kept
}

// field is a SYSCALL field as text, "" when absent.
func field(ev map[string]any, name string) string {
	sc, _ := ev["SYSCALL"].(map[string]any)
	if v, ok := sc[name]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

// eventTime is the record's own time from Laurel's ID ("<seconds>:<serial>"), 0 when it has none.
func eventTime(ev map[string]any) float64 {
	id, _ := ev["ID"].(string)
	t, _, _ := strings.Cut(id, ":")
	f, err := json.Number(t).Float64()
	if err != nil {
		return 0
	}
	return f
}

// sockaddrText is Laurel's decoded SOCKADDR text from the list Laurel 0.8.2 writes; any other shape names nothing.
func sockaddrText(ev map[string]any) string {
	l, _ := ev["SOCKADDR"].([]any)
	if len(l) == 0 {
		return ""
	}
	m, _ := l[0].(map[string]any)
	t, _ := m["SADDR"].(string)
	return t
}
