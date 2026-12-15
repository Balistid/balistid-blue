package decoy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"os"
	"path/filepath"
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

// PersistTechniques are the keys' suffixes, in the order the installer writes them.
var PersistTechniques = []string{"rc", "unit", "autostart", "authorized-keys", "key-read"}

const (
	persistLabel = "persistence "
	// maxShown caps a path in the journal: the record carries what the process chose.
	maxShown = 80
)

const (
	// spacing is the least time between two messages for one decoy; the next carries the reads held back.
	spacing = 10 * time.Minute
	// maxNamed is how many program and parent pairs a persistence window names after its first: the writer chooses
	// both, so a flood past it is counted, not sent.
	maxNamed = 3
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
	// Silence is how long Laurel's file may get no byte, on the monotonic clock, before it is a gap: SilenceLimit, or
	// 0 for none over the sensor, which records no exec, so a quiet host is no gap (ADR 0104).
	Silence time.Duration
	// Beat is how often, on the monotonic clock, the daily test's checks run quietly between the daily tests: BeatEvery;
	// zero runs none (ADR 0102).
	Beat time.Duration
	// Jitter is a uniform random duration in [0, max): Jitter in production, so a process of the user's that knows the
	// rules cannot time the checks (defence in depth, ADR 0102); nil keeps the schedule exact, as tests need.
	Jitter func(max time.Duration) time.Duration
	Send   Sender
	// Drain is how long a stop still sends what waits, the loudest first.
	Drain time.Duration
	// Exec runs the probe, RunProbe on the host, and returns the numbers of the decoys its child could open.
	Exec func(ctx context.Context, bin, nonce string) (readable []int, err error)
	// Cursor is the service's own StateDirectory, where it keeps its place in Laurel's file across a restart; ""
	// keeps none, and a start begins at the file's end.
	Cursor string
	// Immutable reports whether a locked file has the immutable attribute: Immutable on the host.
	Immutable func(path string) (bool, error)
	// Locks rereads the state's locked files at each daily test, so a reinstall that left the service running is
	// checked by its own list (Codex on #368, MED); nil keeps the list loaded at the start.
	Locks func() ([]string, error)
}

// watched is what one message names: a decoy, a record of the decoy rules that matches none, or a gap's cause; only
// a decoy has a number.
type watched struct {
	number     int
	label      string
	rule       detect.Rule
	about      said      // what a count of it counts
	last       time.Time // when its window opened, with a named message; zero until its first, which is past any spacing
	owedAt     time.Time // when what it owes was last queued: a count opens no window, so it hides no later occurrence
	renamed    time.Time // when that last named an occurrence: it takes one of the open window's names for spacing
	renamedAs  string    // the program and parent it named
	suppressed int
	unsent     *said    // the occurrence of a message ntfy did not accept, which its retry names
	owedLoud   bool     // the last run could not send an occurrence of it: its count sounds like one
	opened     int      // counts its windows, so a late result finds the window it belongs to gone
	named      []string // a persistence window's program and parent pairs named since it opened; never in a label or the cursor
	tries      int      // the window's messages of another pair since it opened: maxNamed caps them, sent or not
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
	beat    bool // a heartbeat's check: quiet when it passes, and it names only its own causes
}

type persistProof struct {
	label  string
	rule   detect.Rule
	proven bool
}

type service struct {
	c          Config
	decoys     []watched
	unmatched  watched
	gapWins    []*watched // one per cause seen; pointers, since a message under way holds its window
	persist    []watched  // one per technique, unknown included: no label carries what a writer chose (T20)
	keyTools   watched    // reads of the SSH key by SSH's own programs: they use up no name of another program's window
	readerWins []watched  // one per labelled reader and decoy, so no window of one hides another's first read
	removed    []watched  // one per technique, for a removal of its rule
	decoysGone watched    // the kernel removed decoy rules: a moved parent, and every later read unseen till the boot
	home       string     // where the decoys lie, shown as ~
	keyOnly    detect.Rule
	own        detect.Rule   // a record of the decoy rules made by the service's uid
	testPath   detect.Rule   // a record of the test decoy's path
	next       time.Time     // the next test, wall clock
	lastTest   time.Time     // when the last test or check started, monotonic: the next check is beatGap after it
	beatGap    time.Duration // this check's distance from the last start: the beat, or a draw between 2/3 and 4/3 of it
	beatFailed string        // the causes the last check's failure sent or is sending, so the same failure is sent once
	beatMsg    *outgoing     // the check failure message that holds beatFailed
	restarted  bool          // no test finished since the service started
	test       *pending
	gaps       []string // since the last test
	fails      int      // sends that failed since the last test message ntfy accepted
	queue      []*outgoing
	flight     *outgoing  // the one message under way
	sent       chan error // its result
	pumped     time.Time  // when pump last ran
	present    []string   // the persistence targets seen there, by targetID: one gone since fails the daily test
	lastByte   time.Time  // when Laurel's file last gave a byte, or the start
	saved      time.Time  // when the cursor was last written
	gapUnsaved bool       // a gap cause the cursor does not hold yet
	saveFailed bool       // the last cursor save failed: retried once a cursorEvery, not every poll
}

// SilenceLimit is how long a host that records every exec may leave Laurel's file without a byte.
const SilenceLimit = 60 * time.Second

// BeatEvery is the heartbeat: with Jitter a check comes 2/3 to 4/3 of it after the last, so a blind service is found
// within 4/3 of it and the daily test's wait, not within a day (ADR 0102).
const BeatEvery = 15 * time.Minute

// ruleVersion names these rules in every decision's log line (ENGINEERING.md 3).
const ruleVersion = "decoy/2"

// Run opens Laurel's file where its cursor stopped, or at its end, sends "started", then follows the file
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
	if resume == nil { // the first open and each retry read on from where the file stands now
		resume = placeNow(c.Log)
		keep.Ino, keep.Offset = resume.Ino, resume.Offset
	}
	atFirstOpen(false)
	fl, cause, err := openFollowerAt(c.Log, resume)
	atFirstOpen(true)
	if c.Cursor == "" {
		s.say("started, no cursor", startedTitle, startedText, PriorityLow) // a restart of this run will not read back what it missed
	} else {
		s.say("started", startedTitle, startedText, PriorityLow)
	}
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
	if err != nil { // a gap even when the first retry succeeds, and in the first cursor
		s.gap(ctx, gapUnread)
	}
	s.keep(ctx, fl, keep)
	defer func() {
		s.stop(ctx)
		s.keep(ctx, fl, keep)
		if fl != nil {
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
			n, err := fl.poll(ctx, func(l []byte) { s.record(ctx, l); s.between(ctx) }, func(c string) { s.gap(ctx, c) })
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
		if s.gapDue() { // the phone hears of a gap at once, the silence's from tick too: an abrupt stop must not lose it (Codex MED 8)
			s.keep(ctx, fl, keep)
		}
		s.pump(ctx)
		select {
		case <-ctx.Done():
			return nil
		case err := <-s.sent:
			s.landed(ctx, err)
		case <-t.C:
		}
	}
}

func newService(c Config) *service {
	s := &service{c: c, keyOnly: detect.Rule{Leaves: []detect.Leaf{keyLeaf()}},
		own:       detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(), uidLeaf(c.UID)}},
		unmatched: watched{label: "decoy record unmatched", about: said{kind: kindUnmatched}}, sent: make(chan error, 1),
		decoysGone: watched{label: "decoy rule removed", about: said{kind: kindDecoyRemoved}},
		keyTools:   watched{label: persistLabel + "key-read-ssh", about: said{kind: kindKeyRead, tool: true}},
		restarted:  true, lastByte: c.Now(), lastTest: c.Now(),
		testPath: detect.Rule{All: true, Leaves: []detect.Leaf{keyLeaf(), nameLeaf(c.State.TestPath)}}}
	s.next, s.beatGap = nextTest(c.Now()), s.drawBeat()
	for _, d := range c.State.Decoys {
		s.decoys = append(s.decoys, watched{number: d.Number, label: fmt.Sprintf("decoy %d touched", d.Number),
			rule: decoyRule(d.Ino), about: said{kind: kindDecoy, decoys: []int{d.Number}}})
	}
	for _, d := range c.State.Decoys {
		s.home = filepath.Dir(d.Path) // the installer puts every decoy in the home
	}
	for _, t := range append(slices.Clone(PersistTechniques), "unknown") {
		k := kindPersist
		if t == "key-read" {
			k = kindKeyRead
		}
		s.persist = append(s.persist, watched{label: persistLabel + t, about: said{kind: k, technique: t}})
		s.removed = append(s.removed, watched{label: persistLabel + "rule removed " + t, about: said{kind: kindRemoved, technique: t}})
	}
	s.see()
	for i, r := range readers {
		for _, d := range c.State.Decoys {
			s.readerWins = append(s.readerWins, watched{label: fmt.Sprintf("%s decoy %d", r.label, d.Number),
				about: said{kind: kindReader, reader: i, decoys: []int{d.Number}}})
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

// placeholder reports a call that failed with EEXIST: an exclusive create (O_CREAT|O_EXCL), a mkdir or a link
// onto a name that is there changes nothing. Claude Code's sandbox makes its placeholder mount points over the
// shell's startup files that way on every sandboxed command (bwrap, openat a2=0xa01c1, exit -17: Lab's records of
// 2026-12-08), 140 records in 15 minutes whose window then counted the maintainer's own write unnamed. It holds
// for any program, as another sandbox does the same; a write that succeeds and any other refusal (the lock's EPERM)
// still count, and so does another call's EEXIST: a refused setxattr would have changed the file (Codex on #373). The
// daily test's own proofs are matched before it, so a probe that meets a planted name still proves.
func placeholder(ev map[string]any) bool {
	sc, _ := ev["SYSCALL"].(map[string]any)
	if arch, _ := sc["arch"].(string); arch != archX8664 { // other numbers, or none said: no call this knows
		return false
	}
	return existsRule.Holds(ev) && createRule.Holds(ev)
}

const archX8664 = "0xc000003e"

var existsRule = detect.Rule{Leaves: []detect.Leaf{{Field: []string{"SYSCALL", "exit"}, Op: detect.OpEq, Value: json.Number("-17")}}}

// createRule holds on an x86_64 call that makes a name, by the kernel's number: the host's Laurel translates none
// (deploy/laurel/host.toml).
var createRule = func() detect.Rule {
	r := detect.Rule{All: false}
	for _, n := range []int{
		unix.SYS_OPEN, unix.SYS_OPENAT, unix.SYS_OPENAT2, unix.SYS_CREAT, unix.SYS_MKDIR, unix.SYS_MKDIRAT, unix.SYS_MKNOD,
		unix.SYS_MKNODAT, unix.SYS_LINK, unix.SYS_LINKAT, unix.SYS_SYMLINK, unix.SYS_SYMLINKAT,
	} {
		r.Leaves = append(r.Leaves, detect.Leaf{Field: []string{"SYSCALL", "syscall"}, Op: detect.OpEq, Value: json.Number(strconv.Itoa(n))})
	}
	return r
}()

// dialogRule holds on a record of a desktop's file dialog: the portal that lists and reads files for a dialog runs as
// one of these, so a dialog over the home reads the decoys. Its read alarms in the reader's window with a label: any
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

// managerRule holds on a record of the desktop's file manager, which reads the files of a folder it shows through GIO
// as the portal does (Nautilus read decoys 1 and 2 on 2026-12-04 23:15). Like dialogRule it only labels.
var managerRule = func() detect.Rule {
	r := detect.Rule{All: false}
	for _, v := range []string{"/usr/bin/nautilus", "/usr/bin/nautilus (deleted)"} {
		r.Leaves = append(r.Leaves, detect.Leaf{Field: []string{"SYSCALL", "exe"}, Op: detect.OpEq, Value: v})
	}
	return r
}()

// labelled is a reader that gets a label and a question instead of being passed.
type labelled struct {
	rule                       detect.Rule
	label, title, usually, ask string
}

// readers are the labelled readers. One listing a folder touches each decoy in it: each decoy has its own window, so
// a dialog hides neither another decoy's first read nor another program's (Codex on #371, H1), and the walk's messages
// join on the way out. Each still alarms (ADR 0090).
var readers = []labelled{
	{dialogRule, "file dialog read", "A file dialog showed ", "Usually you, picking a file.", "Not you? Check which app opened it."},
	{managerRule, "file manager read", "The file manager showed ", "Usually you, browsing files.", "Not you? Check who uses your desktop."},
}

// sshTools are SSH's own programs at their packaged paths, which read the key in the maintainer's ordinary work: their
// reads sound and do not ring. The path is the kernel's, never the name a process gives itself, and still no proof: a
// bind mount in a user namespace or a library loaded into ssh gets the sound in place of the ring, never silence.
// An agent that still runs after an upgrade replaced its file is one of them too.
var sshTools = []string{"/usr/bin/ssh", "/usr/bin/ssh-add", "/usr/bin/ssh-agent", "/usr/bin/ssh-keygen", "/usr/lib/gcr-ssh-agent"}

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
				slog.Log(ctx, s.test.level(), "decoy: rule seen", "rule_version", ruleVersion, "decoy", s.decoys[i].number)
				s.test.proven[i], proven = true, true
			}
		}
		switch {
		case seen || proven:
		case s.test != nil: // the check's own identity look at each decoy (changed, an O_PATH open) hits its rule too
			slog.DebugContext(ctx, "decoy: a record of the service's own check", "rule_version", ruleVersion)
		default:
			slog.InfoContext(ctx, "decoy: a record of the service's own uid outside its test", "rule_version", ruleVersion)
		}
		return
	}
	if _, ok := persistKey(ev); ok && (detect.Rule{Leaves: []detect.Leaf{uidLeaf(s.c.UID)}}).Holds(ev) {
		s.persistProof(ctx, ev)
		return
	}
	if decoyRuleRemoved(ev) { // a moved parent drops a decoy's rules even under -e 2; this record is all it leaves
		slog.WarnContext(ctx, "decoy: decoy rule removed", "rule_version", ruleVersion)
		s.touched(&s.decoysGone, s.decoysGone.about)
		return
	}
	if removed := removedRules(ev); removed != nil {
		for _, technique := range removed {
			slog.WarnContext(ctx, "decoy: persistence rule removed", "rule_version", ruleVersion, "technique", technique)
			w := techniqueWindow(s.removed, technique)
			s.touched(w, w.about)
		}
		return
	}
	if technique, ok := persistKey(ev); ok {
		if placeholder(ev) {
			slog.InfoContext(ctx, "decoy: a create that found the file, not counted", "rule_version", ruleVersion, "technique", technique,
				"exe", shown(saidBy(ev).exe))
			return
		}
		s.persisted(ctx, ev, technique)
		return
	}
	matched, by := false, saidBy(ev)
	reader := slices.IndexFunc(readers, func(r labelled) bool { return r.rule.Holds(ev) })
	for i := range s.decoys {
		if s.decoys[i].rule.Holds(ev) {
			matched = true
			w, class := &s.decoys[i], "other"
			if reader >= 0 {
				w, class = &s.readerWins[reader*len(s.decoys)+i], readers[reader].label
			}
			a := w.about
			a.exe, a.comm, a.parent, a.refused, a.process = by.exe, by.comm, by.parent, by.refused, by.process
			counted := !s.touched(w, a)
			slog.InfoContext(ctx, "decoy: touched", "rule_version", ruleVersion, "decoy", s.decoys[i].number, "reader", class,
				"counted", counted, "exe", shown(by.exe), "comm", shown(by.comm), "parent", shown(by.parent), "refused", by.refused, "ids", recordIDs(ev))
		}
	}
	switch {
	case matched || seen:
	case s.testPath.Holds(ev):
		slog.WarnContext(ctx, "decoy: a read of the test decoy outside its test", "rule_version", ruleVersion)
	case s.keyOnly.Holds(ev):
		slog.WarnContext(ctx, "decoy: a record of the decoy rules names no decoy", "rule_version", ruleVersion)
		by.kind = kindUnmatched
		s.touched(&s.unmatched, by)
	}
}

// saidBy is who made a record: the fields of a message that a process chose.
func saidBy(ev map[string]any) said {
	sc, _ := ev["SYSCALL"].(map[string]any)
	var a said
	a.exe, _ = sc["exe"].(string)
	a.comm, _ = sc["comm"].(string)
	if by, ok := sc["SPAWNED_BY"].(map[string]any); ok {
		a.parent, _ = by["exe"].(string)
	}
	a.refused = sc["success"] == "no"
	a.process = recordIDs(ev)["pid"]
	return a
}

// recordIDs are a record's process and user numbers, for the journal only.
func recordIDs(ev map[string]any) map[string]string {
	sc, _ := ev["SYSCALL"].(map[string]any)
	ids := map[string]string{}
	for _, k := range []string{"pid", "ppid", "uid", "auid"} {
		if n, ok := sc[k].(json.Number); ok {
			ids[k] = n.String()
		}
	}
	return ids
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

// decoyRuleRemoved is whether one record says the kernel removed a rule of the decoys' own key: a decoy's parent
// moved or deleted. Moved back before the next check, the decoy passes it with no rule until the boot (14.12.2026).
func decoyRuleRemoved(ev map[string]any) bool {
	items, _ := ev["CONFIG_CHANGE"].([]any)
	for _, it := range items {
		cc, _ := it.(map[string]any)
		op, _ := cc["op"].(string)
		if ses, ok := cc["ses"].(string); ok && op == "" {
			_, op, _ = strings.Cut(ses, "op=")
		}
		key, _ := cc["key"].(string)
		if op == "remove_rule" && slices.Contains(strings.Split(key, "\x01"), auditKey) {
			return true
		}
	}
	return false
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
				slog.Log(ctx, s.test.level(), "decoy: persistence rule seen", "rule_version", ruleVersion, "target", p.label)
				return
			}
		}
	}
	slog.InfoContext(ctx, "decoy: a persistence record of the service's own uid outside its proofs", "rule_version", ruleVersion)
}

// persisted counts a persistence record in its technique's window. Nothing passes by exe: a user's own edit alarms
// like a planted one and is told apart only by the program and its parent the window's first message names, since a
// process can choose both (dialogRule). A program and parent the open window has not named get their own message, up
// to maxNamed; the window and its count go on.
func (s *service) persisted(ctx context.Context, ev map[string]any, technique string) {
	w, a := techniqueWindow(s.persist, technique), saidBy(ev)
	if technique == "key-read" && slices.Contains(sshTools, strings.TrimSuffix(a.exe, deleted)) {
		w = &s.keyTools
	}
	by := a
	a = w.about
	a.exe, a.comm, a.parent, a.refused, a.file = by.exe, by.comm, by.parent, by.refused, s.target(ev, technique)
	pair, counted, tries := a.pair(), false, w.tries
	told := slices.Contains(w.named, pair)
	if s.c.Now().Sub(w.renamed) < spacing {
		tries++
		told = told || pair == w.renamedAs
	}
	switch {
	case s.c.Now().Sub(w.last) >= spacing:
		s.touched(w, a) // it opens the window and names a in it
	case told || tries >= maxNamed:
		w.suppressed++
		counted = true
	default:
		w.tries++
		w.named = append(w.named, pair)
		s.enqueue(&outgoing{about: a, prio: a.priority(), owes: []owed{{w.label, 1}},
			done: []func(bool){w.owedBy(1, &a, true)}})
	}
	slog.InfoContext(ctx, "decoy: persistence", "rule_version", ruleVersion, "technique", technique, "counted", counted,
		"exe", shown(a.exe), "parent", shown(a.parent))
}

// owedBy is what d owes when a message of its window now open is not sent: n occurrences, and the first of them that
// is named, a, by name at the window's end, as loud as it would have been. A later one is counted behind it. With
// again, or behind another, a's program, and no other, may be named by its next write too, within maxNamed.
func (d *watched) owedBy(n int, a *said, again bool) func(ok bool) {
	window := d.opened
	return func(ok bool) {
		if ok {
			return
		}
		if a != nil && d.opened == window && (again || d.unsent != nil) {
			d.named = slices.DeleteFunc(d.named, func(pair string) bool { return pair == a.pair() })
		}
		d.owe(n, a)
	}
}

// owe adds n occurrences to what d owes, the first of them that is named, a, by name.
func (d *watched) owe(n int, a *said) {
	d.suppressed += n
	if d.unsent == nil {
		d.unsent = a
	}
}

// target is the watched file a persistence record names, as a message shows it, or "" when it names none. Never its
// content: the channel is a third party's server and startup files hold tokens.
func (s *service) target(ev map[string]any, technique string) string {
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
				return s.tilde(name)
			}
		}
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

// targetID names a persistence target in the cursor without its path.
func targetID(t PersistTarget) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(t.Technique+"\x00"+t.Path)))[:12]
}

// see remembers the persistence targets that are there now.
func (s *service) see() {
	for _, t := range s.c.State.Persist {
		if _, err := os.Lstat(t.Path); err == nil && !slices.Contains(s.present, targetID(t)) {
			s.present = append(s.present, targetID(t))
		}
	}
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
// reads as a message's line ("test passed", "shadow:") or its "check:", at most maxShown bytes, "?" when empty.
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

// touched takes one occurrence a of d: its message goes to the queue, or within d's window it is counted for the
// window's end. It reports whether a has a message of its own.
func (s *service) touched(d *watched, a said) bool {
	now := s.c.Now()
	if now.Sub(d.last) < spacing {
		d.suppressed++
		return false
	}
	s.held(d, now) // what its ended window owes first, when no tick has sent it
	d.last, d.named, d.tries = now, []string{a.pair()}, 0
	d.opened++
	s.enqueue(&outgoing{about: a, prio: a.priority(), owes: []owed{{d.label, 1}}, done: []func(bool){d.owedBy(1, &a, false)}})
	return true
}

// held queues what d's ended window still owes, its unsent occurrence with the ones after it, or their count. It opens
// no window: the next occurrence has a message of its own (Codex on #379, H2). One not sent is owed again and tried
// after another spacing.
func (s *service) held(d *watched, now time.Time) {
	if d.suppressed == 0 || now.Sub(d.last) < spacing || now.Sub(d.owedAt) < spacing {
		return
	}
	all, a := d.suppressed, d.unsent
	m := &outgoing{about: d.about, n: all, count: a == nil, recent: now.Sub(d.last) < 2*spacing, unsent: d.owedLoud,
		owes: []owed{{d.label, all}}}
	if a != nil {
		m.about, m.n, d.renamed, d.renamedAs = *a, all-1, now, a.pair()
	}
	m.prio = m.about.priority()
	if m.count && !m.unsent { // each was told once already; a count of ones never told sounds as they would have
		m.prio = PriorityLow
	}
	d.owedAt, d.suppressed, d.unsent, d.owedLoud = now, 0, nil, false
	m.done = []func(bool){func(ok bool) { // its window ended, so no name of it is freed
		if ok {
			return
		}
		d.owe(all, a)
		if m.unsent {
			d.owedLoud = true
		}
	}}
	s.enqueue(m)
}

// flush sends the reads held back in each window that has ended.
func (s *service) flush(now time.Time) {
	for _, d := range s.watchedAll() {
		s.held(d, now)
	}
}

// keep writes the cursor at fl's place with what the lines before it still owe the phone: reads held back in a
// window, messages waiting or not sent, and a failed send. Lines handed on after the last write are read again by the next start. A
// failed write is logged; the next start then resumes from the last one written.
func (s *service) keep(ctx context.Context, fl *follower, c *cursor) {
	if s.c.Cursor == "" {
		return
	}
	if fl != nil {
		c.Ino, c.Offset = fl.committed()
	}
	s.see()
	c.Present = s.present
	c.Held, c.Unsent, c.Gaps, c.Failed = nil, nil, s.gaps, s.fails > 0
	owe := func(label string, n int, loud bool) {
		if c.Held == nil {
			c.Held = map[string]int{}
		}
		c.Held[label] += n
		if loud && !slices.Contains(c.Unsent, label) {
			c.Unsent = append(c.Unsent, label)
		}
	}
	for _, d := range s.watchedAll() { // unique labels: the decoys, the unmatched record, gap causes, persistence windows
		if d.suppressed > 0 {
			owe(d.label, d.suppressed, d.unsent != nil || d.owedLoud)
		}
	}
	for _, m := range s.waiting() {
		if m.verdict { // the next test says it was not sent; a start not told is told by the next one
			c.Failed = true
		}
		for _, o := range m.owes {
			owe(o.label, o.n, !m.count || m.unsent)
		}
	}
	s.saved = s.c.Now()
	if err := c.save(s.c.Cursor); err != nil {
		slog.WarnContext(ctx, "decoy: cursor not written", "rule_version", ruleVersion, "err", err)
		s.saveFailed = true
		return // a gap stays unsaved until a cursor holds it (Codex on #387, H1)
	}
	s.saveFailed, s.gapUnsaved = false, false
}

// watchedAll is every message's state: the decoys, the unmatched record, the gaps and persistence windows seen.
func (s *service) watchedAll() []*watched {
	var all []*watched
	for i := range s.decoys {
		all = append(all, &s.decoys[i])
	}
	all = append(all, &s.unmatched, &s.decoysGone) // decoysGone: /code-review on 6c48cdd
	all = append(all, s.gapWins...)
	all = append(all, &s.keyTools)
	for i := range s.persist {
		all = append(all, &s.persist[i])
	}
	for i := range s.removed {
		all = append(all, &s.removed[i])
	}
	for i := range s.readerWins {
		all = append(all, &s.readerWins[i])
	}
	return all
}

// owe takes what the last run still owed the phone: its held reads go out right after "started", and a failed send
// stays failed for the next test. A label this run does not know (the state changed) is kept as its own
// message.
func (s *service) owe(c *cursor) {
	for _, cause := range c.Gaps { // the next daily test still names them
		if !slices.Contains(gapCauses[:], cause) { // renamed since: a gap all the same, and maxGaps holds
			cause = gapOutage
		}
		if !slices.Contains(s.gaps, cause) {
			s.gaps = append(s.gaps, cause)
		}
	}
	for _, t := range s.c.State.Persist { // only this state's targets: a reinstall may watch others
		if id := targetID(t); slices.Contains(c.Present, id) && !slices.Contains(s.present, id) {
			s.present = append(s.present, id)
		}
	}
	if c.Failed { // a fresh service has sent nothing yet
		s.fails = 1
	}
	for _, label := range slices.Sorted(maps.Keys(c.Held)) {
		all := s.watchedAll()
		if i := slices.IndexFunc(all, func(w *watched) bool { return w.label == label }); i >= 0 {
			all[i].suppressed, all[i].owedLoud = c.Held[label], slices.Contains(c.Unsent, label) // a fresh window holds nothing
			continue
		}
		w := &watched{label: label, suppressed: c.Held[label], owedLoud: slices.Contains(c.Unsent, label)}
		if cause, ok := strings.CutPrefix(label, gapLabel); ok && gapReasons[cause] != "" {
			w.about = said{kind: kindGap, cause: cause}
		}
		s.gapWins = append(s.gapWins, w)
	}
}

const (
	gapLabel     = "gap in laurel's file "
	startedTitle = "Balistid started" // a start proves nothing yet: the first check says what is watched (Codex MED 9)
	startedText  = "The first check says if fake keys and startup files are watched."
)

// gap fails the next test and is sent at once: a restart is read back from the cursor (ADR 0087 point 4).
func (s *service) gap(ctx context.Context, cause string) {
	if !slices.Contains(s.gaps, cause) { // logged once until the next test: an unreadable file is a gap every poll
		slog.WarnContext(ctx, "decoy: gap in laurel's file", "rule_version", ruleVersion, "cause", cause)
		s.gaps, s.gapUnsaved, s.saveFailed = append(s.gaps, cause), true, false // new evidence: one save at once, whatever failed before (Codex on a3dceda)
	}
	i := slices.IndexFunc(s.gapWins, func(w *watched) bool { return w.label == gapLabel+cause })
	if i < 0 {
		s.gapWins = append(s.gapWins, &watched{label: gapLabel + cause, about: said{kind: kindGap, cause: cause}})
		i = len(s.gapWins) - 1
	}
	s.touched(s.gapWins[i], s.gapWins[i].about)
}

// gapDue is whether a gap the cursor lacks is written now: at once, and after a failed save once a cursorEvery, so a
// cursor that cannot be written warns as the periodic save does, not every poll (Codex on #387, H1).
func (s *service) gapDue() bool {
	return s.gapUnsaved && (!s.saveFailed || s.c.Now().Sub(s.saved) >= cursorEvery)
}

// tick sends what ended windows held back, then ends a running test once its record came or its wait passed, or starts the next one at its time.
func (s *service) tick(ctx context.Context) {
	now := s.c.Now()
	if s.c.Silence > 0 && now.Sub(s.lastByte) >= s.c.Silence { // monotonic in production: a suspend is no silence
		s.lastByte = now
		s.gap(ctx, gapSilent)
	}
	s.flush(now)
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
		s.start(ctx, now, false)
	case s.c.Beat > 0 && now.Sub(s.lastTest) >= s.beatGap: // one check after a long stretch, not the ones it skipped
		s.start(ctx, now, true)
	}
}

// drawBeat is the distance to the next check: the beat, or with Jitter a draw in [2/3, 4/3) of it, 10 to 20 minutes for
// BeatEvery, so a process that swaps a tree between checks cannot know when to put it back (Codex on a3dceda, H1).
func (s *service) drawBeat() time.Duration {
	if s.c.Jitter == nil {
		return s.c.Beat
	}
	return s.c.Beat*2/3 + s.c.Jitter(s.c.Beat*2/3)
}

// Jitter is a uniform draw in [0, max) from crypto/rand; zero for a max that is not positive.
func Jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil { // crypto/rand does not fail; were it to, the exact schedule is still a schedule
		return 0
	}
	return time.Duration(n.Int64())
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

func (s *service) start(ctx context.Context, now time.Time, beat bool) {
	s.lastTest, s.beatGap = now, s.drawBeat()
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails: crypto/rand crashes the program instead
	nonce := hex.EncodeToString(b)
	t := &pending{nonce: nonce, rule: testRule(s.c.State.TestPath, s.c.State.TestIno, nonce), start: now,
		proven: make([]bool, len(s.decoys)), beat: beat}
	// Only a process of the service's uid with this nonce in its title makes the proof: the probe's child, whose open
	// the decoy's mode refuses. An open that succeeded proves the rule but not the decoy.
	for _, d := range s.decoys {
		r := d.rule
		r.Leaves = append(slices.Clone(r.Leaves), detect.Leaf{Field: []string{"PROCTITLE", "ARGV"}, Op: detect.OpContains, Value: nonce},
			uidLeaf(s.c.UID), detect.Leaf{Field: []string{"SYSCALL", "success"}, Op: detect.OpEq, Value: "no"})
		t.proofs = append(t.proofs, r)
	}
	var unreachable []string
	t.persist, unreachable = s.persistProofs(nonce)
	t.causes = append(t.causes, unreachable...)
	t.causes = append(t.causes, s.locksNotHeld(ctx)...)
	s.test = t
	slog.Log(ctx, t.level(), "decoy: test started", "rule_version", ruleVersion, "nonce", t.nonce, "beat", beat)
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
// A file never there is skipped, as its creation is recorded. A tree that is gone is a cause, as a moved tree takes its
// rule along (ADR 0097), and so is one never seen: the installer took none missing, so it went before the first start.
// Any other failure to stat it is a cause too: the test cannot tell its rule is attached (Codex F3 on #361).
func (s *service) persistProofs(nonce string) ([]persistProof, []string) {
	var proofs []persistProof
	var causes []string
	for i, t := range s.c.State.Persist {
		fi, err := os.Lstat(t.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if t.Kind == "dir" || slices.Contains(s.present, targetID(t)) {
				causes = append(causes, fmt.Sprintf("persistence %s %d gone", t.Technique, i+1))
			}
			continue
		case errors.Is(err, syscall.EACCES):
			causes = append(causes, fmt.Sprintf("persistence %s %d unreachable (acl)", t.Technique, i+1))
			continue
		case err != nil:
			causes = append(causes, fmt.Sprintf("persistence %s %d unreachable (%s)", t.Technique, i+1, errnoName(err)))
			continue
		}
		if t.Kind == "path" && fi.Mode()&fs.ModeSymlink != 0 { // the install leaves a link out: one since is a change (critic F3 on #387)
			causes = append(causes, fmt.Sprintf("persistence %s %d now a link", t.Technique, i+1))
			continue // its rule proves nothing of what it points to (Codex MED 14)
		}
		if t.Kind == "dir" {
			causes = append(causes, swapped(t, i+1)...)
		}
		name := t.Path
		if t.Kind == "dir" {
			name = PersistProbeName(t.Path, nonce)
		}
		proofs = append(proofs, persistProof{label: fmt.Sprintf("persistence %s %d", t.Technique, i+1), rule: detect.Rule{
			All: true, Leaves: []detect.Leaf{
				{Field: []string{"SYSCALL", "key"}, Op: detect.OpEq, Value: PersistPrefix + t.Technique}, nameLeaf(name),
				{Field: []string{"PROCTITLE", "ARGV"}, Op: detect.OpContains, Value: nonce}, uidLeaf(s.c.UID),
				{Field: []string{"SYSCALL", "success"}, Op: detect.OpEq, Value: "no"}}}})
	}
	return proofs, causes
}

// swapped is the daily test's cause for a tree that is not the one installed: the boot attaches a dir= rule by path,
// so after a swap of the tree or an ancestor and a reboot its probe is proven on the new tree, and only the identity
// tells (ADR 0097). A state without one was written before it; a reinstall records it.
func swapped(t PersistTarget, n int) []string {
	if t.Ino == 0 {
		return []string{fmt.Sprintf("persistence %s %d identity unknown, reinstall", t.Technique, n)}
	}
	if same, err := sameTree(t); err != nil || !same {
		return []string{fmt.Sprintf("persistence %s %d replaced", t.Technique, n)}
	}
	return nil
}

// errnoName is the errno's name of a stat failure ("ENOTDIR"); Lstat's failures all carry one.
func errnoName(err error) string {
	var errno syscall.Errno
	errors.As(err, &errno)
	return unix.ErrnoName(errno)
}

// locksNotHeld are the daily test's causes for the locked files: tmpfiles drops a failed attribute change with exit
// code 0 and acts only on --create, so only this check tells a lock that never held, or was taken off, from one held.
func (s *service) locksNotHeld(ctx context.Context) []string {
	var causes []string
	locks := s.c.State.Locks
	if s.c.Locks != nil {
		reread, err := s.c.Locks()
		if err != nil {
			slog.WarnContext(ctx, "decoy: locks not reread", "rule_version", ruleVersion, "err", err)
			return []string{"locks not reread from the state"}
		}
		// The state's list now, in its order: LoadState takes only root's file of the service's group, so a lock it no
		// longer names was taken out by root (Codex on #378, LOW 3 and 4).
		locks = reread
	}
	for i, l := range locks {
		if s.c.Immutable == nil {
			causes = append(causes, fmt.Sprintf("lock %d not checked", i+1))
			continue
		}
		held, err := s.c.Immutable(l)
		switch {
		case errors.Is(err, syscall.EACCES):
			causes = append(causes, fmt.Sprintf("lock %d unreachable (acl)", i+1))
		case err != nil || !held:
			causes = append(causes, fmt.Sprintf("lock %d not held", i+1))
		}
	}
	return causes
}

// Immutable reports whether path, a link not followed, is a held lock by statx: a regular file with one link and the
// immutable attribute; a filesystem that does not report the attribute is an error, never "not immutable".
func Immutable(path string) (bool, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &st); err != nil {
		return false, fmt.Errorf("decoy: statx: %w", err)
	}
	return lockedIn(st.Mode, st.Nlink, st.Attributes_mask, st.Attributes)
}

// ImmutableBit is whether path, a regular file or a directory, never followed if a link, has the immutable bit, whatever
// its link count: what tmpfiles' `h` sets by path at boot, on a file the user gave a second name or on a directory put
// at a lock's path too, the remove must take off (Codex on 4ee3cd9 and 63d0037). Immutable asks for a held lock.
func ImmutableBit(path string) (bool, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &st); err != nil {
		return false, fmt.Errorf("decoy: statx: %w", err)
	}
	if t := st.Mode & unix.S_IFMT; t != unix.S_IFREG && t != unix.S_IFDIR {
		return false, fmt.Errorf("decoy: not a regular file or directory (mode %#o)", t)
	}
	return immutableIn(st.Attributes_mask, st.Attributes)
}

// lockedIn is a held lock: a regular file with one link and the immutable bit (Codex on #368, H1). tmpfiles sets the
// bit on whatever the path names at boot; a directory or a second link the user put there is no locked startup file.
func lockedIn(mode uint16, nlink uint32, mask, attributes uint64) (bool, error) {
	if mode&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("decoy: not a regular file (mode %#o)", mode&unix.S_IFMT)
	}
	if nlink != 1 {
		return false, fmt.Errorf("decoy: %d links", nlink)
	}
	return immutableIn(mask, attributes)
}

// immutableIn reads the immutable bit of statx's attributes, an error when the mask says it is not reported.
func immutableIn(mask, attributes uint64) (bool, error) {
	if mask&unix.STATX_ATTR_IMMUTABLE == 0 {
		return false, errors.New("decoy: statx: the filesystem does not report the immutable attribute")
	}
	return attributes&unix.STATX_ATTR_IMMUTABLE != 0, nil
}

// persistProven reports whether every persistence proof came.
func (t *pending) persistProven() bool {
	return !slices.ContainsFunc(t.persist, func(p persistProof) bool { return !p.proven })
}

// changed is why the decoy is no longer the regular file of the same file system, inode, owner and ctime, or "", all
// read from one descriptor that opens nothing but the name. The file system is its statfs id when the state has one,
// else its device. The ctime catches a change made while no rule was loaded, between the install and the reboot.
// EACCES is the home's traverse ACL gone (ADR 0085), not a changed decoy.
func changed(d Decoy) string {
	fd, err := unix.Open(d.Path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, syscall.EACCES):
		return "unreachable (acl)"
	case err != nil:
		return "changed"
	}
	defer unix.Close(fd) //nolint:errcheck // O_PATH, nothing to flush
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != d.Ino || st.Uid != d.UID ||
		st.Ctim.Sec != d.CtimeSec || st.Ctim.Nsec != d.CtimeNsec {
		return "changed"
	}
	if fs, err := FSID(fd); d.FS != 0 && (err != nil || fs != d.FS) || d.FS == 0 && st.Dev != d.Dev {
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
	if t.beat {
		s.beaten(ctx, t, causes)
		return
	}
	s.beatFailed, s.beatMsg = "", nil // the daily test said what it sees: a check's failure after it is news
	for _, g := range s.gaps {
		causes = append(causes, "gap: "+g)
	}
	before := s.fails
	if before > 0 {
		causes = append(causes, "unsent message")
	}
	s.gaps = nil
	// Nothing before the start was read: the first test after it says so.
	suffix := ""
	if s.restarted {
		suffix, s.restarted = " (restarted)", false
	}
	title, text := testText(t.nonce, suffix != "", causes)
	m := &outgoing{event: "test passed " + t.nonce + suffix, title: title, text: text, prio: PriorityLow, verdict: true}
	if len(causes) == 0 {
		slog.InfoContext(ctx, "decoy: test passed", "rule_version", ruleVersion, "nonce", t.nonce, "restarted", suffix != "")
	} else {
		cause := strings.Join(causes, ", ")
		slog.WarnContext(ctx, "decoy: test failed", "rule_version", ruleVersion, "nonce", t.nonce, "cause", cause, "restarted", suffix != "")
		m.event, m.prio = "test failed "+t.nonce+" "+cause+suffix, PriorityDefault
		m.done = []func(bool){func(ok bool) { // its own accepted message alone clears the failures it named
			if ok {
				s.fails -= before
			}
		}}
	}
	s.enqueue(m)
}

// beaten ends a heartbeat's check: a pass is a journal line, a failure a message once per set of causes the phone got
// since the last pass or daily test. The gaps, the unsent messages and the restart stay for the daily test, which a
// quiet pass would otherwise use up (ADR 0102).
func (s *service) beaten(ctx context.Context, t *pending, causes []string) {
	if len(causes) == 0 {
		slog.InfoContext(ctx, "decoy: check passed", "rule_version", ruleVersion, "nonce", t.nonce)
		s.beatFailed, s.beatMsg = "", nil
		return
	}
	cause := strings.Join(causes, ", ")
	slog.WarnContext(ctx, "decoy: check failed", "rule_version", ruleVersion, "nonce", t.nonce, "cause", cause)
	if cause == s.beatFailed {
		return
	}
	_, text := testText(t.nonce, false, causes)
	// Sent or under way: the next check's same failure waits for it, as the phone may be away for a beat (Codex MED 7
	// on 5b20ceb). A send that fails frees it, unless a pass or a daily test since has already.
	m := &outgoing{event: "test failed " + t.nonce + " " + cause, title: beatFailedTitle, text: text, prio: PriorityDefault,
		verdict: true} // waiting at a stop, it is owed to the next daily test
	s.beatFailed, s.beatMsg = cause, m
	m.done = []func(bool){func(ok bool) { // the memory is this message's until a later one or a pass takes it (critic F7 on #387)
		if !ok && s.beatMsg == m {
			s.beatFailed, s.beatMsg = "", nil
		}
	}}
	s.enqueue(m)
}

// level is the journal level of a proof's line: a heartbeat's every quarter hour would bury the rest.
func (t *pending) level() slog.Level {
	level := slog.LevelInfo
	if t.beat {
		level = slog.LevelDebug
	}
	return level
}

// say queues a message of the service itself, which no window owes.
func (s *service) say(event, title, text string, p Priority, done ...func(bool)) {
	s.enqueue(&outgoing{event: event, title: title, text: text, prio: p, done: done})
}

// between lets a message leave while a long stretch of the file is read, once a second, and holds the queue's cap.
func (s *service) between(ctx context.Context) {
	s.trim(ctx)
	if s.c.Now().Sub(s.pumped) < time.Second {
		return
	}
	select {
	case err := <-s.sent:
		s.landed(ctx, err)
	default:
	}
	s.pump(ctx)
}

// heard resets the silence: Laurel's file gave a byte.
func (s *service) heard() { s.lastByte = s.c.Now() }
