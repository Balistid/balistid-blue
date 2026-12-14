package decoy

import (
	"crypto/sha256"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
)

// kind is what a message is about; none is a label only an older cursor knows.
type kind int

const (
	_                kind = iota
	kindDecoy             // a program at a decoy
	kindReader            // the desktop's own file dialog or file manager at a decoy
	kindUnmatched         // a record of the decoy rules that names no decoy
	kindPersist           // a write to a place programs start from
	kindKeyRead           // a read of the maintainer's own SSH key
	kindRemoved           // a persistence rule the kernel removed
	kindGap               // records the service could not read
	kindDecoyRemoved      // a decoy rule the kernel removed; last, so no kind before it changes its number
)

// said is what one message tells the maintainer. exe, comm, parent and file are the record's, so a process chose
// them: only name and plain put them in a sentence.
type said struct {
	kind              kind
	decoys            []int
	reader            int // the index in readers
	technique         string
	exe, comm, parent string
	file              string
	refused           bool // the call failed: nothing was read or changed
	tool              bool // a key read by one of SSH's own programs
	cause             string
	process           string // the record's pid, "" when it has none
}

// pair is a program and its parent as a window remembers them: the recorded fields, not their display, so two programs
// whose shown paths are cut alike stay two (Codex on #374, MED 4), and bounded, as the writer chose both.
func (a said) pair() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(a.exe+"\x00"+a.parent)))
}

// priority is how a message of one occurrence sounds. A program at a decoy or at the SSH key rings high, unless it is
// one of the desktop's readers or of SSH's own programs, told by a path a process can forge: those sound too, so no
// path makes a read silent. A gap sounds; persistence, on trial until its gate, is low, and so is a count of more times
// (held). Nothing is dropped for its priority.
func (a said) priority() Priority {
	switch a.kind {
	case kindDecoy, kindUnmatched, kindDecoyRemoved:
		return PriorityHigh
	case kindKeyRead:
		if a.tool {
			return PriorityDefault
		}
		return PriorityHigh
	case kindPersist, kindRemoved:
		return PriorityLow
	}
	return PriorityDefault
}

const (
	maxName  = 24 // a program's name or path on the phone; the journal keeps it whole (ADR 0101)
	maxFrom  = 16 // its parent's
	maxComm  = 16 // the kernel's own cap
	maxPlace = 28 // a file's path
	maxTitle = 40 // what a locked phone shows of a title
	stopIt   = "Not you? Stop your agent (Ctrl+C)."
	seeLog   = "See: journalctl -u balistid-decoy -n 50"
	onTrial  = "Trial alert. " // what is still in shadow says so, as acceptance/5.toml asks
)

// plain is s as one word of a sentence: letters, digits and ._/~+@- only, no dot at its end, cut at limit bytes with "…".
// A process chooses its program's path, its name and a file's, so nothing that ends the sentence may pass.
func plain(s string, limit int) string {
	b := []byte(s)
	for i, c := range b {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !letter && strings.IndexByte("._/~+@-", c) < 0 {
			b[i] = '_'
		}
	}
	if len(b) > limit {
		return string(b[:limit-len("…")]) + "…"
	}
	if n := len(b); n > 0 && b[n-1] == '.' {
		b[n-1] = '_'
	}
	return string(b)
}

// deleted is the kernel's suffix for a program whose file is gone, as an upgrade leaves one that still runs.
const deleted = " (deleted)"

// name is a program in a sentence: its short name from the system's own directories, its whole path from any other.
func name(exe string, limit int) string {
	exe = strings.TrimSuffix(exe, deleted)
	switch path.Dir(exe) {
	case "/usr/bin", "/usr/lib", "/usr/lib/systemd":
		return plain(path.Base(exe), limit)
	}
	return plain(exe, limit)
}

// who is "cat (from bash)"; comm only where it says more than the program's name.
func (a said) who() string {
	if a.exe == "" {
		return "an unknown program"
	}
	s := name(a.exe, maxName)
	if !strings.HasPrefix(path.Base(a.exe), a.comm) {
		s += " as " + plain(a.comm, maxComm)
	}
	if a.parent != "" {
		s += " (from " + name(a.parent, maxFrom) + ")"
	}
	return s
}

// keys is "fake key 1" or "fake keys 1, 2 and 3".
func keys(ns []int) string {
	ns = slices.Compact(slices.Sorted(slices.Values(ns)))
	if len(ns) == 1 {
		return "fake key " + strconv.Itoa(ns[0])
	}
	s := "fake keys "
	for i, n := range ns {
		switch {
		case i == 0:
		case i == len(ns)-1:
			s += " and "
		default:
			s += ", "
		}
		s += strconv.Itoa(n)
	}
	return s
}

// place is a persistence technique for a person: what it is, and what to do about a change nobody made on purpose.
type place struct{ noun, advice string }

var places = map[string]place{
	"rc":              {"shell startup file", "Not you? Read the end of that file."},
	"unit":            {"background service", "Not you? Delete that file, then reboot."},
	"autostart":       {"login startup app", "Not you? Delete that file."},
	"authorized-keys": {"allowed SSH logins", "Not you? Look in it for a key you did not add."},
}

func placeOf(technique string) place {
	if p, ok := places[technique]; ok {
		return p
	}
	return place{"startup place", "Not you? Check that file."}
}

// reason is a gap's cause for a person; one this version does not know is a gap all the same.
func reason(cause string) string {
	if r, ok := gapReasons[cause]; ok {
		return r
	}
	return "Some records were not read"
}

// gapReasons are the gaps' causes for a person.
var gapReasons = map[string]string{
	gapOverlong: "A record was too long",
	gapCut:      "A record was cut off",
	gapSkipped:  "Records were rotated away unread",
	gapDecode:   "A record could not be decoded",
	gapUnread:   "System records cannot be opened",
	gapSilent:   "System records stopped arriving",
	gapOutage:   "Records from while it was stopped are gone",
	gapStorm:    "The service restarted too often",
}

// fileOnPhone is a file's path on the phone: its end, where the file's name is, cut at the front with "…" past maxPlace.
func fileOnPhone(file string) string {
	s := plain(file, math.MaxInt)
	if len(s) > maxPlace {
		return "…" + s[len(s)-(maxPlace-len("…")):]
	}
	return s
}

// fit is t when a locked phone shows it whole, short otherwise.
func fit(t, short string) string {
	if len(t) <= maxTitle {
		return t
	}
	return short
}

// title is what happened, in words fixed here: numbers are its only part a record decides, never a name or a path.
func (a said) title() string {
	// The rule sees an open, a write and an attribute change, refused or not: "touched", never "read" (Codex MED 10).
	verb := " was touched"
	if len(slices.Compact(slices.Sorted(slices.Values(a.decoys)))) > 1 {
		verb = " were touched"
	}
	p := placeOf(a.technique)
	switch a.kind {
	case kindDecoy:
		switch {
		case a.refused && len(a.decoys) == 0:
			return "Fake keys: access blocked"
		case a.refused:
			return fit("F"+keys(a.decoys)[1:]+": access blocked", "Fake keys: access blocked")
		case len(a.decoys) == 0:
			return "Fake keys were touched"
		}
		return fit("F"+keys(a.decoys)[1:]+verb, "Fake keys were touched")
	case kindReader:
		r := readers[a.reader]
		return fit(r.title+keys(a.decoys), r.title+"fake keys")
	case kindUnmatched:
		return "Fake keys' folder was touched"
	case kindKeyRead:
		switch {
		case a.refused:
			return "Blocked read of your SSH key"
		case a.tool:
			return "SSH used your key"
		}
		return "Your SSH key was read"
	case kindPersist:
		if a.refused {
			return "Blocked change: " + p.noun
		}
		return strings.ToUpper(p.noun[:1]) + p.noun[1:] + " changed"
	case kindRemoved:
		return "Stopped watching: " + p.noun
	case kindDecoyRemoved:
		return "Stopped watching fake keys"
	case kindGap:
		return "Watch gap: records unread"
	}
	return "Unnamed event from before restart"
}

// lines are the body of one occurrence: who and where, then the one thing to do.
func (a said) lines() (string, string) {
	at := "By " + a.who() + "."
	if a.file != "" {
		at = fileOnPhone(a.file) + " by " + a.who() + "."
	}
	if a.kind == kindPersist || a.kind == kindKeyRead {
		at = onTrial + at
	}
	switch a.kind {
	case kindDecoy:
		return at, stopIt
	case kindReader:
		r := readers[a.reader]
		return r.usually, r.ask
	case kindUnmatched:
		return "By " + a.who() + "; which key is unknown.", stopIt
	case kindKeyRead:
		if a.tool {
			return at, "Not you connecting? Check what ran ssh."
		}
		return at, stopIt
	case kindPersist:
		if a.refused {
			return at, "Nothing changed. Not you? Find what ran it."
		}
		if a.file == "" { // advice on "that file" needs its name (Codex MED 11)
			return at, "Not you? Find which file: journalctl -u balistid-decoy -n 50"
		}
		return at, placeOf(a.technique).advice
	case kindRemoved:
		return onTrial + "A watched place is no longer watched.", "Moved or deleted? Put it back and reboot to watch it again."
	case kindDecoyRemoved:
		return "A fake key is no longer watched; reads of it go unseen.", "Not you? Stop your agent (Ctrl+C). Folder moved? Put it back, reboot."
	case kindGap:
		return reason(a.cause) + "; anything then may be unseen.", "If it repeats, see: journalctl -u balistid-decoy -n 50"
	}
	return "This version cannot name it.", seeLog
}

// times is "1 time" or "3 times"; more puts "more" before the word.
func times(n int, more bool) string {
	w := "times"
	if n == 1 {
		w = "time"
	}
	if more {
		w = "more " + w
	}
	return strconv.Itoa(n) + " " + w
}

// body is the message of one occurrence and n more of it queued behind.
func (a said) body(n int) string {
	who, do := a.lines()
	if n > 0 {
		who += " Then " + times(n, true) + "."
	}
	return who + "\n" + do
}

// count is the body of n more occurrences; the title says of what. recent is a window that ended on time; a suspend or
// a restart stretches it. unsent are occurrences whose own message the service could not send before it stopped.
func (a said) count(n int, recent, unsent bool) string {
	s := times(n, true) + " since the last message."
	switch {
	case unsent:
		s = times(n, false) + " before the restart, sent only now."
	case recent:
		s = times(n, true) + " in the last 10 minutes."
	}
	if a.kind == kindGap {
		s = reason(a.cause) + ": " + s
	}
	if unsent && a.priority() == PriorityHigh {
		s += "\n" + stopIt
	}
	return s
}

// testParts are a failed test's causes for a person, by how the cause begins; the journal keeps each cause.
var testParts = []struct{ prefix, part string }{
	{"decoy ", "fake keys"},
	{"persistence ", "startup files"},
	{"lock", "the lock"},
	{"gap: ", "reading records"},
	{"unsent ", "sending messages"},
	{"", "the check itself"},
}

// beatFailedTitle is a heartbeat's failed check: the daily test's says "Daily".
const beatFailedTitle = "Watch check FAILED"

// testText is the daily test's title and body: the first eight digits of the journal's nonce, whether it is the first
// since a start, and on a failure which part, never a code.
func testText(nonce string, restarted bool, causes []string) (string, string) {
	s := "Check " + nonce[:min(len(nonce), 8)]
	if restarted {
		s += ", first since restart"
	}
	if len(causes) == 0 {
		return "Daily check passed", s + ": all watched."
	}
	var parts []string
	for _, c := range causes {
		for _, p := range testParts {
			if strings.HasPrefix(c, p.prefix) {
				if !slices.Contains(parts, p.part) {
					parts = append(parts, p.part)
				}
				break
			}
		}
	}
	return "Daily check FAILED", s + ". Not working: " + strings.Join(parts, ", ") + ".\n" + seeLog
}
