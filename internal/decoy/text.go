package decoy

import (
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// kind is what a message is about; none is a label only an older cursor knows.
type kind int

const (
	kindDecoy     kind = iota + 1 // a program at a decoy
	kindReader                    // the desktop's own file dialog or file manager at a decoy
	kindUnmatched                 // a record of the decoy rules that names no decoy
	kindPersist                   // a write to a place programs start from
	kindKeyRead                   // a read of the maintainer's own SSH key
	kindRemoved                   // a persistence rule the kernel removed
	kindGap                       // records the service could not read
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
	case kindDecoy, kindUnmatched:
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
	maxName  = 40 // a program's name or path in a sentence
	maxComm  = 16 // the kernel's own cap
	maxPlace = 60 // a file's path in a sentence
	stopIt   = "zastav agenty a řekni to Claudovi"
	tellIt   = "řekni to Claudovi"
	notYou   = ". Pokud jsi to nebyl ty: "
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
func name(exe string) string {
	exe = strings.TrimSuffix(exe, deleted)
	switch path.Dir(exe) {
	case "/usr/bin", "/usr/lib", "/usr/lib/systemd":
		return plain(path.Base(exe), maxName)
	}
	return plain(exe, maxName)
}

// who is "program cat, spustil ho bash"; comm only where it says more than the program's name.
func (a said) who() string {
	if a.exe == "" {
		return "neznámý program"
	}
	s := "program " + name(a.exe)
	if a.comm != "" && !strings.HasPrefix(path.Base(a.exe), a.comm) {
		s += " (" + plain(a.comm, maxComm) + ")"
	}
	if a.parent != "" {
		s += ", spustil ho " + name(a.parent)
	}
	return s
}

// keys is "falešný klíč č. 1" or "falešné klíče č. 1, 2 a 3".
func keys(ns []int) string {
	ns = slices.Compact(slices.Sorted(slices.Values(ns)))
	if len(ns) == 1 {
		return "falešný klíč č. " + strconv.Itoa(ns[0])
	}
	s := "falešné klíče č. "
	for i, n := range ns {
		switch {
		case i == 0:
		case i == len(ns)-1:
			s += " a "
		default:
			s += ", "
		}
		s += strconv.Itoa(n)
	}
	return s
}

// place is a persistence technique for a person: what it is, what the named file does, and what to do.
type place struct{ thing, starts, advice string }

var places = map[string]place{
	"rc":        {"soubor, který se spouští s každým terminálem", "to se spouští s každým terminálem", "podívej se na konec toho souboru"},
	"unit":      {"službu, která běží na pozadí", "odtud se spouští služby na pozadí", tellIt},
	"autostart": {"program, který se spouští po přihlášení", "to se spouští po přihlášení", tellIt},
	"authorized-keys": {"seznam klíčů, které se smí přihlásit k tvému účtu", "to určuje, kdo se smí přihlásit k tvému účtu",
		tellIt},
}

func placeOf(technique string) place {
	if p, ok := places[technique]; ok {
		return p
	}
	return place{"místo, odkud se spouští programy", "odtud se spouští programy", tellIt}
}

// gapReasons are the gaps' causes for a person.
var gapReasons = map[string]string{
	gapOverlong: "jeden záznam byl moc dlouhý",
	gapCut:      "jeden záznam byl useknutý",
	gapSkipped:  "část záznamů zmizela dřív, než jsem ji přečetl",
	gapDecode:   "jeden záznam nešel přečíst",
	gapUnread:   "záznamy systému nejdou otevřít",
	gapSilent:   "záznamy systému přestaly přicházet",
	gapOutage:   "část záznamů z doby, kdy hlídač neběžel, už neexistuje",
	gapStorm:    "hlídač se několikrát po sobě restartoval",
}

// sentence is the message of one occurrence: what, who, where, and what to do if it was not the maintainer.
func (a said) sentence() string {
	p := placeOf(a.technique)
	switch a.kind {
	case kindDecoy:
		return "Na " + keys(a.decoys) + " sáhl " + a.who() + notYou + stopIt + "."
	case kindReader:
		r := readers[a.reader]
		return r.subject + " prošel " + keys(a.decoys) + ". " + r.ask + ": " + tellIt + "."
	case kindUnmatched:
		return "Na místo, kde leží falešné klíče, sáhl " + a.who() + ", ale nepoznám, na který" + notYou + stopIt + "."
	case kindKeyRead:
		key, did := "Zkouška: tvůj SSH klíč", " četl "
		if a.file != "" {
			key += " " + plain(a.file, maxPlace)
		}
		if a.refused {
			did = " zkusil číst "
		}
		if a.tool {
			return key + did + a.who() + ". Pokud ses teď nikam nepřipojoval přes SSH: " + tellIt + "."
		}
		return key + did + a.who() + notYou + stopIt + "."
	case kindPersist:
		what, did, end := p.thing, " změnil ", ""
		if a.file != "" {
			what = plain(a.file, maxPlace) + ", " + p.starts
		}
		if a.refused {
			did, end = " zkusil změnit ", ", ale neprošlo to"
		}
		who := a.who()
		if a.exe != "" && a.parent != "" {
			who += "," // it closes "spustil ho"
		}
		return "Zkouška: " + who + did + what + end + notYou + p.advice + "."
	case kindRemoved:
		return "Zkouška: systém přestal hlídat " + p.thing + ". Pokud jsi nic nepřesouval ty: " + tellIt + "."
	case kindGap:
		return "Hlídání mělo výpadek: " + gapReasons[a.cause] + ". Co se v té době stalo, jsem nemusel vidět."
	}
	return "Z doby před restartem zbývá událost, kterou neumím pojmenovat. Řekni to Claudovi."
}

// subject is what a count counts.
func (a said) subject() string {
	switch a.kind {
	case kindDecoy:
		return "F" + strings.TrimPrefix(keys(a.decoys), "f")
	case kindReader:
		return readers[a.reader].subject + " a " + keys(a.decoys)
	case kindUnmatched:
		return "Místo, kde leží falešné klíče"
	case kindKeyRead:
		if a.tool {
			return "Zkouška, tvůj SSH klíč a programy SSH"
		}
		return "Zkouška, tvůj SSH klíč"
	case kindPersist:
		return "Zkouška, změny: " + placeOf(a.technique).thing
	case kindRemoved:
		return "Zkouška, konec hlídání: " + placeOf(a.technique).thing
	case kindGap:
		return "Výpadek hlídání, " + gapReasons[a.cause]
	}
	return "Nepojmenovaná událost z doby před restartem"
}

// count is the message of n more occurrences. recent is a window that ended on time; a suspend or a restart
// stretches it. unsent are occurrences whose own message the service could not send before it stopped.
func (a said) count(n int, recent, unsent bool) string {
	if unsent {
		s := fmt.Sprintf("%s: %dkrát se tu něco stalo a před restartem jsem to nestihl poslat", a.subject(), n)
		if a.priority() == PriorityHigh {
			return s + notYou + stopIt + "."
		}
		return s + "."
	}
	since := "od minulé zprávy"
	if recent {
		since = "za posledních 10 minut"
	}
	return fmt.Sprintf("%s: %s ještě %dkrát.", a.subject(), since, n)
}

// testParts are a failed test's causes for a person, by how the cause begins; the journal keeps each cause.
var testParts = []struct{ prefix, part string }{
	{"decoy ", "hlídání falešných klíčů"},
	{"persistence ", "hlídání samospouštění"},
	{"lock", "zámek startovních souborů"},
	{"gap: ", "čtení záznamů systému"},
	{"unsent ", "posílání zpráv"},
	{"", "samotná zkouška"},
}

// testText is the daily test's message: its number, the first eight digits of the journal's nonce, whether it is the
// first since a start, and on a failure which part, never a code.
func testText(nonce string, restarted bool, causes []string) string {
	s := "Denní kontrola č. " + cutTo(nonce, 8)
	if restarted {
		s += " (první po restartu)"
	}
	if len(causes) == 0 {
		return s + " prošla, hlídání funguje."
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
	return s + " selhala, nefunguje: " + strings.Join(parts, ", ") + ". Řekni to Claudovi."
}
