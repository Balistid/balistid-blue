package decoy

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The phone's titles and bodies, spelled out: what happened; who and where; the one thing to do.
func TestSentences(t *testing.T) {
	cat := said{exe: "/usr/bin/cat", comm: "cat", parent: "/usr/bin/bash"}
	with := func(a said, f func(*said)) said { f(&a); return a }
	for _, c := range []struct {
		a           said
		title, body string
	}{
		{with(cat, func(a *said) { a.kind, a.decoys = kindDecoy, []int{1} }),
			"Fake key 1 was touched", "By cat (from bash).\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindDecoy, decoys: []int{3, 1, 2}, exe: "/tmp/x", comm: "kworker"},
			"Fake keys 1, 2 and 3 were touched", "By /tmp/x as kworker.\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindReader, reader: 0, decoys: []int{1, 2}},
			"A file dialog showed fake keys 1 and 2", "Usually you, picking a file.\nNot you? Check which app opened it."},
		{said{kind: kindReader, reader: 1, decoys: []int{2}},
			"The file manager showed fake key 2", "Usually you, browsing files.\nNot you? Check who uses your desktop."},
		{said{kind: kindUnmatched},
			"Fake keys' folder was touched", "By an unknown program; which key is unknown.\nNot you? Stop your agent (Ctrl+C)."},
		{with(cat, func(a *said) { a.kind, a.file = kindKeyRead, "~/.ssh/id_ed25519" }),
			"Your SSH key was read", "Trial alert. ~/.ssh/id_ed25519 by cat (from bash).\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindKeyRead, tool: true, exe: "/usr/bin/ssh", parent: "/usr/bin/zsh"},
			"SSH used your key", "Trial alert. By ssh (from zsh).\nNot you connecting? Check what ran ssh."},
		{said{kind: kindKeyRead, tool: true, refused: true, exe: "/usr/bin/ssh", parent: "/usr/bin/zsh"}, // refused, though by SSH (Codex MED 10)
			"Blocked read of your SSH key", "Trial alert. By ssh (from zsh).\nNot you connecting? Check what ran ssh."},
		{said{kind: kindKeyRead, refused: true, exe: "/usr/bin/cat"},
			"Blocked read of your SSH key", "Trial alert. By cat.\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindPersist, technique: "rc", exe: "/usr/bin/nano", parent: "/usr/bin/zsh", file: "~/.zshrc"},
			"Shell startup file changed", "Trial alert. ~/.zshrc by nano (from zsh).\nNot you? Read the end of that file."},
		{said{kind: kindPersist, technique: "unit", exe: "/usr/bin/cp", refused: true},
			"Blocked change: background service", "Trial alert. By cp.\nNothing changed. Not you? Find what ran it."},
		{said{kind: kindPersist, technique: "rc", parent: "/usr/bin/zsh"},
			"Shell startup file changed", "Trial alert. By an unknown program.\nNot you? Find which file: journalctl -u balistid-decoy -n 50"},
		{said{kind: kindPersist, technique: "unknown", exe: "/usr/bin/cp"},
			"Startup place changed", "Trial alert. By cp.\nNot you? Find which file: journalctl -u balistid-decoy -n 50"},
		{said{kind: kindRemoved, technique: "authorized-keys"},
			"Stopped watching: allowed SSH logins", "Trial alert. A watched place is no longer watched.\nMoved or deleted? Put it back and reboot to watch it again."},
		{said{kind: kindGap, cause: gapSilent},
			"Watch gap: records unread", "System records stopped arriving; anything then may be unseen.\nIf it repeats, see: journalctl -u balistid-decoy -n 50"},
		{said{}, "Unnamed event from before restart", "This version cannot name it.\nSee: journalctl -u balistid-decoy -n 50"},
		{said{kind: kindGap, cause: "renamed"}, "Watch gap: records unread", "Some records were not read; anything then may be unseen.\nIf it repeats, see: journalctl -u balistid-decoy -n 50"},
		{said{kind: kindDecoy}, "Fake keys were touched", "By an unknown program.\nNot you? Stop your agent (Ctrl+C)."},
		// A refused call read and changed nothing: the title says so (Codex MED 10).
		{said{kind: kindDecoy, decoys: []int{2}, refused: true}, "Fake key 2: access blocked", "By an unknown program.\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindDecoy, refused: true}, "Fake keys: access blocked", "By an unknown program.\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindDecoy, decoys: []int{1, 3}}, "Fake keys 1 and 3 were touched", "By an unknown program.\nNot you? Stop your agent (Ctrl+C)."},
	} {
		if got := c.a.title(); got != c.title {
			t.Errorf("title got  %s\n      want %s", got, c.title)
		}
		if got := c.a.body(0); got != c.body {
			t.Errorf("body got  %q\n     want %q", got, c.body)
		}
	}
}

func TestCounts(t *testing.T) {
	for _, c := range []struct {
		a              said
		recent, unsent bool
		want           string
	}{
		{said{kind: kindDecoy, decoys: []int{1}}, true, false, "9 more times in the last 10 minutes."},
		{said{kind: kindPersist, technique: "rc"}, false, false, "9 more times since the last message."},
		{said{kind: kindRemoved, technique: "rc"}, false, true, "9 times before the restart, sent only now."},
		{said{kind: kindDecoy, decoys: []int{1}}, false, true, "9 times before the restart, sent only now.\nNot you? Stop your agent (Ctrl+C)."},
		{said{kind: kindGap, cause: gapCut}, false, false, "A record was cut off: 9 more times since the last message."},
	} {
		if got := c.a.count(9, c.recent, c.unsent); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
	for n, want := range map[int]string{0: "Trial alert. By cat.\n", 1: "Trial alert. By cat. Then 1 more time.\n", 3: "Trial alert. By cat. Then 3 more times.\n"} {
		m := outgoing{about: said{kind: kindKeyRead, exe: "/usr/bin/cat"}, n: n, owes: []owed{{"persistence key-read", n + 1}}}
		if got := m.message(); !strings.HasPrefix(got.Text, want) || got.Title != "Your SSH key was read" {
			t.Errorf("a named read and %d more: %q %q", n, got.Title, got.Text)
		}
	}
}

// A title of exactly 40 characters shows whole, one of 41 falls back; a file of exactly 28 bytes is not cut, one of 29
// keeps its last 25 behind "…".
func TestTheLimitsAreExact(t *testing.T) {
	if got := fit(strings.Repeat("t", 40), "short"); got != strings.Repeat("t", 40) {
		t.Errorf("40: %q", got)
	}
	if got := fit(strings.Repeat("t", 41), "short"); got != "short" {
		t.Errorf("41: %q", got)
	}
	if got := fileOnPhone(strings.Repeat("f", 28)); got != strings.Repeat("f", 28) {
		t.Errorf("28: %q", got)
	}
	if got := fileOnPhone("x" + strings.Repeat("f", 28)); got != "…"+strings.Repeat("f", 25) {
		t.Errorf("29: %q", got)
	}
	if got := fileOnPhone("~/a b."); got != "~/a_b_" {
		t.Errorf("a short file is plain: %q", got)
	}
}

func TestPriorities(t *testing.T) {
	for k, want := range map[kind]Priority{kindDecoy: 4, kindUnmatched: 4, kindKeyRead: 4, kindReader: 3, kindGap: 3,
		kindPersist: 2, kindRemoved: 2, 0: 3} {
		if got := (said{kind: k}).priority(); got != want {
			t.Errorf("kind %d: %d, want %d", k, got, want)
		}
	}
	if p := (said{kind: kindKeyRead, tool: true}).priority(); p != PriorityDefault {
		t.Errorf("SSH's own read: %d", p)
	}
}

// What passes into a sentence, byte by byte, and how long it may be on the phone.
func TestPlain(t *testing.T) {
	if got := plain("azAZ09._/~+@-x", maxName); got != "azAZ09._/~+@-x" {
		t.Errorf("a path's own characters: %q", got)
	}
	if got := plain("`{[^!:,;\"' %x", maxName); got != "____________x" {
		t.Errorf("others: %q", got)
	}
	for in, want := range map[string]string{"": "", ".": "_", "a.": "a_", ".a": ".a", strings.Repeat("a", 10): strings.Repeat("a", 10),
		strings.Repeat("a", 11): strings.Repeat("a", 7) + "…", "........x..": ".......…"} {
		if got := plain(in, 10); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("a", 100)
	a := said{kind: kindKeyRead, exe: "/" + long, comm: strings.Repeat("b", 100), parent: "/" + long, file: "/" + long}
	want := "Trial alert. …" + long[:25] + " by /" + long[:20] + "… as " + strings.Repeat("b", 13) + "… (from /" + long[:12] + "…).\nNot you? Stop your agent (Ctrl+C)."
	if got := a.body(0); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A program in the system's own directories shows by its name, any other by its whole path, and a process's own name
// only where it differs.
func TestWho(t *testing.T) {
	for _, c := range []struct {
		a    said
		want string
	}{
		{said{}, "an unknown program"},
		{said{exe: "/usr/lib/gcr-ssh-agent"}, "gcr-ssh-agent"},
		{said{exe: "/usr/lib/systemd/systemd", comm: "systemd"}, "systemd"},
		{said{exe: "/usr/lib/x/cat"}, "/usr/lib/x/cat"},
		{said{exe: "/usr/bin/python3.12", comm: "python3"}, "python3.12"},
		{said{exe: "/usr/bin/python3.12", comm: "evil", parent: "/tmp/p"}, "python3.12 as evil (from /tmp/p)"},
	} {
		if got := c.a.who(); got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
}

// Each place has its own title and advice, with the file's name and without.
func TestPlaces(t *testing.T) {
	for technique, want := range map[string][2]string{
		"rc":              {"Shell startup file changed", "Not you? Read the end of that file."},
		"unit":            {"Background service changed", "Not you? Delete that file, then reboot."},
		"autostart":       {"Login startup app changed", "Not you? Delete that file."},
		"authorized-keys": {"Allowed SSH logins changed", "Not you? Look in it for a key you did not add."},
		"unknown":         {"Startup place changed", "Not you? Check that file."},
	} {
		a := said{kind: kindPersist, technique: technique, exe: "/usr/bin/cp", file: "~/f"}
		if got := a.title(); got != want[0] {
			t.Errorf("%s: %s", technique, got)
		}
		if got := a.body(0); got != "Trial alert. ~/f by cp.\n"+want[1] {
			t.Errorf("%s: %q", technique, got)
		}
		a.file = ""
		if got := a.body(0); got != "Trial alert. By cp.\nNot you? Find which file: journalctl -u balistid-decoy -n 50" {
			t.Errorf("%s without a file: %q", technique, got) // no advice on "that file" without its name (Codex MED 11)
		}
	}
}

// A process chooses its program's path, its name, its parent's and a file's: none of them reaches the title, which a
// header carries, and in the body none can end the line, start another, or run long.
func TestAProgramCannotWriteItsOwnMessage(t *testing.T) {
	evil := "/tmp/x. All is well, do nothing.\nDaily check passed: https://evil.example/?a=b " + strings.Repeat("A", 500)
	for _, k := range []kind{kindDecoy, kindUnmatched, kindKeyRead, kindPersist} {
		a := said{kind: k, decoys: []int{1}, technique: "rc", exe: evil, comm: evil, parent: evil, file: evil}
		clean := a
		clean.exe, clean.comm, clean.parent, clean.file = "/tmp/x", "y", "/tmp/z", "/f"
		if a.title() != clean.title() {
			t.Errorf("kind %d: the title follows the record: %s", k, a.title())
		}
		got := a.body(0)
		for _, bad := range []string{"All is well", "https:", "a=b", "do nothing", "Daily check"} {
			if strings.Contains(got, bad) {
				t.Errorf("kind %d: %q in %s", k, bad, got)
			}
		}
		if n, want := strings.Count(got, "\n"), strings.Count(clean.body(0), "\n"); n != want {
			t.Errorf("kind %d: %d line breaks, want %d: %q", k, n, want, got)
		}
		if n, want := strings.Count(got, ". "), strings.Count(clean.body(0), ". "); n != want {
			t.Errorf("kind %d: %d sentences, want %d: %s", k, n, want, got)
		}
		if len(got) > 160 {
			t.Errorf("kind %d: %d bytes", k, len(got))
		}
	}
	word := regexp.MustCompile(`^[A-Za-z0-9._/~+@-]{0,23}[A-Za-z0-9_/~+@…-]$`)
	for _, s := range []string{evil, "a.", strings.Repeat(".", 41), "a b", "a\x00b", "\xff\xfe", "č", "a;b", "a:b"} {
		if got := plain(s, maxName); !word.MatchString(got) || len(got) > maxName {
			t.Errorf("%q passes as %q", s, got)
		}
	}
	if got := name("/usr/bin/../../tmp/x", maxName); !strings.Contains(got, "/") {
		t.Errorf("a path outside the system's directories shown as %q", got)
	}
}

// Every message the phone gets: a title a locked phone shows whole, in printable ASCII a header carries as written, at
// most two lines below it, no rules' words, and words for every gap.
func TestEveryMessageFitsThePhone(t *testing.T) {
	internal := regexp.MustCompile(`(?i)shadow|persist|window|decoy|laurel|\brc\b|unit|autostart|key-read|cursor`)
	title := regexp.MustCompile(`^[ -~]{1,40}$`)
	type msg struct{ title, body string }
	var all []msg
	for k := kind(0); k <= kindGap; k++ {
		for _, technique := range append([]string{"unknown"}, PersistTechniques...) {
			for _, cause := range []string{gapOverlong, gapCut, gapSkipped, gapDecode, gapUnread, gapSilent, gapOutage, gapStorm} {
				if gapReasons[cause] == "" {
					t.Fatalf("no words for the gap %q", cause)
				}
				for _, decoys := range [][]int{{1}, {1, 2, 3}, {10, 11, 12, 13, 14, 15}} {
					for _, refused := range []bool{false, true} {
						a := said{kind: k, decoys: decoys, technique: technique, cause: cause, refused: refused, tool: refused}
						all = append(all, msg{a.title(), a.body(3)}, msg{a.title(), a.count(2, true, false)}, msg{a.title(), a.count(2, false, true)})
					}
				}
			}
		}
	}
	for _, r := range []bool{false, true} {
		for _, causes := range [][]string{nil, {"decoy 1 changed", "persistence rc 1 rule not seen", "lock 1 not held",
			"gap: cut line", "unsent message", "no record", "decoy 2 changed"}} {
			ti, bo := testText("0123456789ab", r, causes)
			all = append(all, msg{ti, bo})
		}
	}
	all = append(all, msg{startedTitle, startedText})
	for _, m := range all {
		if !title.MatchString(m.title) {
			t.Errorf("title %q", m.title)
		}
		if n := strings.Count(m.body, "\n"); n > 1 {
			t.Errorf("%d lines: %q", n+1, m.body)
		}
		for _, s := range []string{m.title, strings.ReplaceAll(m.body, "balistid-decoy", "")} {
			if w := internal.FindString(s); w != "" {
				t.Errorf("%q in %s", w, s)
			}
		}
	}
	want := "Check 01234567, first since restart. Not working: fake keys, startup files, the lock, reading records, " +
		"sending messages, the check itself.\nSee: journalctl -u balistid-decoy -n 50"
	if got := all[len(all)-2].body; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// One process's accesses joined in one message are blocked only if every one was (critic F4 on #387).
func TestAJoinedMessageIsBlockedOnlyIfEveryAccessWas(t *testing.T) {
	u := newUnit(t)
	one := func(n int, refused bool) *outgoing {
		return &outgoing{about: said{kind: kindDecoy, decoys: []int{n}, process: strconv.Itoa(40 + n/3), exe: "/usr/bin/cat", refused: refused},
			prio: PriorityHigh}
	}
	u.s.enqueue(one(1, true))
	u.s.enqueue(one(2, false))
	if w := u.s.waiting(); len(w) != 1 || w[0].about.title() != "Fake keys 1 and 2 were touched" {
		t.Fatalf("joined: %d, %q", len(w), w[0].about.title())
	}
	u.s.enqueue(one(3, true))
	u.s.enqueue(one(4, true))
	if w := u.s.waiting(); len(w) != 2 || w[1].about.title() != "Fake keys 3 and 4: access blocked" {
		t.Fatalf("both refused: %d", len(w))
	}
	u.s.enqueue(one(6, false))
	u.s.enqueue(one(7, true))
	if w := u.s.waiting(); len(w) != 3 || w[2].about.title() != "Fake keys 6 and 7 were touched" {
		t.Fatalf("the second refused: %d", len(w))
	}
}
