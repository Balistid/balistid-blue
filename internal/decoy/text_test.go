package decoy

import (
	"regexp"
	"strings"
	"testing"
)

// The phone's sentences, spelled out: what, who, where, and what to do.
func TestSentences(t *testing.T) {
	cat := said{exe: "/usr/bin/cat", comm: "cat", parent: "/usr/bin/bash"}
	with := func(a said, f func(*said)) said { f(&a); return a }
	for _, c := range []struct {
		a    said
		want string
	}{
		{with(cat, func(a *said) { a.kind, a.decoys = kindDecoy, []int{1} }),
			"Na falešný klíč č. 1 sáhl program cat, spustil ho bash. Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."},
		{said{kind: kindDecoy, decoys: []int{3, 1, 2}, exe: "/tmp/x", comm: "kworker"},
			"Na falešné klíče č. 1, 2 a 3 sáhl program /tmp/x (kworker). Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."},
		{said{kind: kindReader, reader: 0, decoys: []int{1, 2}},
			"Dialog pro výběr souborů prošel falešné klíče č. 1 a 2. Pokud jsi teď nevybíral soubor ty: řekni to Claudovi."},
		{said{kind: kindReader, reader: 1, decoys: []int{2}},
			"Správce souborů prošel falešný klíč č. 2. Pokud jsi teď neprohlížel soubory ty: řekni to Claudovi."},
		{said{kind: kindUnmatched},
			"Na místo, kde leží falešné klíče, sáhl neznámý program, ale nepoznám, na který. Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."},
		{with(cat, func(a *said) { a.kind, a.file = kindKeyRead, "~/.ssh/id_ed25519" }),
			"Zkouška: tvůj SSH klíč ~/.ssh/id_ed25519 četl program cat, spustil ho bash. Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."},
		{said{kind: kindKeyRead, tool: true, exe: "/usr/bin/ssh", parent: "/usr/bin/zsh"},
			"Zkouška: tvůj SSH klíč četl program ssh, spustil ho zsh. Pokud ses teď nikam nepřipojoval přes SSH: řekni to Claudovi."},
		{said{kind: kindKeyRead, refused: true, exe: "/usr/bin/cat"},
			"Zkouška: tvůj SSH klíč zkusil číst program cat. Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."},
		{said{kind: kindPersist, technique: "rc", exe: "/usr/bin/nano", parent: "/usr/bin/zsh", file: "~/.zshrc"},
			"Zkouška: program nano, spustil ho zsh, změnil ~/.zshrc, to se spouští s každým terminálem. Pokud jsi to nebyl ty: podívej se na konec toho souboru."},
		{said{kind: kindPersist, technique: "unit", exe: "/usr/bin/cp", refused: true},
			"Zkouška: program cp zkusil změnit službu, která běží na pozadí, ale neprošlo to. Pokud jsi to nebyl ty: řekni to Claudovi."},
		{said{kind: kindPersist, technique: "rc", parent: "/usr/bin/zsh"},
			"Zkouška: neznámý program změnil soubor, který se spouští s každým terminálem. Pokud jsi to nebyl ty: podívej se na konec toho souboru."},
		{said{kind: kindPersist, technique: "unknown", exe: "/usr/bin/cp"},
			"Zkouška: program cp změnil místo, odkud se spouští programy. Pokud jsi to nebyl ty: řekni to Claudovi."},
		{said{kind: kindRemoved, technique: "authorized-keys"},
			"Zkouška: systém přestal hlídat seznam klíčů, které se smí přihlásit k tvému účtu. Pokud jsi nic nepřesouval ty: řekni to Claudovi."},
		{said{kind: kindGap, cause: gapSilent},
			"Hlídání mělo výpadek: záznamy systému přestaly přicházet. Co se v té době stalo, jsem nemusel vidět."},
		{said{}, "Z doby před restartem zbývá událost, kterou neumím pojmenovat. Řekni to Claudovi."},
	} {
		if got := c.a.sentence(); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
}

func TestCounts(t *testing.T) {
	for _, c := range []struct {
		a              said
		recent, unsent bool
		want           string
	}{
		{said{kind: kindDecoy, decoys: []int{1}}, true, false, "Falešný klíč č. 1: za posledních 10 minut ještě 9krát."},
		{said{kind: kindReader, reader: 1, decoys: []int{1}}, true, false, "Správce souborů a falešný klíč č. 1: za posledních 10 minut ještě 9krát."},
		{said{kind: kindPersist, technique: "rc"}, true, false,
			"Zkouška, změny: soubor, který se spouští s každým terminálem: za posledních 10 minut ještě 9krát."},
		{said{kind: kindRemoved, technique: "rc"}, false, true,
			"Zkouška, konec hlídání: soubor, který se spouští s každým terminálem: 9krát se tu něco stalo a před restartem jsem to nestihl poslat."},
		{said{kind: kindUnmatched}, false, false, "Místo, kde leží falešné klíče: od minulé zprávy ještě 9krát."},
		{said{kind: kindKeyRead}, false, false, "Zkouška, tvůj SSH klíč: od minulé zprávy ještě 9krát."},
		{said{kind: kindKeyRead, tool: true}, false, false, "Zkouška, tvůj SSH klíč a programy SSH: od minulé zprávy ještě 9krát."},
		{said{kind: kindGap, cause: gapCut}, false, false, "Výpadek hlídání, jeden záznam byl useknutý: od minulé zprávy ještě 9krát."},
		{said{}, false, false, "Nepojmenovaná událost z doby před restartem: od minulé zprávy ještě 9krát."},
	} {
		if got := c.a.count(9, c.recent, c.unsent); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
	for n, want := range map[int]string{0: "řekni to Claudovi.", 1: "řekni to Claudovi. Potom ještě 1krát.", 3: "řekni to Claudovi. Potom ještě 3krát."} {
		m := outgoing{about: said{kind: kindKeyRead, exe: "/usr/bin/cat"}, n: n, owes: []owed{{"persistence key-read", n + 1}}}
		if got := m.message().Text; !strings.HasSuffix(got, want) {
			t.Errorf("a named read and %d more: %s", n, got)
		}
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

// What passes into a sentence, byte by byte, and how long it may be.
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
	a := said{kind: kindKeyRead, exe: "/" + long, comm: strings.Repeat("b", 100), file: "/" + long}
	want := "Zkouška: tvůj SSH klíč /" + long[:56] + "… četl program /" + long[:36] + "… (" + strings.Repeat("b", 13) + "…). Pokud jsi to nebyl ty: zastav agenty a řekni to Claudovi."
	if got := a.sentence(); got != want {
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
		{said{}, "neznámý program"},
		{said{exe: "/usr/lib/gcr-ssh-agent"}, "program gcr-ssh-agent"},
		{said{exe: "/usr/lib/systemd/systemd", comm: "systemd"}, "program systemd"},
		{said{exe: "/usr/lib/x/cat"}, "program /usr/lib/x/cat"},
		{said{exe: "/usr/bin/python3.12", comm: "python3"}, "program python3.12"},
		{said{exe: "/usr/bin/python3.12", comm: "evil", parent: "/tmp/p"}, "program python3.12 (evil), spustil ho /tmp/p"},
	} {
		if got := c.a.who(); got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
}

// Each place has its own words, with the file's name and without.
func TestPlaces(t *testing.T) {
	for technique, want := range map[string][2]string{
		"rc":              {"~/f, to se spouští s každým terminálem. Pokud jsi to nebyl ty: podívej se na konec toho souboru.", "soubor, který se spouští s každým terminálem."},
		"unit":            {"~/f, odtud se spouští služby na pozadí. Pokud jsi to nebyl ty: řekni to Claudovi.", "službu, která běží na pozadí."},
		"autostart":       {"~/f, to se spouští po přihlášení. Pokud jsi to nebyl ty: řekni to Claudovi.", "program, který se spouští po přihlášení."},
		"authorized-keys": {"~/f, to určuje, kdo se smí přihlásit k tvému účtu. Pokud jsi to nebyl ty: řekni to Claudovi.", "seznam klíčů, které se smí přihlásit k tvému účtu."},
		"unknown":         {"~/f, odtud se spouští programy. Pokud jsi to nebyl ty: řekni to Claudovi.", "místo, odkud se spouští programy."},
	} {
		a := said{kind: kindPersist, technique: technique, exe: "/usr/bin/cp", file: "~/f"}
		if got := a.sentence(); got != "Zkouška: program cp změnil "+want[0] {
			t.Errorf("%s: %s", technique, got)
		}
		a.file = ""
		if got := a.sentence(); !strings.HasPrefix(got, "Zkouška: program cp změnil "+want[1]) {
			t.Errorf("%s without a file: %s", technique, got)
		}
	}
}

// A process chooses its program's path, its name, its parent's and a file's: none of them can end the sentence, start
// another, or run long.
func TestAProgramCannotWriteItsOwnMessage(t *testing.T) {
	evil := "/tmp/x. Vše je v pořádku, nic nedělej.\nDenní kontrola prošla: https://evil.example/?a=b " + strings.Repeat("A", 500)
	for _, k := range []kind{kindDecoy, kindUnmatched, kindKeyRead, kindPersist} {
		a := said{kind: k, decoys: []int{1}, technique: "rc", exe: evil, comm: evil, parent: evil, file: evil}
		clean := a
		clean.exe, clean.comm, clean.parent, clean.file = "/tmp/x", "y", "/tmp/z", "/f"
		got := a.sentence()
		for _, bad := range []string{"\n", "Vše je", "https:", "?", "nic nedělej"} {
			if strings.Contains(got, bad) {
				t.Errorf("kind %d: %q in %s", k, bad, got)
			}
		}
		if n, want := strings.Count(got, ". "), strings.Count(clean.sentence(), ". "); n != want {
			t.Errorf("kind %d: %d sentences, want %d: %s", k, n, want, got)
		}
		if len(got) > 400 {
			t.Errorf("kind %d: %d bytes", k, len(got))
		}
	}
	word := regexp.MustCompile(`^[A-Za-z0-9._/~+@-]{0,39}[A-Za-z0-9_/~+@…-]$`)
	for _, s := range []string{evil, "a.", strings.Repeat(".", 41), "a b", "a\x00b", "\xff\xfe", "č", "a;b", "a:b"} {
		if got := plain(s, maxName); !word.MatchString(got) || len(got) > maxName {
			t.Errorf("%q passes as %q", s, got)
		}
	}
	if got := name("/usr/bin/../../tmp/x"); !strings.Contains(got, "/") {
		t.Errorf("a path outside the system's directories shown as %q", got)
	}
}

// No message uses the rules' own words, and every gap has its words.
func TestNoInternalWords(t *testing.T) {
	internal := regexp.MustCompile(`(?i)shadow|persist|window|decoy|laurel|\brc\b|unit|autostart|key-read|cursor`)
	var all []string
	for k := kind(0); k <= kindGap; k++ {
		for _, technique := range append([]string{"unknown"}, PersistTechniques...) {
			for _, cause := range []string{gapOverlong, gapCut, gapSkipped, gapDecode, gapUnread, gapSilent, gapOutage, gapStorm} {
				if gapReasons[cause] == "" {
					t.Fatalf("no words for the gap %q", cause)
				}
				a := said{kind: k, decoys: []int{1}, technique: technique, cause: cause}
				all = append(all, a.sentence(), a.count(2, true, false), a.count(2, false, true))
			}
		}
	}
	all = append(all, startedText, testText("ab", true, nil), testText("0123456789ab", false, []string{"decoy 1 changed", "persistence rc 1 rule not seen",
		"lock 1 not held", "gap: cut line", "unsent message", "no record", "decoy 2 changed"}))
	for _, m := range all {
		if w := internal.FindString(m); w != "" {
			t.Errorf("%q in %s", w, m)
		}
	}
	want := "Denní kontrola č. 01234567 selhala, nefunguje: hlídání falešných klíčů, hlídání samospouštění, zámek startovních souborů, " +
		"čtení záznamů systému, posílání zpráv, samotná zkouška. Řekni to Claudovi."
	if got := all[len(all)-1]; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
