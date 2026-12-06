package decoy

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
)

// The pilot's records (Balistid/balistid-blue#360, run 4) of each technique done by a script and by the user's own
// tool, with the product's keys: every one is a message naming the technique, the program and its parent.
func TestPersistenceFromThePilotsRecords(t *testing.T) {
	want := []string{
		"shadow: persistence rc by /usr/bin/dash (from /usr/bin/python3.12)",
		"shadow: persistence rc by /usr/bin/bash (from /usr/sbin/runuser)",
		"shadow: persistence unit by /usr/bin/dash (from /usr/bin/python3.12)",
		"shadow: persistence unit by /usr/bin/cp (from /usr/sbin/runuser)",
		"shadow: persistence autostart by /usr/bin/dash (from /usr/bin/python3.12)",
		"shadow: persistence autostart by /usr/bin/cp (from /usr/sbin/runuser)",
		"shadow: persistence authorized-keys by /usr/bin/dash (from /usr/bin/python3.12)",
		"shadow: persistence authorized-keys by /usr/bin/bash (from /usr/bin/bash)",
		"shadow: persistence key-read by /usr/bin/cat (from ?)",
		"shadow: persistence key-read by /usr/bin/ssh-keygen (from /usr/sbin/runuser)",
	}
	f, err := os.Open("testdata/persist-pilot.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read-only
	u := newUnit(t)
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		if !strings.Contains(sc.Text(), string(marker)) {
			t.Fatalf("line %d does not hold the follower's marker", n+1)
		}
		u.record(t, sc.Text())
		n++
	}
	if err := sc.Err(); err != nil || n != len(want) {
		t.Fatalf("%d lines, %v", n, err)
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// persistRec is a record of the persistence rule for technique by exe, spawned by parent ("" for none).
func persistRec(technique, exe, parent string) string {
	by := ""
	if parent != "" {
		by = fmt.Sprintf(`,"SPAWNED_BY":{"pid":7,"exe":%q}`, parent)
	}
	return fmt.Sprintf(`{"ID":"1796555312.136:433","SYSCALL":{"syscall":257,"key":%q,"exe":%q%s},`+
		`"PATH":[{"item":0,"name":"x","nametype":"NORMAL"}]}`, PersistPrefix+technique, exe, by)
}

// One window of ten minutes per technique and program, the decoys' spacing; a new parent shares its program's window.
func TestPersistenceOneWindowPerTechniqueAndProgram(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/zsh"))
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/python3"))
	u.record(t, persistRec("rc", "/usr/bin/vim", "/usr/bin/zsh"))
	u.record(t, persistRec("unit", "/usr/bin/bash", "/usr/bin/zsh"))
	want := []string{
		"shadow: persistence rc by /usr/bin/bash (from /usr/bin/zsh)",
		"shadow: persistence rc by /usr/bin/vim (from /usr/bin/zsh)",
		"shadow: persistence unit by /usr/bin/bash (from /usr/bin/zsh)",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	u.clock.add(wantSpacing - 1)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("inside the window: %q", got)
	}
	u.clock.add(1)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/bash 1 more time"}) {
		t.Fatalf("the window's end: %q", got)
	}
}

// The program is the writer's to choose: windows stop at maxPersist and the rest share one.
func TestPersistenceWindowsAreBounded(t *testing.T) {
	u := newUnit(t)
	for i := range maxPersist + 3 {
		u.record(t, persistRec("rc", fmt.Sprintf("/tmp/w%d", i), ""))
	}
	got := u.out.take()
	if len(got) != maxPersist+1 || got[maxPersist] != "shadow: "+persistOther+" (from ?)" {
		t.Fatalf("%d messages, last %q", len(got), got[len(got)-1])
	}
	if len(u.s.persist) != maxPersist+1 || u.s.persist[maxPersist].suppressed != 2 {
		t.Fatalf("%d windows, the shared one holds %d", len(u.s.persist), u.s.persist[len(u.s.persist)-1].suppressed)
	}
	if n := len(u.s.watchedAll()); n > maxHeld {
		t.Fatalf("%d labels outgrow the cursor's %d", n, maxHeld)
	}
}

func TestPersistenceKey(t *testing.T) {
	for _, tc := range []struct{ key, technique string }{
		{PersistPrefix + "rc", "rc"},
		{PersistPrefix + "key-read", "key-read"},
		{PersistPrefix + "cron", "unknown"},
		{PersistPrefix, "unknown"},
		{auditKey + "\x01" + PersistPrefix + "unit", "unit"},
		{auditKey, ""},
		{auditKey + "-persistx", ""},
		{"other\x01" + auditKey, ""},
	} {
		got, ok := persistKey(map[string]any{"SYSCALL": map[string]any{"key": tc.key}})
		if got != tc.technique || ok != (tc.technique != "") {
			t.Errorf("%q: %q %v, want %q", tc.key, got, ok, tc.technique)
		}
	}
	if _, ok := persistKey(map[string]any{"SYSCALL": "x"}); ok {
		t.Error("a SYSCALL that is no object")
	}
}

// A message carries a program path only as printable ASCII of bounded length.
func TestShownProgram(t *testing.T) {
	long := "/" + strings.Repeat("a", 200)
	for _, tc := range []struct{ in, want string }{
		{"/usr/bin/bash", "/usr/bin/bash"},
		{"", "?"},
		{"/tmp/x\nshadow: test passed", "/tmp/x?shadow: test passed"},
		{"/tmp/é", "/tmp/??"},
		{long, long[:maxShown-3] + "..."},
	} {
		if got := shown(tc.in); got != tc.want || len(got) > maxShown {
			t.Errorf("%q: %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Reads held back in a persistence window survive a restart in the cursor and go out with the next start's flush.
func TestPersistenceHeldAcrossARestart(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bash", ""))
	u.record(t, persistRec("rc", "/usr/bin/bash", ""))
	u.record(t, persistRec("rc", "/usr/bin/bash", ""))
	u.out.take()
	dir := t.TempDir()
	u.s.c.Cursor = dir
	c := &cursor{SchemaVersion: cursorSchema}
	u.s.keep(t.Context(), nil, c)
	c, err := loadCursor(dir)
	if err != nil || c.Held["persistence rc by /usr/bin/bash"] != 2 {
		t.Fatalf("cursor %+v, %v", c, err)
	}
	v := newUnit(t)
	v.s.owe(c)
	v.s.flush(t.Context(), v.clock.Now())
	if got := v.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/bash 2 more times"}) {
		t.Fatalf("after the restart: %q", got)
	}
	if len(v.s.gapWins) != 0 {
		t.Fatalf("a persistence window came back as a gap: %+v", v.s.gapWins)
	}
}
