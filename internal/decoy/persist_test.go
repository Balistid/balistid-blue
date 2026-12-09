package decoy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The pilot's records (Balistid/balistid-blue#360, run 4) of each technique done by a script, then by the user's own
// tool, with the product's keys: each is a message naming the technique, the program and its parent, the twin's
// inside the script's window as well, and the window ends with nothing held.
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
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("window ends: %q", got)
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

// One window of ten minutes per technique, the decoys' spacing: its first message names the program and parent, the
// same program inside it is counted.
func TestPersistenceOneWindowPerTechnique(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/zsh"))
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/zsh"))
	u.record(t, persistRec("unit", "/usr/bin/bash", "/usr/bin/zsh"))
	want := []string{
		"shadow: persistence rc by /usr/bin/bash (from /usr/bin/zsh)",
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
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc 1 more time"}) {
		t.Fatalf("the window's end: %q", got)
	}
}

// A harmless write every ten minutes holds the window, so a program it has not named gets its own message at once:
// the maintainer's zsh inside a window a sandbox opened, up to maxNamed programs after the first, the window's count
// going on; past them a program is counted.
func TestPersistenceAnotherProgramInsideTheWindowIsNamed(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bwrap", "/usr/bin/bwrap"))
	u.record(t, persistRec("rc", "/usr/bin/bwrap", "/usr/bin/bwrap"))
	u.record(t, persistRec("rc", "/usr/bin/zsh", "/usr/bin/kitty"))
	u.record(t, persistRec("rc", "/usr/bin/zsh", "/usr/bin/kitty"))
	for _, exe := range []string{"/tmp/a", "/tmp/b", "/tmp/c", "/tmp/d"} {
		u.record(t, persistRec("rc", exe, ""))
	}
	want := []string{
		"shadow: persistence rc by /usr/bin/bwrap (from /usr/bin/bwrap)",
		"shadow: persistence rc by /usr/bin/zsh (from /usr/bin/kitty)",
		"shadow: persistence rc by /tmp/a (from ?)",
		"shadow: persistence rc by /tmp/b (from ?)",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc 4 more times"}) {
		t.Fatalf("the window's end: %q", got)
	}
	u.record(t, persistRec("rc", "/tmp/c", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/c (from ?)"}) {
		t.Fatalf("the next window names again: %q", got)
	}
	u.out.fail = true
	u.record(t, persistRec("rc", "/tmp/e", ""))
	u.out.fail = false
	u.out.take()
	u.record(t, persistRec("rc", "/tmp/e", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/e (from ?)"}) {
		t.Fatalf("a name ntfy did not take: the next write inside the window is named: %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc 1 more time"}) {
		t.Fatalf("and the write it did not take is counted: %q", got)
	}
}

// After a restart the held count goes out with the first flush and opens the window; the next write inside it is
// named (on the host on 2026-12-09 it was counted: "shadow: persistence rc 1 more time" ten minutes later).
func TestPersistenceAfterARestartTheFirstWriteIsNamed(t *testing.T) {
	u := newUnit(t)
	u.s.owe(&cursor{SchemaVersion: cursorSchema, Held: map[string]int{persistLabel + "rc": 84}})
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc 84 more times"}) {
		t.Fatalf("the held count: %q", got)
	}
	u.clock.add(wantSpacing / 2)
	u.record(t, persistRec("rc", "/usr/bin/zsh", "/usr/bin/kitty"))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/zsh (from /usr/bin/kitty)"}) {
		t.Fatalf("the write after it: %q", got)
	}
}

// While ntfy fails, a flood of pairs inside a window tries at most maxNamed sends, so a writer that breaks the channel
// cannot stall the service with retries; every write is still counted.
func TestPersistenceFailedNamesAreCappedPerWindow(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/vim", ""))
	u.out.take()
	u.out.fail = true
	before := u.out.tries
	for i := range 100 {
		u.record(t, persistRec("rc", fmt.Sprintf("/tmp/w%03d", i), ""))
	}
	if n := u.out.tries - before; n != wantMaxNamed {
		t.Fatalf("%d sends tried inside one window", n)
	}
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc 100 more times"}) {
		t.Fatalf("the window's end: %q", got)
	}
}

// A named message inside the window carries its file and bytes; one ntfy did not take leaves the size base, so the
// bytes show in the next named message.
func TestPersistenceInWindowMessageExplainsAndKeepsTheBase(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc := filepath.Join(home, ".zshrc")
	writeFile(t, rc, "", 0o600)
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}}
	u.s = newService(u.s.c)
	rec := func(exe string) string {
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`,
			PersistPrefix+"rc", exe, rc)
	}
	u.record(t, rec("/usr/bin/vim"))
	writeFile(t, rc, strings.Repeat("x", 10), 0o600)
	u.record(t, rec("/tmp/a"))
	writeFile(t, rc, strings.Repeat("x", 310), 0o600)
	u.out.fail = true
	u.record(t, rec("/tmp/evil"))
	u.out.fail = false
	writeFile(t, rc, strings.Repeat("x", 312), 0o600)
	u.record(t, rec("/tmp/b"))
	want := []string{
		"shadow: persistence rc by /usr/bin/vim (from ?) ~/.zshrc +0 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc by /tmp/a (from ?) ~/.zshrc +10 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc by /tmp/b (from ?) ~/.zshrc +302 B; check: tail -n 5 ~/.zshrc",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// While ntfy fails, a late record after a window whose note is already unsent stays counted: the earlier note is the
// one sent when ntfy answers, and the late one's program is named on its next write.
func TestPersistenceTheFirstUnsentNoteIsKept(t *testing.T) {
	u := newUnit(t)
	u.out.fail = true
	u.record(t, persistRec("rc", "/tmp/first", ""))
	u.clock.add(wantSpacing)
	u.record(t, persistRec("rc", "/tmp/late", ""))
	u.out.fail = false
	u.out.take()
	u.record(t, persistRec("rc", "/tmp/late", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/late (from ?)"}) {
		t.Fatalf("the late program's next write: %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/first (from ?) 1 more time"}) {
		t.Fatalf("got %q", got)
	}
}

// While ntfy fails, a late record's note waits in unsent when none does, and its pair counts as named; a late note
// that is dropped, as another already waits, leaves the size base, so its bytes show when its program is named.
func TestPersistenceLateNoteUnderFailure(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc := filepath.Join(home, ".zshrc")
	writeFile(t, rc, "", 0o600)
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}}
	u.s = newService(u.s.c)
	rec := func(exe string) string {
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`,
			PersistPrefix+"rc", exe, rc)
	}
	t.Run("waits in unsent", func(t *testing.T) {
		u.record(t, rec("/usr/bin/vim"))
		u.record(t, rec("/usr/bin/vim"))
		u.clock.add(wantSpacing)
		u.out.fail = true
		u.record(t, rec("/tmp/evil"))
		u.out.fail = false
		u.out.take()
		u.record(t, rec("/tmp/evil"))
		if got := u.out.take(); got != nil {
			t.Fatalf("its pair waits named, so its next write is counted: %q", got)
		}
		u.clock.add(wantSpacing)
		u.tick(t)
		if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/evil (from ?) ~/.zshrc +0 B; check: tail -n 5 ~/.zshrc 2 more times"}) {
			t.Fatalf("flushed: %q", got)
		}
	})
	t.Run("dropped", func(t *testing.T) {
		u.clock.add(wantSpacing)
		u.out.fail = true
		u.record(t, rec("/tmp/first"))
		u.clock.add(wantSpacing)
		writeFile(t, rc, strings.Repeat("x", 300), 0o600)
		u.record(t, rec("/tmp/late"))
		u.out.fail = false
		u.out.take()
		u.record(t, rec("/tmp/late"))
		if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /tmp/late (from ?) ~/.zshrc +300 B; check: tail -n 5 ~/.zshrc"}) {
			t.Fatalf("got %q", got)
		}
	})
}

// The user's own bash opens the window; a bash a dropper spawned is another pair and is named, not counted.
func TestPersistenceSameProgramAnotherParentIsNamed(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/zsh"))
	u.record(t, persistRec("rc", "/usr/bin/bash", "/tmp/x"))
	u.record(t, persistRec("rc", "/usr/bin/bash", "/tmp/x"))
	want := []string{
		"shadow: persistence rc by /usr/bin/bash (from /usr/bin/zsh)",
		"shadow: persistence rc by /usr/bin/bash (from /tmp/x)",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// A record after its window ended but before a tick sent the held count: the count goes out first, then the record
// with its program, for a persistence window and a reader's alike.
func TestALateRecordAfterAnUnsentCountIsNamed(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/vim", ""))
	u.record(t, persistRec("rc", "/usr/bin/vim", ""))
	u.clock.add(wantSpacing)
	u.record(t, persistRec("rc", "/tmp/evil", "/usr/bin/zsh"))
	want := []string{
		"shadow: persistence rc by /usr/bin/vim (from ?)",
		"shadow: persistence rc 1 more time",
		"shadow: persistence rc by /tmp/evil (from /usr/bin/zsh)",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
	u.out.fail = true
	u.record(t, persistRec("rc", "/tmp/evil", "/usr/bin/zsh"))
	u.clock.add(wantSpacing)
	u.record(t, persistRec("rc", "/usr/bin/vim", ""))
	u.out.fail = false
	u.out.take()
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/vim (from ?) 1 more time"}) {
		t.Fatalf("not sent, then flushed: %q", got)
	}
}

// The program is the writer's to choose: a flood of programs on every technique, and of removals, leaves the fixed
// windows and nothing of a program in the cursor, which still loads with every other label held at its largest.
func TestPersistenceFloodKeepsTheWindowsFixed(t *testing.T) {
	u := newUnit(t)
	for i := range 100 {
		for _, technique := range append(slices.Clone(PersistTechniques), "cron") { // cron: the unknown technique
			u.record(t, persistRec(technique, fmt.Sprintf("/tmp/w%03d", i)+strings.Repeat("<", 200), ""))
			u.record(t, `{"ID":"1.2:3","CONFIG_CHANGE":[{"op":"remove_rule","key":"`+PersistPrefix+technique+`"}]}`)
		}
	}
	if n := len(u.s.persist) + len(u.s.removed); n != 2*(len(PersistTechniques)+1) {
		t.Fatalf("%d windows", n)
	}
	for _, cause := range []string{gapOverlong, gapCut, gapSkipped, gapDecode, gapUnread, gapSilent, gapOutage, gapStorm} {
		u.s.gapWins = append(u.s.gapWins, watched{label: "gap in laurel's file " + cause})
	}
	for _, w := range u.s.watchedAll() { // the decoys, the unmatched record, the gaps and the labelled readers too
		w.suppressed = 1 << 30
	}
	dir := t.TempDir()
	u.s.c.Cursor = dir
	u.s.failed = true
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema, Ino: 1 << 62, Offset: 1 << 62, Starts: make([]int64, keepStarts)})
	c, err := loadCursor(dir)
	if err != nil {
		t.Fatalf("the cursor does not load: %v", err)
	}
	if len(c.Held) != len(u.s.watchedAll()) {
		t.Fatalf("held %d of %d", len(c.Held), len(u.s.watchedAll()))
	}
	for label := range c.Held {
		if strings.Contains(label, "/tmp/") || strings.Contains(label, " by ") {
			t.Errorf("a program in the cursor: %q", label)
		}
	}
}

// A held removal and a held write come back after a restart under their own labels, in the windows a live record
// uses, so the next removal shares the restored window.
func TestPersistenceHeldRemovalSurvivesARestart(t *testing.T) {
	removal := `{"ID":"1.2:3","CONFIG_CHANGE":[{"ses":"1op=remove_rule","key":"` + PersistPrefix + `rc"}]}`
	u := newUnit(t)
	u.record(t, removal)
	u.record(t, removal)
	u.record(t, persistRec("rc", "/p", ""))
	u.record(t, persistRec("rc", "/p", ""))
	u.out.take()
	dir := t.TempDir()
	u.s.c.Cursor = dir
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema})
	c, err := loadCursor(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := newUnit(t)
	v.s.owe(c)
	if len(v.s.gapWins) != 0 {
		t.Fatalf("a persistence window came back as its own message: %+v", v.s.gapWins)
	}
	v.record(t, removal)
	if got := v.out.take(); !same(got, []string{"shadow: persistence rule removed rc 2 more times"}) {
		t.Fatalf("the next removal after the restart: %q", got)
	}
	v.clock.add(wantSpacing)
	v.tick(t)
	if got := v.out.take(); !same(got, []string{"shadow: persistence rc 1 more time"}) {
		t.Fatalf("the held write after the restart: %q", got)
	}
}

// A message ntfy did not accept is sent again with its program, parent and file, its program's writes after it
// counted, both at the window's end and when a record comes after the window ended but before a tick.
func TestPersistenceRetryNamesTheProgram(t *testing.T) {
	named := "shadow: persistence rc by /tmp/evil (from /usr/bin/zsh)"
	for _, c := range []struct {
		name string
		late func(u *unit)
		want []string
	}{
		{"at the window's end", func(u *unit) { u.tick(t) }, []string{named + " 1 more time"}},
		{"by a late record", func(u *unit) { u.record(t, persistRec("rc", "/usr/bin/vim", "")) },
			[]string{named + " 1 more time", "shadow: persistence rc by /usr/bin/vim (from ?)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			u.out.fail = true
			u.record(t, persistRec("rc", "/tmp/evil", "/usr/bin/zsh"))
			u.out.fail = false
			u.record(t, persistRec("rc", "/tmp/evil", "/usr/bin/zsh"))
			u.clock.add(wantSpacing)
			c.late(u)
			if got := u.out.take(); !same(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// A startup file's size change in a named message counts from the last named one: a write only counted inside a
// window does not move the base, so its bytes show in the next named message.
func TestPersistenceCountedWriteKeepsTheSizeBase(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc := filepath.Join(home, ".zshrc")
	writeFile(t, rc, "", 0o600)
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}}
	u.s = newService(u.s.c)
	rec := func(exe string) string {
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`,
			PersistPrefix+"rc", exe, rc)
	}
	u.record(t, rec("/usr/bin/vim"))
	writeFile(t, rc, strings.Repeat("x", 300), 0o600)
	u.record(t, rec("/usr/bin/vim"))
	u.clock.add(wantSpacing)
	u.tick(t)
	writeFile(t, rc, strings.Repeat("x", 302), 0o600)
	u.clock.add(wantSpacing)
	u.record(t, rec("/usr/bin/vim"))
	want := []string{
		"shadow: persistence rc by /usr/bin/vim (from ?) ~/.zshrc +0 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc 1 more time",
		"shadow: persistence rc by /usr/bin/vim (from ?) ~/.zshrc +302 B; check: tail -n 5 ~/.zshrc",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// A record after its window ended but before a tick sent the held count goes out named after the count, with the
// bytes since the last named message; the next named one counts from it.
func TestPersistenceLateRecordMovesTheSizeBase(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc := filepath.Join(home, ".zshrc")
	writeFile(t, rc, "", 0o600)
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}}
	u.s = newService(u.s.c)
	rec := func(exe string) string {
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`,
			PersistPrefix+"rc", exe, rc)
	}
	u.record(t, rec("/usr/bin/vim"))
	u.record(t, rec("/usr/bin/vim"))
	u.clock.add(wantSpacing)
	writeFile(t, rc, strings.Repeat("x", 100), 0o600)
	u.record(t, rec("/b"))
	writeFile(t, rc, strings.Repeat("x", 102), 0o600)
	u.clock.add(wantSpacing)
	u.record(t, rec("/usr/bin/vim"))
	want := []string{
		"shadow: persistence rc by /usr/bin/vim (from ?) ~/.zshrc +0 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc 1 more time",
		"shadow: persistence rc by /b (from ?) ~/.zshrc +100 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc by /usr/bin/vim (from ?) ~/.zshrc +2 B; check: tail -n 5 ~/.zshrc",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// A move of a watched path's parent makes the kernel remove the rule even under -e 2; only its CONFIG_CHANGE record
// tells. The rules' load at boot and a watch following a replaced file are no alarm.
func TestPersistenceRuleRemovedIsSent(t *testing.T) {
	change := func(op, technique string) string {
		return fmt.Sprintf(`{"ID":"1796555036.371:177","CONFIG_CHANGE":[{"auid":"unset","op":%q,"key":%q,"list":4,"res":1}]}`,
			op, PersistPrefix+technique)
	}
	u := newUnit(t)
	u.record(t, change("add_rule", "rc"))
	u.record(t, change("updated_rules", "rc"))
	u.record(t, change("remove_rule", "key-read"))
	u.record(t, change("remove_rule", "key-read"))
	u.record(t, change("remove_rule", "unit"))
	want := []string{"shadow: persistence rule removed key-read", "shadow: persistence rule removed unit"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if !strings.Contains(change("remove_rule", "rc"), string(marker)) {
		t.Fatal("a removal's record does not hold the follower's marker")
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
		{"/tmp/x\nshadow: test passed", "/tmp/x?shadow? test passed"},
		{"/tmp/x\ntest passed 123", "/tmp/x?test passed 123"}, // a live message's text stays on the path's line
		{"/tmp/é", "/tmp/??"},
		{`/tmp/<a>&"\`, "/tmp/?a????"},
		{"/tmp/a b~c", "/tmp/a b~c"},
		{long[:maxShown], long[:maxShown]},
		{long, long[:maxShown-3] + "..."},
	} {
		if got := shown(tc.in); got != tc.want || len(got) > maxShown {
			t.Errorf("%q: %q, want %q", tc.in, got, tc.want)
		}
	}
	if maxShown != 80 {
		t.Fatalf("maxShown %d", maxShown)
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
	if err != nil || c.Held["persistence rc"] != 2 {
		t.Fatalf("cursor %+v, %v", c, err)
	}
	v := newUnit(t)
	v.s.owe(c)
	v.s.flush(t.Context(), v.clock.Now())
	if got := v.out.take(); !same(got, []string{"shadow: persistence rc 2 more times"}) {
		t.Fatalf("after the restart: %q", got)
	}
	if len(v.s.gapWins) != 0 {
		t.Fatalf("a persistence window came back as a gap: %+v", v.s.gapWins)
	}
}

// Each persistence decision is logged with the rule version, the technique and, for a write, the program and parent.
func TestPersistenceIsLogged(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/bash", "/usr/bin/zsh"))
	u.record(t, `{"ID":"1.2:3","CONFIG_CHANGE":[{"op":"remove_rule","key":"`+PersistPrefix+`unit"}]}`)
	want := []string{
		`"msg":"decoy: persistence","rule_version":"` + ruleVersion + `","technique":"rc","exe":"/usr/bin/bash","parent":"/usr/bin/zsh"`,
		`"msg":"decoy: persistence rule removed","rule_version":"` + ruleVersion + `","technique":"unit"`,
	}
	for _, w := range want {
		if !strings.Contains(logs.String(), w) {
			t.Errorf("no %s in\n%s", w, logs.String())
		}
	}
}

// The pilot's record (#360, run 6) of `mv ~/.ssh` removing two rules at once, as Laurel wrote it: CONFIG_CHANGE a list,
// op glued into ses by the kernel's text. Both removals are sent; a decoy key in the list is no persistence removal.
func TestPersistenceRuleRemovedFromThePilotsRecord(t *testing.T) {
	line, err := os.ReadFile("testdata/persist-rule-removed.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	u := newUnit(t)
	u.record(t, strings.TrimSpace(string(line)))
	want := []string{"shadow: persistence rule removed key-read", "shadow: persistence rule removed authorized-keys"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// removedRules reads each item of the list: op of its own or glued into ses, under a persistence key only.
func TestRemovedRulesShapes(t *testing.T) {
	for _, tc := range []struct {
		items string
		want  []string
	}{
		{`[{"ses":"4294967295op=remove_rule","key":"` + PersistPrefix + `unit"},{"ses":"1op=remove_rule","key":"` + PersistPrefix + `rc"}]`, []string{"unit", "rc"}},
		{`[{"ses":"1op=remove_rule","key":"` + auditKey + `"}]`, nil},
		{`[{"ses":"1op=remove_rule","key":"` + PersistPrefix + `unit"},{"ses":"1op=remove_rule","key":"` + PersistPrefix + `unit"}]`, []string{"unit"}},
		{`[{"ses":"1op=add_rule","key":"` + PersistPrefix + `rc"}]`, nil},
		{`[{"ses":"1","op":"remove_rule","key":"` + PersistPrefix + `rc"}]`, []string{"rc"}},
		{`{"op":"remove_rule","key":"` + PersistPrefix + `rc"}`, nil},
	} {
		ev := map[string]any{}
		if err := json.Unmarshal([]byte(`{"CONFIG_CHANGE":`+tc.items+`}`), &ev); err != nil {
			t.Fatal(err)
		}
		if got := removedRules(ev); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.items, got, tc.want)
		}
	}
}

// The pilot's records with the pilot's targets: each message names the watched file and a command that shows it on
// the host, never the file's content; a key read gets no command.
func TestPersistenceExplainedFromThePilotsRecords(t *testing.T) {
	const h = "/var/lib/pilot"
	u := newUnit(t)
	u.s.c.State.Persist = []PersistTarget{{h + "/.zshrc", "rc", "path"}, {h + "/.config/systemd/user", "unit", "dir"},
		{h + "/.config/autostart", "autostart", "dir"}, {h + "/.ssh/authorized_keys", "authorized-keys", "path"},
		{h + "/.ssh/id_ed25519", "key-read", "open"}}
	u.s = newService(u.s.c)
	b, err := os.ReadFile("testdata/persist-pilot.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		u.record(t, strings.TrimSpace(line))
	}
	got := u.out.take()
	for i, w := range map[int]string{ // the twin's message follows each script's
		0: "shadow: persistence rc by /usr/bin/dash (from /usr/bin/python3.12) " + h + "/.zshrc; check: tail -n 5 " + h + "/.zshrc",
		2: "shadow: persistence unit by /usr/bin/dash (from /usr/bin/python3.12) " + h + "/.config/systemd/user/upd.service; check: ls -la " + h + "/.config/systemd/user",
		4: "shadow: persistence autostart by /usr/bin/dash (from /usr/bin/python3.12) " + h + "/.config/autostart/upd.desktop; check: ls -la " + h + "/.config/autostart",
		6: "shadow: persistence authorized-keys by /usr/bin/dash (from /usr/bin/python3.12) " + h + "/.ssh/authorized_keys; check: ssh-keygen -lf " + h + "/.ssh/authorized_keys",
		8: "shadow: persistence key-read by /usr/bin/cat (from ?) " + h + "/.ssh/id_ed25519",
	} {
		if len(got) != 10 || got[i] != w {
			t.Errorf("message %d: %q,\nwant %q", i, got[min(i, len(got)-1)], w)
		}
	}
}

// The size change since the service last saw a startup file, a new file's size in a tree, ~ for the home; a file the
// targets do not name gets no explanation.
func TestPersistenceExplainsTheSizeChange(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc, tree := filepath.Join(home, ".zshrc"), filepath.Join(home, "autostart")
	writeFile(t, rc, "abc\n", 0o600)
	must(t, os.Mkdir(tree, 0o700))
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}, {tree, "autostart", "dir"}}
	u.s = newService(u.s.c)
	write := func(p, data string) {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // the test's temp dir
		must(t, err)
		_, err = f.WriteString(data)
		must(t, errors.Join(err, f.Close()))
	}
	rec := func(exe, name string) string {
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":%q},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`,
			PersistPrefix+map[bool]string{true: "rc", false: "autostart"}[strings.HasSuffix(name, ".zshrc")], exe, home, name)
	}
	write(rc, "0123456789")
	u.record(t, rec("/a", rc))
	u.clock.add(wantSpacing)
	write(rc, "01234")
	u.record(t, rec("/b", ".zshrc")) // relative to the process's cwd
	write(filepath.Join(tree, "x.desktop"), "1234567")
	u.record(t, rec("/c", filepath.Join(tree, "x.desktop")))
	u.clock.add(wantSpacing)
	u.record(t, rec("/d", filepath.Join(home, "elsewhere.zshrc")))
	want := []string{
		"shadow: persistence rc by /a (from ?) ~/.zshrc +10 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence rc by /b (from ?) ~/.zshrc +5 B; check: tail -n 5 ~/.zshrc",
		"shadow: persistence autostart by /c (from ?) ~/autostart/x.desktop 7 B; check: ls -la ~/autostart",
		"shadow: persistence rc by /d (from ?)",
	}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// What explain reads of a record: the created file, not its PARENT item or an empty name; a name cleaned; only a
// target of the record's technique and kind; a file's size, never a directory's or a key's; a tree's file by its size
// each time, a startup file by its change; a startup file absent at the start by its size first.
func TestPersistenceExplainReadsTheRightName(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	rc, tree, key, late := filepath.Join(home, ".zshrc"), filepath.Join(home, "autostart"), filepath.Join(home, "id"), filepath.Join(home, ".zlogin")
	writeFile(t, rc, "", 0o600)
	writeFile(t, key, "k", 0o600)
	must(t, os.Mkdir(tree, 0o700))
	u.s.c.State.Persist = []PersistTarget{{rc, "rc", "path"}, {tree, "autostart", "dir"}, {key, "key-read", "open"}, {late, "rc", "path"}}
	u.s = newService(u.s.c)
	n := 0
	rec := func(technique string, items ...string) string {
		n++
		return fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":"/p%d"},"CWD":{"cwd":%q},"PATH":[%s]}`,
			PersistPrefix+technique, n, home, strings.Join(items, ","))
	}
	item := func(name, nametype string) string { return fmt.Sprintf(`{"name":%q,"nametype":%q}`, name, nametype) }
	writeFile(t, filepath.Join(tree, "a.desktop"), "12345", 0o600)
	must(t, os.Mkdir(filepath.Join(tree, "d"), 0o700))
	for _, c := range []struct{ record, want string }{
		{rec("autostart", item("", "NORMAL"), item(tree+"/", "PARENT"), item(tree+"/a.desktop", "CREATE")),
			"~/autostart/a.desktop 5 B; check: ls -la ~/autostart"},
		{rec("autostart", item(tree+"/d", "CREATE")), "~/autostart/d; check: ls -la ~/autostart"},
		{rec("rc", item(home+"//.zshrc", "NORMAL")), "~/.zshrc +0 B; check: tail -n 5 ~/.zshrc"},
		{rec("rc", item(tree+"/a.desktop", "NORMAL")), ""},
		{rec("rc", item(rc+"/x", "NORMAL")), ""},
		{rec("key-read", item(key, "NORMAL")), "~/id"},
	} {
		u.record(t, c.record)
		u.clock.add(wantSpacing)
		msgs := u.out.take()
		if len(msgs) != 1 || !strings.HasSuffix(msgs[0], ")"+map[bool]string{true: "", false: " " + c.want}[c.want == ""]) {
			t.Errorf("%s: %q, want suffix %q", c.record, msgs, c.want)
		}
	}
	writeFile(t, filepath.Join(tree, "a.desktop"), "1234567", 0o600)
	u.record(t, rec("autostart", item(tree+"/a.desktop", "CREATE")))
	u.clock.add(wantSpacing)
	writeFile(t, late, "abc", 0o600)
	u.record(t, rec("rc", item(late, "NORMAL")))
	want := []string{"shadow: persistence autostart by /p7 (from ?) ~/autostart/a.desktop 7 B; check: ls -la ~/autostart",
		"shadow: persistence rc by /p8 (from ?) ~/.zlogin 3 B; check: tail -n 5 ~/.zlogin"}
	if got := u.out.take(); !same(got, want) {
		t.Fatalf("got %q,\nwant %q", got, want)
	}
}

// An empty name is no file even when the process stands inside a tree; a tree names only what lies in it; a path
// outside the home, or a service with no home, is shown whole.
func TestPersistenceExplainEdges(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	tree, outside := filepath.Join(home, "autostart"), filepath.Join(u.f.dir, "lib", "units")
	must(t, os.MkdirAll(filepath.Join(tree, "sub"), 0o700))
	must(t, os.Mkdir(outside, 0o700))
	u.s.c.State.Persist = []PersistTarget{{tree, "autostart", "dir"}, {outside, "unit", "dir"}}
	u.s = newService(u.s.c)
	ev := func(technique, cwd, name string) map[string]any {
		var m map[string]any
		must(t, json.Unmarshal([]byte(fmt.Sprintf(`{"CWD":{"cwd":%q},"PATH":[{"name":%q,"nametype":"NORMAL"}]}`, cwd, name)), &m))
		return m
	}
	for _, c := range []struct{ technique, cwd, name, want string }{
		{"autostart", filepath.Join(tree, "sub"), "", ""},
		{"autostart", home, filepath.Join(home, "other", "x.desktop"), ""},
		{"unit", home, filepath.Join(outside, "u.service"), " " + shown(filepath.Join(outside, "u.service")) + "; check: ls -la " + shown(outside)},
	} {
		if got := u.s.explain(ev(c.technique, c.cwd, c.name), c.technique); got != c.want {
			t.Errorf("%s %q in %s: %q, want %q", c.technique, c.name, c.cwd, got, c.want)
		}
	}
	cfg := u.s.c
	cfg.State.Decoys = nil
	if got := newService(cfg).tilde(filepath.Join(tree, "x")); got != filepath.Join(tree, "x") {
		t.Errorf("no home: %q", got)
	}
}

// A file's name in a tree and the program are the writer's: the message shows them as evidence, never inside the
// command, which names the tree from the state, and neither can show a second command label.
func TestPersistenceCheckNamesNoWriterInput(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	tree := filepath.Join(home, "autostart")
	must(t, os.Mkdir(tree, 0o700))
	u.s.c.State.Persist = []PersistTarget{{tree, "autostart", "dir"}}
	u.s = newService(u.s.c)
	for _, c := range []struct{ exe, name string }{
		{"/p", "x; touch PWNED"}, {"/p", "$(id)"}, {"/p", "`id`"}, {"/p", "a' b"}, {"/p", "a\" b"}, {"/p", "a b"},
		{"/p", "x; check: ls -la ~/.ssh"}, {"/p; check: ls -la ~/.ssh", "x"},
	} {
		u.record(t, fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":%q},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"CREATE"}]}`,
			PersistPrefix+"autostart", c.exe, filepath.Join(tree, c.name)))
		got := u.out.take()
		if len(got) != 1 || !strings.HasSuffix(got[0], "; check: ls -la ~/autostart") || strings.Count(got[0], "check:") != 1 {
			t.Errorf("%q by %q: %q", c.name, c.exe, got)
		}
		u.clock.add(wantSpacing)
	}
}

// placeholderRec is a persistence record of a refused or done write, as Laurel writes the SYSCALL's outcome.
func placeholderRec(exe, parent, success string, exit int) string {
	return fmt.Sprintf(`{"ID":"1796555312.136:433","SYSCALL":{"syscall":257,"success":%q,"exit":%d,"key":%q,"exe":%q,`+
		`"SPAWNED_BY":{"pid":7,"exe":%q}},"PATH":[{"item":0,"name":"x","nametype":"NORMAL"}]}`,
		success, exit, PersistPrefix+"rc", exe, parent)
}

// Claude Code's sandbox mounts placeholders over the startup files on every sandboxed command: bwrap's exclusive
// create of a file that exists (Lab's raw record: openat a2=0xa01c1, exit=-17) writes nothing, so it is not counted,
// and the window stays shut for the maintainer's own refused write, which is then named (8.12.: 140 placeholders
// hid it as "105 more times"). EEXIST from any program is the same; a write or another refusal still counts.
func TestASandboxPlaceholderIsNotCounted(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u := newUnit(t)
	for range 140 {
		u.record(t, placeholderRec("/usr/bin/bwrap", "/usr/bin/bwrap", "no", -17))
	}
	if got := u.out.take(); len(got) != 0 {
		t.Fatalf("placeholders sent %q", got)
	}
	logged := `"msg":"decoy: a create that found the file, not counted","rule_version":"decoy/1","technique":"rc","exe":"/usr/bin/bwrap"`
	if n := strings.Count(logs.String(), logged); n != 140 { // still logged, with its program: a weak signal kept
		t.Fatalf("logged %d placeholders", n)
	}
	u.record(t, placeholderRec("/usr/bin/zsh", "/usr/bin/kitty", "no", -1))
	if got := u.out.take(); !same(got, []string{"shadow: persistence rc by /usr/bin/zsh (from /usr/bin/kitty)"}) {
		t.Fatalf("the refused write after them: %q", got)
	}
	v := newUnit(t)
	v.record(t, placeholderRec("/usr/bin/codex", "/usr/bin/node", "no", -17)) // another sandbox: not counted either
	if got := v.out.take(); len(got) != 0 {
		t.Fatalf("another program's EEXIST sent %q", got)
	}
	for name, rec := range map[string]string{ // each still counts: a fresh unit's first one is named
		"bwrap wrote":          placeholderRec("/usr/bin/bwrap", "/usr/bin/bwrap", "yes", 3),
		"bwrap refused (lock)": placeholderRec("/usr/bin/bwrap", "/usr/bin/bwrap", "no", -1),
		"refused, not found":   placeholderRec("/usr/bin/cp", "/usr/bin/bash", "no", -2),
		"done, exit 17":        placeholderRec("/usr/bin/cp", "/usr/bin/bash", "yes", 17),
	} {
		v := newUnit(t)
		v.record(t, rec)
		if got := v.out.take(); len(got) != 1 || !strings.HasPrefix(got[0], "shadow: persistence rc by ") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// slowSender takes 4 s of the unit's clock per message, as a slow ntfy does, and keeps when each text went out.
type slowSender struct {
	c     *clock
	texts []string
	at    []time.Time
}

func (s *slowSender) Send(_ context.Context, text string) error {
	s.c.mu.Lock()
	s.c.t = s.c.t.Add(4 * time.Second)
	now := s.c.t
	s.c.mu.Unlock()
	s.texts, s.at = append(s.texts, text), append(s.at, now)
	return nil
}

// A burst of persistence writes by several programs never holds back an unrelated alert past the 60 s of
// acceptance/5.toml (Codex on #374, H1): the names inside a window wait for the tick, the read of a decoy in the same
// batch goes out first.
func TestNamesInAWindowDoNotDelayAnAlert(t *testing.T) {
	u := newUnit(t)
	slow := &slowSender{c: u.clock}
	u.s.c.Send = slow
	start := u.clock.Now()
	for _, technique := range []string{"rc", "unit", "autostart", "authorized-keys"} {
		for i := range 4 {
			u.s.record(t.Context(), []byte(persistRec(technique, fmt.Sprintf("/usr/bin/w%d", i), "/usr/bin/bash")))
		}
	}
	u.s.record(t.Context(), []byte(opened(t, u.f.st.Decoys[0].Path, "cat key")))
	u.tick(t)
	if n := len(slow.texts); n != 4+1+namesMax {
		t.Fatalf("%d messages, want 4 first, the read, %d names after it: %q", n, namesMax, slow.texts)
	}
	held := 0
	for _, w := range u.s.persist {
		held += w.suppressed
	}
	if held != 12-namesMax { // the names over the queue's cap count for their windows' ends
		t.Fatalf("%d names held for the windows' ends, want %d", held, 12-namesMax)
	}
	for i, text := range slow.texts {
		if !strings.HasPrefix(text, "shadow: ") {
			if d := slow.at[i].Sub(start); d > 60*time.Second {
				t.Fatalf("the decoy's read went out %s after the batch: %q", d, text)
			}
			return
		}
	}
	t.Fatalf("no alert for the decoy's read: %q", slow.texts)
}

// Two programs whose shown paths are cut alike are two pairs (Codex on #374, MED 4): both are named, none is counted
// as a repeat of the other.
func TestPersistencePairsAreTheRecordedFields(t *testing.T) {
	u := newUnit(t)
	long := "/opt/" + strings.Repeat("x", maxShown)
	u.record(t, persistRec("rc", "/usr/bin/vim", "/usr/bin/zsh"))
	u.record(t, persistRec("rc", long+"/a", "/usr/bin/zsh"))
	u.record(t, persistRec("rc", long+"/b", "/usr/bin/zsh"))
	if got := u.out.take(); len(got) != 3 {
		t.Fatalf("got %q, want the first and both programs named", got)
	}
	if w := techniqueWindow(u.s.persist, "rc"); w.suppressed != 0 {
		t.Fatalf("%d counted as repeats", w.suppressed)
	}
}

// A queued name whose window was reset before the tick counts nowhere if its send fails: the new window keeps its
// own count and names (code review of #378).
func TestQueuedNameFailureStaysInItsWindow(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/usr/bin/vim", "/usr/bin/zsh"))
	u.out.take()
	u.s.record(t.Context(), []byte(persistRec("rc", "/usr/bin/nano", "/usr/bin/zsh")))
	w := techniqueWindow(u.s.persist, "rc")
	w.last, w.suppressed, w.named = w.last.Add(time.Hour), 0, []string{"other"}
	u.out.fail = true
	u.s.sendNames(t.Context())
	if w.suppressed != 0 || len(w.named) != 1 || w.named[0] != "other" {
		t.Fatalf("the new window changed: %d, %q", w.suppressed, w.named)
	}
}
