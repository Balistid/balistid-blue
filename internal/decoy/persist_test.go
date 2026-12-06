package decoy

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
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

// The program is the writer's to choose: windows stop at maxPersist and the rest share the technique's; a program
// named like the shared window gets a window of its own.
func TestPersistenceWindowsAreBounded(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistRec("rc", "/tmp/a by <other programs>", ""))
	for i := range maxPersist + 2 {
		u.record(t, persistRec("rc", fmt.Sprintf("/tmp/w%d", i), ""))
	}
	got := u.out.take()
	if len(got) != maxPersist+1 || got[0] != "shadow: persistence rc by /tmp/a by ?other programs? (from ?)" ||
		got[maxPersist] != "shadow: persistence rc by <other programs> (from ?)" {
		t.Fatalf("%d messages: %q", len(got), got)
	}
	if len(u.s.persist) != maxPersist+1 || u.s.persist[maxPersist].suppressed != 2 {
		t.Fatalf("%d windows, the shared one holds %d", len(u.s.persist), u.s.persist[len(u.s.persist)-1].suppressed)
	}
}

// A window that ended and holds nothing is reused, so a technique is named again after the cap was reached once.
func TestPersistenceEndedWindowsAreReused(t *testing.T) {
	u := newUnit(t)
	for i := range maxPersist {
		u.record(t, persistRec("rc", fmt.Sprintf("/tmp/w%d", i), ""))
	}
	u.out.take()
	u.clock.add(wantSpacing)
	u.tick(t)
	u.record(t, persistRec("authorized-keys", "/usr/bin/python3", ""))
	if got := u.out.take(); !same(got, []string{"shadow: persistence authorized-keys by /usr/bin/python3 (from ?)"}) {
		t.Fatalf("after the windows ended: %q", got)
	}
	if len(u.s.persist) != maxPersist {
		t.Fatalf("%d windows", len(u.s.persist))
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
		{"/tmp/x\nshadow: test passed", "/tmp/x?shadow: test passed"},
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

// The longest labels a writer can make, in every window there is, with every other label held: the cursor still loads
// after a restart, so a flood of program names cannot cost the service its place in Laurel's file.
func TestPersistenceCursorAtItsLongestLoads(t *testing.T) {
	u := newUnit(t)
	for i := range maxPersist {
		exe := fmt.Sprintf("/%02d", i) + strings.Repeat("<", 200)
		u.record(t, persistRec("authorized-keys", exe, ""))
		u.record(t, persistRec("authorized-keys", exe, ""))
	}
	for _, technique := range append(slices.Clone(PersistTechniques), "cron") { // cron: the unknown technique's window
		u.record(t, persistRec(technique, "/x", ""))
		u.record(t, persistRec(technique, "/x", ""))
	}
	if len(u.s.persist) != maxPersist+len(PersistTechniques)+1 {
		t.Fatalf("%d windows", len(u.s.persist))
	}
	for i := range u.s.decoys {
		u.s.decoys[i].suppressed = 1 << 30
	}
	u.s.unmatched.suppressed = 1 << 30
	for _, cause := range []string{gapOverlong, gapCut, gapSkipped, gapDecode, gapUnread, gapSilent, gapOutage, gapStorm} {
		u.s.gapWins = append(u.s.gapWins, watched{label: "gap in laurel's file " + cause, suppressed: 1 << 30})
	}
	dir := t.TempDir()
	u.s.c.Cursor = dir
	u.s.failed = true
	u.s.keep(t.Context(), nil, &cursor{SchemaVersion: cursorSchema, Ino: 1 << 62, Offset: 1 << 62, Starts: make([]int64, keepStarts)})
	c, err := loadCursor(dir)
	if err != nil {
		t.Fatalf("the cursor at its longest does not load: %v", err)
	}
	if len(c.Held) != len(u.s.watchedAll()) {
		t.Fatalf("held %d of %d", len(c.Held), len(u.s.watchedAll()))
	}
}

// Held persistence labels past the cap add up in the technique's shared window on a restart; none overwrites another.
func TestPersistenceHeldPastTheCapAddUp(t *testing.T) {
	held := map[string]int{"persistence rc" + otherSuffix: 5}
	for i := range maxPersist + 2 {
		held[fmt.Sprintf("persistence rc by /w%02d", i)] = 1
	}
	u := newUnit(t)
	u.s.owe(&cursor{Held: held})
	total := 0
	for _, w := range u.s.persist {
		total += w.suppressed
	}
	if len(u.s.persist) != maxPersist+1 || total != 5+maxPersist+2 {
		t.Fatalf("%d windows holding %d", len(u.s.persist), total)
	}
}

// The caps, written apart from their constants, so a changed constant fails a test.
func TestPersistenceCaps(t *testing.T) {
	if maxPersist != 12 || maxShown != 80 {
		t.Fatalf("maxPersist %d, maxShown %d", maxPersist, maxShown)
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

// Past the cap, a window is reused only when it is its own, its period ended and it holds nothing; else the record
// goes to the technique's shared window, wherever that is in the list.
func TestPersistenceReuseTakesOnlyEndedEmptyOwnWindows(t *testing.T) {
	sharedRc := "shadow: persistence rc by <other programs> (from ?)"
	t.Run("busy or shared windows are not reused", func(t *testing.T) {
		u := newUnit(t)
		for i := range maxPersist + 1 {
			u.record(t, persistRec("rc", fmt.Sprintf("/w%d", i), ""))
		}
		u.clock.add(wantSpacing)
		u.tick(t)
		for i := range maxPersist { // the own windows busy again, empty; the shared one ended and empty
			u.record(t, persistRec("rc", fmt.Sprintf("/w%d", i), ""))
		}
		u.out.take()
		u.record(t, persistRec("rc", "/new", ""))
		if got := u.out.take(); !same(got, []string{sharedRc}) {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("ended windows holding reads are not reused", func(t *testing.T) {
		u := newUnit(t)
		for i := range maxPersist {
			u.record(t, persistRec("rc", fmt.Sprintf("/w%d", i), ""))
			u.record(t, persistRec("rc", fmt.Sprintf("/w%d", i), ""))
		}
		u.out.take()
		u.clock.add(wantSpacing) // ended, no tick sent the held reads
		u.record(t, persistRec("rc", "/new", ""))
		if got := u.out.take(); !same(got, []string{sharedRc}) || len(u.s.persist) != maxPersist+1 {
			t.Fatalf("got %q, %d windows", got, len(u.s.persist))
		}
	})
	t.Run("a shared window first in the list", func(t *testing.T) {
		u := newUnit(t)
		u.s.owe(&cursor{Held: map[string]int{"persistence rc" + otherSuffix: 1}})
		for i := range maxPersist + 1 {
			u.record(t, persistRec("rc", fmt.Sprintf("/w%d", i), ""))
		}
		got := u.out.take()
		if len(u.s.persist) != maxPersist+1 || got[len(got)-1] != "shadow: persistence rc by <other programs> 2 more times" {
			t.Fatalf("%d windows, last %q", len(u.s.persist), got[len(got)-1])
		}
	})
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
	for i, w := range map[int]string{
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
	write(rc, "01234")
	u.record(t, rec("/b", ".zshrc")) // relative to the process's cwd
	write(filepath.Join(tree, "x.desktop"), "1234567")
	u.record(t, rec("/c", filepath.Join(tree, "x.desktop")))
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
		msgs := u.out.take()
		if len(msgs) != 1 || !strings.HasSuffix(msgs[0], ")"+map[bool]string{true: "", false: " " + c.want}[c.want == ""]) {
			t.Errorf("%s: %q, want suffix %q", c.record, msgs, c.want)
		}
	}
	writeFile(t, filepath.Join(tree, "a.desktop"), "1234567", 0o600)
	u.record(t, rec("autostart", item(tree+"/a.desktop", "CREATE")))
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

// A file's name in a tree is the writer's: the message shows it as evidence, never inside the command, which names
// the tree from the state (Codex F5 on #361).
func TestPersistenceCheckNamesNoWriterInput(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	tree := filepath.Join(home, "autostart")
	must(t, os.Mkdir(tree, 0o700))
	u.s.c.State.Persist = []PersistTarget{{tree, "autostart", "dir"}}
	u.s = newService(u.s.c)
	for _, name := range []string{"x; touch PWNED", "$(id)", "`id`", "a' b", "a\" b", "a b"} {
		u.record(t, fmt.Sprintf(`{"ID":"1.2:3","SYSCALL":{"key":%q,"exe":"/p"},"CWD":{"cwd":"/"},"PATH":[{"name":%q,"nametype":"CREATE"}]}`,
			PersistPrefix+"autostart", filepath.Join(tree, name)))
		got := u.out.take()
		if len(got) != 1 || !strings.HasSuffix(got[0], "; check: ls -la ~/autostart") {
			t.Errorf("%q: %q", name, got)
		}
		u.clock.add(wantSpacing)
	}
}

// A removed rule is named as a removal even after the program windows are full (Codex F6 on #361), and its window
// is held in the cursor like any other.
func TestPersistenceRemovalAfterFullWindows(t *testing.T) {
	u := newUnit(t)
	u.s.c.Cursor = t.TempDir()
	for i := range maxPersist + 1 {
		u.record(t, persistRec("rc", fmt.Sprintf("/p%d", i), ""))
	}
	u.out.take()
	removal := func() string {
		return `{"ID":"1.2:3","CONFIG_CHANGE":[{"ses":"1op=remove_rule","key":"` + PersistPrefix + `rc"}]}`
	}
	u.record(t, removal())
	if got := u.out.take(); !same(got, []string{"shadow: persistence rule removed rc"}) {
		t.Fatalf("got %q", got)
	}
	u.record(t, removal())
	var c cursor
	u.s.keep(t.Context(), nil, &c)
	if c.Held["persistence rule removed rc"] != 1 {
		t.Fatalf("held %v", c.Held)
	}
}
