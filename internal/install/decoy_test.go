package install

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

const fakeHome = "/home/user"

var wantDecoyCmds = []string{"/usr/bin/systemd-sysusers /etc/sysusers.d/balistid-decoy.conf",
	"/usr/bin/systemd-tmpfiles --create /etc/tmpfiles.d/balistid-decoy.conf",
	"/usr/bin/systemctl daemon-reload",
	"/usr/bin/systemctl enable -- balistid-decoy.service",
	"/usr/bin/systemctl enable -- auditd.service"}

// decoyFiles is a release of the decoy component as release.py would bundle it, with the real tmpfiles.conf.
func decoyFiles(signers []byte) map[string][]byte {
	files := map[string][]byte{signersName: signers}
	for _, f := range decoyTable {
		if f.name != signersName {
			files[f.name] = []byte(f.name + " of the decoy release\n")
		}
	}
	b, err := os.ReadFile("../../deploy/decoy/tmpfiles.conf")
	if err != nil {
		panic(err)
	}
	files["tmpfiles.conf"] = b
	return files
}

// newDecoyHost is a fake host with rules.d, the maintainer's 0700 home under /home and a signed decoy
// release downloaded. tmpfiles makes the service's directory as its tmpfiles.conf says; passwd knows maint only.
func newDecoyHost(t *testing.T) (*fakeHost, *fakeSystem) {
	t.Helper()
	h, s := newComponentHost(t)
	h.bundle = decoyComponent.bundle()
	h.readyForSensor(t, decoyComponent.trusted)
	for _, prog := range decoyPrograms {
		h.put(t, prog, []byte("#!/bin/sh\n"), 0o755)
	}
	h.mkdir(t, "home", 0o755)
	h.mkdir(t, strings.TrimPrefix(fakeHome, "/"), 0o700)
	files := decoyFiles(h.key.signers)
	m := manifestFor("decoy", files)
	h.publish(t, files, m, h.key.sign(t, m, Namespace))
	accounts := map[string]Account{maint: {UID: s.uid, GID: s.gid, Home: fakeHome}}
	h.cfg.LookupAccount = func(name string) (Account, error) {
		s.noWriteYet()
		a, ok := accounts[name]
		if !ok {
			return Account{}, errors.New("unknown user")
		}
		return a, nil
	}
	h.cfg.LookupUser = func(name string) (int, error) {
		if name == decoyGroup && s.groupMade {
			return s.uid, nil
		}
		return s.lookupUser(name)
	}
	h.cfg.LookupGroup = func(name string) (int, error) {
		if name == decoyGroup && s.groupMade {
			return s.gid, nil
		}
		return s.lookupGroup(name)
	}
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		if path.Base(argv[0]) != "systemd-tmpfiles" || s.failCmd == "systemd-tmpfiles" {
			return s.run(ctx, argv)
		}
		s.cmds = append(s.cmds, strings.Join(argv, " "))
		p := filepath.Join(s.root, decoyDir)
		if err := os.Mkdir(p, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		return os.Chmod(p, 0o750) //nolint:gosec // as tmpfiles.conf makes it
	}
	keepsCtx(t, h)
	return h, s
}

func (h *fakeHost) installDecoys(t *testing.T, s *fakeSystem) error {
	t.Helper()
	s.cmds, s.logs, s.reloaded, s.untouched = nil, nil, false, snapshot(t, h.cfg.Root)
	loaded, err := Decoy(context.WithValue(t.Context(), installCtx{}, true), h.cfg, h.dir, maint, "")
	s.rulesLoaded = loaded
	return err
}

// installCtx marks the context installDecoys passes: every command, unit query and decision gets the caller's.
type installCtx struct{}

// keepsCtx makes the host's commands, unit queries and log fail the test on a context that is not the install's.
func keepsCtx(t *testing.T, h *fakeHost) {
	t.Helper()
	ours := func(what string, ctx context.Context) {
		if ctx == nil || ctx.Value(installCtx{}) != true {
			t.Errorf("%s without the install's context", what)
		}
	}
	run, show, log := h.cfg.Run, h.cfg.Show, h.cfg.Log
	h.cfg.Run = func(ctx context.Context, argv []string) error { ours(argv[0], ctx); return run(ctx, argv) }
	h.cfg.Show = func(ctx context.Context, names, props []string) ([]map[string]string, error) {
		ours("systemctl show", ctx)
		return show(ctx, names, props)
	}
	h.cfg.Log = func(ctx context.Context, d Decision) { ours("the decision", ctx); log(ctx, d) }
}

// installedState is the state the install left, read as the service reads it.
func installedState(t *testing.T, h *fakeHost, s *fakeSystem) decoy.State {
	t.Helper()
	st, err := decoy.LoadState(filepath.Join(h.cfg.Root, decoyState), decoy.Owner{UID: s.uid, GID: s.gid})
	must(t, err)
	return st
}

func inHome(h *fakeHost, p string) string { return filepath.Join(h.cfg.Root, p) }

func lstat(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Lstat(p)
	must(t, err)
	return fi.Sys().(*syscall.Stat_t)
}

var pemShaped = regexp.MustCompile(`^-----BEGIN PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PRIVATE KEY-----\n$`)

// shapeOf is the content a decoy of that name holds.
func shapeOf(name string) *regexp.Regexp {
	switch {
	case strings.HasSuffix(name, ".json"):
		return regexp.MustCompile(`^\{\n  "key": "[A-Za-z0-9_-]{24,40}",\n  "secret": "[A-Za-z0-9_-]{32,64}"\n\}\n$`)
	case hasAnySuffix(name, "_token", "-token.txt", "-api-key", "_secret.txt"):
		return regexp.MustCompile(`^[A-Za-z0-9_-]{32,64}\n$`)
	case hasAnySuffix(name, "-credentials", ".env.bak"):
		return regexp.MustCompile(`^(?:[A-Z_]+=[A-Za-z0-9_-]{20,44}\n){2,4}$`)
	}
	return pemShaped
}

// composedName is a stem, a drawn date or version tag and a suffix, a leading dot or not; bareName is the repository's
// parts alone, which a drawn name never is.
var composedName, bareName = func() (*regexp.Regexp, *regexp.Regexp) {
	quote := func(parts []string) string {
		q := make([]string, len(parts))
		for i, p := range parts {
			q[i] = regexp.QuoteMeta(p)
		}
		return strings.Join(q, "|")
	}
	stem, suffix := `^\.?(?:`+quote(decoyStems)+`)`, `(?:`+quote(decoySuffixes)+`)$`
	return regexp.MustCompile(stem + `-(?:(\d{8})|v[1-4]\.\d{1,2})` + suffix), regexp.MustCompile(stem + suffix)
}()

// The first install: 3 to 5 composed decoys in the home, the user's 0600 key-shaped files recorded by their stat; the
// test decoy, state.json and the topic root's 0640 in the service's 0750 directory; the rules with -c first; the
// a reload and an enable, nothing started; no decoy's path or the topic in the decision.
func TestDecoyFirstInstall(t *testing.T) {
	h, s := newDecoyHost(t)
	before := snapshot(t, h.cfg.Root)
	must(t, h.installDecoys(t, s))
	if !slices.Equal(s.cmds, wantDecoyCmds) {
		t.Fatalf("commands %q", s.cmds)
	}
	if s.checkedLate {
		t.Fatal("a check ran after the first write")
	}
	st := installedState(t, h, s)
	if n := len(st.Decoys); n < 3 || n > 5 {
		t.Fatalf("%d decoys", n)
	}
	want := maps.Clone(before)
	for _, dir := range decoyComponent.created {
		want[filepath.Join(h.cfg.Root, dir)] = entryOf(fs.ModeDir|0o755, s.uid, s.gid, nil)
	}
	want[filepath.Join(h.cfg.Root, decoyDir)] = entryOf(fs.ModeDir|0o750, s.uid, s.gid, nil)
	files := decoyFiles(h.key.signers)
	for _, f := range decoyTable {
		want[filepath.Join(h.cfg.Root, f.dest)] = entryOf(f.mode, s.uid, s.gid, files[f.name])
	}
	want[filepath.Join(h.cfg.Root, auditdOrig)] = entryOf(0o640, s.uid, s.gid, []byte(distroAuditd))
	for i, d := range st.Decoys {
		name := path.Base(d.Path)
		if d.Number != i+1 || path.Dir(d.Path) != fakeHome || !composedName.MatchString(name) {
			t.Errorf("decoy %d at %s", d.Number, d.Path)
		}
		b := readFile(t, h, d.Path)
		if !shapeOf(name).Match(b) {
			t.Errorf("decoy %d: %q", d.Number, b)
		}
		fi, err := os.Lstat(inHome(h, d.Path))
		must(t, err)
		if sys := fi.Sys().(*syscall.Stat_t); sys.Dev != d.Dev || sys.Ino != d.Ino || int(d.UID) != s.uid ||
			sys.Ctim.Sec != d.CtimeSec || sys.Ctim.Nsec != d.CtimeNsec {
			t.Errorf("decoy %d: recorded %d:%d uid %d, is %d:%d", d.Number, d.Dev, d.Ino, d.UID, sys.Dev, sys.Ino)
		}
		want[inHome(h, d.Path)] = entryOf(0o600, s.uid, s.gid, b)
	}
	if !strings.HasPrefix(st.TestPath, "/"+decoyDir+"/test-") {
		t.Errorf("test decoy at %s", st.TestPath)
	}
	want[inHome(h, st.TestPath)] = entryOf(0o640, s.uid, s.gid, []byte("balistid decoy test\n"))
	topic := readFile(t, h, decoyTopic)
	if got, err := decoy.LoadTopic(filepath.Join(h.cfg.Root, decoyTopic), decoy.Owner{UID: s.uid, GID: s.gid}); err != nil ||
		!regexp.MustCompile(`^[A-Z2-7]{52}$`).MatchString(got) {
		t.Errorf("topic %q, %v", got, err)
	}
	want[filepath.Join(h.cfg.Root, decoyTopic)] = entryOf(0o640, s.uid, s.gid, topic)
	want[filepath.Join(h.cfg.Root, decoyState)] = entryOf(0o640, s.uid, s.gid, readFile(t, h, decoyState))
	rules := readFile(t, h, decoyRules)
	want[filepath.Join(h.cfg.Root, decoyRules)] = entryOf(0o640, s.uid, s.gid, rules)
	if got := snapshot(t, h.cfg.Root); !maps.Equal(got, want) {
		t.Fatalf("root:\ngot  %v\nwant %v", got, want)
	}
	if string(rules) != string(decoyRulesText(st)) {
		t.Errorf("rules %q", rules)
	}
	if len(s.logs) != 1 || !strings.HasPrefix(s.logs[0], "balistid-install schema_version=1 outcome=installed component=decoy") ||
		strings.Contains(s.logs[0], strings.TrimSpace(string(topic))) || strings.Contains(s.logs[0], fakeHome) {
		t.Errorf("logged %q", s.logs)
	}
}

// augenrules merges rules.d in `sort -zV` order, and the kernel lets the rule loaded first win: the decoys' file must
// come before balistid.rules, whose never rules for the ledger and relay would otherwise hide their reads.
func TestDecoyRulesSortBeforeTheRecorders(t *testing.T) {
	sorter := "/usr/bin/sort"
	if _, err := os.Stat(sorter); err != nil {
		t.Skip("no sort(1) to order the names as augenrules does")
	}
	cmd := exec.CommandContext(t.Context(), sorter, "-zV")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader("balistid.rules\x00" + decoyRulesName + "\x0010-base-config.rules\x00")
	out, err := cmd.Output()
	must(t, err)
	if names := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"); names[0] != decoyRulesName {
		t.Fatalf("augenrules' order: %q", names)
	}
}

// The rules: -c on the first line; each decoy on an open of either ABI, and on write and attribute change, so a stat,
// a listing or an xattr read is no record; the test decoy on an open only; all under the service's key.
func TestDecoyRulesStartWithContinue(t *testing.T) {
	st := decoy.State{TestPath: "/var/lib/balistid-decoy/test-ab", Decoys: []decoy.Decoy{{Path: "/home/user/.a"}, {Path: "/home/user/b"}}}
	lines := strings.Split(strings.TrimSuffix(string(decoyRulesText(st)), "\n"), "\n")
	if lines[0] != "-c" {
		t.Fatalf("first line %q", lines[0])
	}
	var rules []string
	for _, l := range lines {
		if !strings.HasPrefix(l, "#") {
			rules = append(rules, l)
		}
	}
	open := func(arch, p string) string {
		return "-a always,exit -F arch=" + arch + " -S open,openat,openat2 -F path=" + p + " -k balistid-decoy"
	}
	want := []string{"-c"}
	for _, p := range []string{"/home/user/.a", "/home/user/b"} {
		want = append(want, open("b64", p), open("b32", p), "-a always,exit -F path="+p+" -F perm=wa -k balistid-decoy")
	}
	want = append(want, open("b64", st.TestPath), open("b32", st.TestPath))
	if !slices.Equal(rules, want) {
		t.Fatalf("rules %q", rules)
	}
}

// A reinstall keeps the names, the test decoy, the topic and the rules, and makes a deleted decoy again at its name,
// recorded as the file made.
func TestDecoyReinstallKeepsNamesTopicAndRules(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a first install reports the rules loaded: it wrote them")
	}
	first := installedState(t, h, s)
	topic, rules := readFile(t, h, decoyTopic), readFile(t, h, decoyRules)
	gone := first.Decoys[0]
	must(t, os.Remove(inHome(h, gone.Path)))
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a reinstall before any boot since the rules were written reports them loaded")
	}
	if !slices.Equal(s.cmds, wantDecoyCmds) {
		t.Fatalf("commands %q", s.cmds)
	}
	if s.checkedLate {
		t.Fatal("a check ran after the first write")
	}
	again := installedState(t, h, s)
	if again.TestPath != first.TestPath || again.TestIno != first.TestIno || len(again.Decoys) != len(first.Decoys) {
		t.Fatalf("state %+v after %+v", again, first)
	}
	for i, d := range again.Decoys {
		fi, err := os.Lstat(inHome(h, d.Path))
		must(t, err)
		if d.Number != first.Decoys[i].Number || d.Path != first.Decoys[i].Path || fi.Sys().(*syscall.Stat_t).Ino != d.Ino ||
			i > 0 && d != first.Decoys[i] {
			t.Errorf("decoy %d: %+v, was %+v", i+1, d, first.Decoys[i])
		}
	}
	if d, made := again.Decoys[0], lstat(t, inHome(h, gone.Path)); d.Dev != made.Dev || d.Ino != made.Ino ||
		d.UID != made.Uid || d.CtimeSec != made.Ctim.Sec || d.CtimeNsec != made.Ctim.Nsec {
		t.Errorf("the state records %+v for the decoy made again, %+v", d, made)
	}
	if b := readFile(t, h, gone.Path); !shapeOf(path.Base(gone.Path)).Match(b) {
		t.Errorf("the deleted decoy made again: %q", b)
	}
	if string(readFile(t, h, decoyTopic)) != string(topic) || string(readFile(t, h, decoyRules)) != string(rules) {
		t.Error("the topic or the rules changed")
	}
	must(t, os.Remove(inHome(h, again.TestPath)))
	must(t, os.Remove(filepath.Join(h.cfg.Root, decoyTopic)))
	must(t, h.installDecoys(t, s))
	if last := installedState(t, h, s); last.TestPath != first.TestPath || last.TestIno == 0 {
		t.Errorf("the test decoy made again: %+v", last)
	}
	if _, err := decoy.LoadTopic(filepath.Join(h.cfg.Root, decoyTopic), decoy.Owner{UID: s.uid, GID: s.gid}); err != nil {
		t.Errorf("a missing topic drawn again: %v", err)
	}
}

// refusedDecoys fails the test unless the run refused for want, left the root as it was, ran no command and logged
// exactly one refusal.
func (h *fakeHost) refusedDecoys(t *testing.T, s *fakeSystem, label, want string) {
	t.Helper()
	before := snapshot(t, h.cfg.Root)
	err := h.installDecoys(t, s)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: %v, not a refusal for %q", label, err, want)
	}
	unchanged(t, label, h.cfg.Root, before)
	if len(s.cmds) != 0 || len(s.logs) != 1 ||
		!strings.HasPrefix(s.logs[0], "balistid-install schema_version=1 outcome=refused component=decoy") {
		t.Errorf("%s: ran %q, logged %q", label, s.cmds, s.logs)
	}
}

// A first install refuses before its first write: a user it cannot name in a rule, a home that is a link, another
// uid's or under a writable directory, a program the install runs that is not root's, or the unit running.
func TestDecoyRefusesBeforeItsFirstWrite(t *testing.T) {
	for label, c := range map[string]struct {
		spoil func(h *fakeHost, s *fakeSystem)
		want  string
	}{
		"a system user": {func(h *fakeHost, s *fakeSystem) { h.account(t, Account{UID: 999, GID: s.gid, Home: fakeHome}) }, "not a regular user"},
		"a home with a space": {func(h *fakeHost, s *fakeSystem) {
			h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/user b"})
		}, "printable ASCII without spaces"},
		"a relative home": {func(h *fakeHost, s *fakeSystem) { h.account(t, Account{UID: s.uid, GID: s.gid, Home: "home/user"}) }, "clean absolute"},
		"an unclean home": {func(h *fakeHost, s *fakeSystem) {
			h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/example/../user"})
		}, "clean absolute"},
		"another uid's": {func(h *fakeHost, s *fakeSystem) { h.account(t, Account{UID: s.uid + 1, GID: s.gid, Home: fakeHome}) }, "not a directory of the user's"},
		"a home that is a link": {func(h *fakeHost, s *fakeSystem) {
			h.mkdir(t, "home/real", 0o700)
			h.symlink(t, "real", "home/example")
			h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/example"})
		}, "not a directory of the user's"},
		"no home":        {func(h *fakeHost, s *fakeSystem) { h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/example"}) }, "the home"},
		"/home writable": {func(h *fakeHost, _ *fakeSystem) { h.chmod(t, "home", 0o775) }, "/home: writable by group or other"},
		"sysusers writable": {func(h *fakeHost, _ *fakeSystem) { h.chmod(t, "usr/bin/systemd-sysusers", 0o775) },
			"not an executable regular file"},
		"no systemctl": {func(h *fakeHost, _ *fakeSystem) { must(t, os.Remove(filepath.Join(h.cfg.Root, "usr/bin/systemctl"))) },
			"/usr/bin/systemctl"},
		"a topic without a state": {func(h *fakeHost, s *fakeSystem) {
			s.groupMade = true // an earlier install made the group
			h.mkdir(t, decoyDir, 0o750)
			h.put(t, decoyTopic, []byte("x\n"), 0o640)
		}, "/" + decoyState + " is missing but /" + decoyTopic + " or /" + decoyRules + " exists"},
		"rules without a state": {func(h *fakeHost, _ *fakeSystem) { h.put(t, decoyRules, []byte("-c\n"), 0o640) },
			"/" + decoyState + " is missing but /" + decoyTopic + " or /" + decoyRules + " exists"},
		"the unit running": {func(_ *fakeHost, s *fakeSystem) {
			s.units["balistid-decoy.service"] = map[string]string{"ActiveState": "active"}
		}, "not stopped"},
		"rules.d a link":       {func(h *fakeHost, _ *fakeSystem) { h.relink(t, rulesDir) }, "/etc/audit/rules.d: not a directory"},
		"the directory 0755":   {func(h *fakeHost, _ *fakeSystem) { h.mkdir(t, decoyDir, 0o755) }, "/" + decoyDir + ": "},
		"the directory a link": {func(h *fakeHost, _ *fakeSystem) { h.symlink(t, "/tmp", decoyDir) }, "/" + decoyDir + ": "},
	} {
		h, s := newDecoyHost(t)
		c.spoil(h, s)
		h.refusedDecoys(t, s, label, c.want)
	}
	h, s := newDecoyHost(t)
	for _, name := range []string{"root", "Maint", "../maint", ""} {
		before := snapshot(t, h.cfg.Root)
		s.cmds, s.logs = nil, nil
		if _, err := Decoy(context.WithValue(t.Context(), installCtx{}, true), h.cfg, h.dir, name, ""); err == nil ||
			!strings.Contains(err.Error(), "bad user name") {
			t.Errorf("%q: %v", name, err)
		}
		unchanged(t, name, h.cfg.Root, before)
	}
}

// account makes passwd answer maint with a.
func (h *fakeHost) account(t *testing.T, a Account) {
	t.Helper()
	h.cfg.LookupAccount = func(string) (Account, error) { return a, nil }
}

// A reinstall refuses before its first write what it would keep but cannot: decoys in another home, a decoy name
// that is no longer the user's regular file, a test decoy or topic not as written, rules that are not the state's.
func TestDecoyReinstallRefusesWhatItCannotKeep(t *testing.T) {
	for label, c := range map[string]struct {
		spoil func(h *fakeHost, s *fakeSystem, st decoy.State)
		want  string
	}{
		"another user's home": {func(h *fakeHost, s *fakeSystem, _ decoy.State) {
			h.mkdir(t, "home/example", 0o700)
			h.account(t, Account{UID: s.uid, GID: s.gid, Home: "/home/example"})
		}, "installed decoy 1 is not in the user's home"},
		"a decoy made a link": {func(h *fakeHost, _ *fakeSystem, st decoy.State) {
			p := inHome(h, st.Decoys[1].Path)
			must(t, os.Rename(p, p+".old"))
			must(t, os.Symlink(p+".old", p))
		}, "installed decoy 2 is not the file the state records: move it away and install again"},
		// The home's owner may put any file at a decoy's path; a reinstall must not make it the baseline.
		"a decoy swapped for another file": {func(h *fakeHost, _ *fakeSystem, st decoy.State) {
			p := inHome(h, st.Decoys[1].Path)
			must(t, os.Rename(p, p+".old"))
			h.put(t, strings.TrimPrefix(st.Decoys[1].Path, "/"), []byte("a swapped decoy\n"), 0o644)
		}, "installed decoy 2 is not the file the state records: move it away and install again"},
		"a decoy linked a second time": {func(h *fakeHost, _ *fakeSystem, st decoy.State) {
			must(t, os.Link(inHome(h, st.Decoys[0].Path), inHome(h, fakeHome+"/.copy")))
		}, "installed decoy 1 is not the file the state records: move it away and install again"},
		"a decoy whose ctime the state does not hold": {func(h *fakeHost, s *fakeSystem, st decoy.State) {
			st.Decoys[2].CtimeNsec = (st.Decoys[2].CtimeNsec + 1) % 1e9
			b, err := json.Marshal(st)
			must(t, err)
			h.put(t, decoyState, b, 0o640)
		}, "installed decoy 3 is not the file the state records: move it away and install again"},
		"a decoy made a hard link": {func(h *fakeHost, _ *fakeSystem, st decoy.State) {
			p := inHome(h, st.Decoys[0].Path)
			must(t, os.Remove(p))
			h.put(t, fakeHome[1:]+"/.bashrc", []byte("x\n"), 0o644)
			must(t, os.Link(inHome(h, fakeHome+"/.bashrc"), p))
		}, "installed decoy 1 is not the file the state records: move it away and install again"},
		"a decoy made a directory": {func(h *fakeHost, _ *fakeSystem, st decoy.State) {
			p := inHome(h, st.Decoys[2].Path)
			must(t, os.Remove(p))
			must(t, os.Mkdir(p, 0o700))
		}, "installed decoy 3 is not the file the state records: move it away and install again"},
		"the test decoy 0644": {func(h *fakeHost, _ *fakeSystem, st decoy.State) { h.chmod(t, st.TestPath[1:], 0o644) }, "the installed test decoy: mode"},
		"the topic 0644":      {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { h.chmod(t, decoyTopic, 0o644) }, "the installed topic"},
		"the topic short":     {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { h.put(t, decoyTopic, []byte("short\n"), 0o640) }, "the installed topic"},
		"the state 0644":      {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { h.chmod(t, decoyState, 0o644) }, "the installed state"},
		"rules not the state's": {func(h *fakeHost, _ *fakeSystem, _ decoy.State) {
			h.put(t, decoyRules, []byte("-c\n"), 0o640)
		}, "is not the installed state's"},
		"rules 0644": {func(h *fakeHost, _ *fakeSystem, _ decoy.State) { h.chmod(t, decoyRules, 0o644) }, decoyRules + ": mode"},
	} {
		h, s := newDecoyHost(t)
		must(t, h.installDecoys(t, s))
		c.spoil(h, s, installedState(t, h, s))
		h.refusedDecoys(t, s, label, c.want)
	}
}

// A test decoy on a decoy's inode is drawn again, the colliding ones removed once a free one is found; on a reinstall,
// whose test decoy is named in the locked rules, it stops instead. A test directory on a decoy's inode stops.
func TestDecoyTestDrawnAgainWhileOnADecoysInode(t *testing.T) {
	h, s := newDecoyHost(t)
	s.groupMade = true
	h.mkdir(t, decoyDir, 0o750)
	host := mustRoot(t, h)
	dir, err := host.Lstat(decoyDir)
	must(t, err)
	dirIno := dir.Sys().(*syscall.Stat_t).Ino
	st := decoy.State{SchemaVersion: decoy.SchemaVersion}
	for n := 1; n <= 3; n++ {
		p := fmt.Sprintf("%s/key-%d", fakeHome, n)
		h.put(t, p[1:], []byte("x\n"), 0o600)
		fi, err := os.Lstat(inHome(h, p))
		must(t, err)
		sys := fi.Sys().(*syscall.Stat_t)
		st.Decoys = append(st.Decoys, decoy.Decoy{Number: n, Path: p, Dev: sys.Dev, Ino: sys.Ino, UID: sys.Uid,
			CtimeSec: sys.Ctim.Sec, CtimeNsec: sys.Ctim.Nsec})
	}
	var seen []uint64
	collideTwice := func(ino uint64) int {
		if ino == dirIno {
			return 0
		}
		seen = append(seen, ino)
		return map[bool]int{true: 2}[len(seen) <= 2]
	}
	p := decoyPlan{acct: Account{UID: s.uid, GID: s.gid, Home: fakeHome}, test: "test-first"}
	must(t, p.placeShared(h.cfg, host, s.gid, dir, st, collideTwice))
	got := installedState(t, h, s)
	names, err := os.ReadDir(filepath.Join(h.cfg.Root, decoyDir))
	must(t, err)
	var tests []string
	for _, e := range names {
		if strings.HasPrefix(e.Name(), "test-") {
			tests = append(tests, e.Name())
		}
	}
	if len(seen) != 3 || got.TestIno != seen[2] || p.test == "test-first" || !slices.Equal(tests, []string{p.test}) ||
		got.TestPath != "/"+decoyDir+"/"+p.test {
		t.Fatalf("seen %v, state %+v, test decoys %v", seen, got, tests)
	}
	keep := decoyPlan{acct: p.acct, test: p.test, keep: true, topic: true, rules: true}
	if err := keep.placeShared(h.cfg, host, s.gid, dir, st, func(ino uint64) int { return map[bool]int{true: 3}[ino == got.TestIno] }); err == nil ||
		!strings.Contains(err.Error(), "on decoy 3's inode") {
		t.Fatalf("a reinstall's test decoy on a decoy's inode: %v", err)
	}
	always := func(ino uint64) int { return map[bool]int{true: 1}[ino != dirIno] }
	kept := p.test
	p = decoyPlan{acct: p.acct, test: "test-again"}
	if err := p.placeShared(h.cfg, host, s.gid, dir, st, always); err == nil || !strings.Contains(err.Error(), "after 64 draws") {
		t.Fatalf("never free: %v", err)
	}
	names, err = os.ReadDir(filepath.Join(h.cfg.Root, decoyDir))
	must(t, err)
	tests = nil
	for _, e := range names {
		if strings.HasPrefix(e.Name(), "test-") {
			tests = append(tests, e.Name())
		}
	}
	if !slices.Equal(tests, []string{kept}) {
		t.Fatalf("after 64 colliding draws: %v", tests)
	}
	onDir := func(ino uint64) int { return map[bool]int{true: 2}[ino == dirIno] }
	if err := p.placeShared(h.cfg, host, s.gid, dir, st, onDir); err == nil || !strings.Contains(err.Error(), "test directory: on decoy 2's inode") {
		t.Fatalf("the test directory on a decoy's inode: %v", err)
	}
}

// A first install never takes a file it did not make for a decoy: a name taken between the draw and the write stops.
func TestDecoyFirstInstallCreatesEachDecoyExclusively(t *testing.T) {
	h, _ := newDecoyHost(t)
	home, err := os.OpenRoot(inHome(h, fakeHome))
	must(t, err)
	defer home.Close() //nolint:errcheck // test root
	h.put(t, fakeHome[1:]+"/.aws_token", []byte("mine\n"), 0o600)
	a := Account{UID: os.Getuid(), GID: os.Getgid(), Home: fakeHome}
	if _, err := placeDecoy(home, ".aws_token", a); !errors.Is(err, fs.ErrExist) || strings.Contains(err.Error(), "aws") {
		t.Fatalf("an existing name: %v", err)
	}
	if string(readFile(t, h, fakeHome+"/.aws_token")) != "mine\n" {
		t.Fatal("the user's file changed")
	}
}

// The decoys' tmpfiles.conf may make directories under /var/lib/balistid-decoy only, as the others' under
// /var/lib/balistid only: a component's signed file names no other component's directory.
func TestDecoyTmpfilesStayInTheirDirectory(t *testing.T) {
	for _, line := range []string{"d /var/lib/balistid 0755 root root -", "d /var/lib/balistid/x 0755 root root -",
		"d /var/lib/balistid-decoyx 0750 root balistid-decoy -"} {
		h, s := newDecoyHost(t)
		files := decoyFiles(h.key.signers)
		files["tmpfiles.conf"] = append(files["tmpfiles.conf"], line+"\n"...)
		m := manifestFor("decoy", files)
		h.publish(t, files, m, h.key.sign(t, m, Namespace))
		h.refusedDecoys(t, s, line, "tmpfiles.conf: line 5 is not a directory the installer can check")
	}
}

// The names are composed from the parts, with and without a dot, and a date of the last four years or a version tag
// drawn at install: the repository's parts alone enumerate none of them.
func TestDecoyNamesAreComposed(t *testing.T) {
	seen, oldest := map[string]bool{}, time.Now().UTC().AddDate(-4, 0, -1)
	for range 2000 {
		name := decoyName()
		m := composedName.FindStringSubmatch(name)
		if m == nil || bareName.MatchString(name) {
			t.Fatalf("name %q", name)
		}
		if m[1] != "" {
			if d, err := time.Parse("20060102", m[1]); err != nil || d.Before(oldest) || d.After(time.Now()) {
				t.Fatalf("name %q: date %v, %v", name, d, err)
			}
		}
		seen[name] = true
	}
	dotted := 0
	for name := range seen {
		if strings.HasPrefix(name, ".") {
			dotted++
		}
	}
	if len(seen) < 1900 || dotted == 0 || dotted == len(seen) {
		t.Fatalf("%d distinct names in 2000 draws, %d with a dot", len(seen), dotted)
	}
}

// A stop after the first write is logged as stopped with its step, and the installer does not replace itself.
func TestDecoyStopsOnAFailedStep(t *testing.T) {
	for _, step := range []string{"systemd-sysusers", "systemctl"} {
		h, s := newDecoyHost(t)
		s.failCmd = step
		if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "step "+step) {
			t.Fatalf("%s: %v", step, err)
		}
		if len(s.logs) != 1 || !strings.HasPrefix(s.logs[0], "balistid-install schema_version=1 outcome=stopped component=decoy") {
			t.Fatalf("%s: logged %q", step, s.logs)
		}
		if _, err := os.Lstat(filepath.Join(h.cfg.Root, "usr/local/lib/balistid/balistid-install")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the installer replaced itself: %v", step, err)
		}
	}
}

// acl is a POSIX ACL attribute: version 2, then each entry's tag, permissions and id, in the kernel's order.
func acl(entries ...[3]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0])) //nolint:gosec // a tag
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1])) //nolint:gosec // permissions
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

// xattrs is every extended attribute of p by name.
func xattrs(t *testing.T, p string) map[string]string {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := syscall.Listxattr(p, buf)
	must(t, err)
	got := map[string]string{}
	for name := range strings.SplitSeq(strings.TrimSuffix(string(buf[:n]), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		v := make([]byte, 4096)
		m, err := syscall.Getxattr(p, name, v)
		must(t, err)
		got[name] = string(v[:m])
	}
	return got
}

// Root never changes the home's permissions, so no change racing the install can widen them (ADR 0087 point 1): a
// first install and a reinstall over a home with an ACL of the maintainer's leave its attributes as they were and run
// no setfacl. A filesystem without ACLs skips the test.
func TestDecoyNeverChangesTheHomesACL(t *testing.T) {
	const undef = 0xffffffff
	h, s := newDecoyHost(t)
	home := inHome(h, fakeHome)
	attr := acl([3]uint32{0x01, 7, undef}, [3]uint32{0x04, 0, undef}, [3]uint32{0x08, 5, uint32(s.gid)}, //nolint:gosec // the test's gid
		[3]uint32{0x10, 0, undef}, [3]uint32{0x20, 0, undef})
	if err := syscall.Setxattr(home, "system.posix_acl_access", attr, 0); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skip("no POSIX ACL here:", err)
		}
		t.Fatal(err)
	}
	before := xattrs(t, home)
	for _, run := range []string{"first install", "reinstall"} {
		if err := h.installDecoys(t, s); err != nil {
			t.Fatalf("%s: %v", run, err)
		}
		for _, c := range s.cmds {
			if strings.Contains(c, "setfacl") {
				t.Errorf("%s ran %q", run, c)
			}
		}
		if now := xattrs(t, home); !maps.Equal(now, before) {
			t.Errorf("%s: the home's attributes %q, were %q", run, now, before)
		}
	}
}

// A kept decoy that vanishes after the check stops the reinstall with its number and that it is missing.
func TestDecoyReinstallStopsOnADecoyGoneAfterTheCheck(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	st := installedState(t, h, s)
	run := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		if path.Base(argv[0]) == "systemd-sysusers" {
			must(t, os.Remove(inHome(h, st.Decoys[1].Path)))
		}
		return run(ctx, argv)
	}
	err := h.installDecoys(t, s)
	if err == nil || err.Error() != "step decoy 2: missing since the check" {
		t.Fatalf("%v", err)
	}
}

// A decoy is kept only as the account's current uid's: a home moved to another uid with the decoys left under the
// former owner is no reinstall's baseline.
func TestDecoyKeepsOnlyTheAccountsFile(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	d := installedState(t, h, s).Decoys[0]
	home, err := os.OpenRoot(inHome(h, fakeHome))
	must(t, err)
	defer home.Close() //nolint:errcheck // read only
	if kept, err := recorded(home, d, s.uid); err != nil || !kept {
		t.Fatalf("the account's own decoy: %v, %v", kept, err)
	}
	if kept, err := recorded(home, d, s.uid+1); err == nil || kept {
		t.Fatalf("a decoy of the home's former owner kept: %v, %v", kept, err)
	}
}

// A stop after the decoys were recorded leaves a state: the next run is a reinstall with the same names, the topic
// and the rules, not a second draw beside the first.
func TestDecoyRunAfterAStopKeepsTheNames(t *testing.T) {
	h, s := newDecoyHost(t)
	s.failCmd = "systemctl"
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "step systemctl") {
		t.Fatalf("systemctl failing: %v", err)
	}
	first := installedState(t, h, s)
	topic := readFile(t, h, decoyTopic)
	s.failCmd = ""
	must(t, h.installDecoys(t, s))
	again := installedState(t, h, s)
	if len(again.Decoys) != len(first.Decoys) || again.TestPath != first.TestPath ||
		string(readFile(t, h, decoyTopic)) != string(topic) {
		t.Fatalf("after the stop %+v, then %+v", first, again)
	}
	for i := range first.Decoys {
		if again.Decoys[i].Path != first.Decoys[i].Path || again.Decoys[i].Ino != first.Decoys[i].Ino {
			t.Errorf("decoy %d: %+v, was %+v", i+1, again.Decoys[i], first.Decoys[i])
		}
	}
	entries, err := os.ReadDir(inHome(h, fakeHome))
	must(t, err)
	if len(entries) != len(first.Decoys) {
		t.Fatalf("%d files in the home for %d decoys", len(entries), len(first.Decoys))
	}
}

// Each decoy's content follows its name, and its length is drawn: no two decoys need look alike.
func TestDecoyContentFollowsTheName(t *testing.T) {
	for _, name := range []string{".aws-keys.json", "npm_token", "ci-token.txt", ".stripe-api-key", "db_secret.txt",
		".kube-credentials", "prod.env.bak", "deploy-key.pem", ".ssh_ed25519", "vault.key"} {
		sizes := map[int]bool{}
		for range 20 {
			b := decoyContent(name)
			if !shapeOf(name).Match(b) {
				t.Fatalf("%s: %q", name, b)
			}
			sizes[len(b)] = true
		}
		if len(sizes) < 3 {
			t.Errorf("%s: %d sizes in 20 draws", name, len(sizes))
		}
	}
}

// Two installs draw two sets of names: none is fixed by the repository.
func TestDecoyInstallsDrawDifferentNames(t *testing.T) {
	names := func() map[string]bool {
		h, s := newDecoyHost(t)
		must(t, h.installDecoys(t, s))
		out := map[string]bool{}
		for _, d := range installedState(t, h, s).Decoys {
			out[path.Base(d.Path)] = true
		}
		return out
	}
	first, second := names(), names()
	for n := range first {
		if second[n] {
			t.Fatalf("both installs drew %q: %v, %v", n, first, second)
		}
	}
}

// The decoy install refuses a host the sensor cannot run on, before any write (ADR 0068, 0096): the auditd.conf it
// would replace and keep, and a sample of hostReady's checks (the rest run in the recorder's table).
func TestDecoyRefusesAHostNotReadyForTheSensor(t *testing.T) {
	for label, c := range map[string]struct {
		change func(t *testing.T, h *fakeHost, s *fakeSystem)
		want   string
	}{
		"auditd.conf missing beside a kept original": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, auditdOrig, []byte(distroAuditd), 0o640)
			must(t, os.Remove(filepath.Join(h.cfg.Root, auditdConf)))
		}, "/etc/audit/auditd.conf: missing"},
		"no auditd.conf": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			must(t, os.Remove(filepath.Join(h.cfg.Root, auditdConf)))
		}, "/etc/audit/auditd.conf: missing"},
		"a kept original that is a directory": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.mkdir(t, auditdOrig, 0o755)
		}, "/" + auditdOrig},
		"a kept original that is a link": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.symlink(t, "../audit/auditd.conf", auditdOrig)
		}, "/" + auditdOrig},
		"a kept original others may write": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, auditdOrig, []byte(distroAuditd), 0o666)
		}, "not -rw-r-----"},
		"auditd.conf a link": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			must(t, os.Remove(filepath.Join(h.cfg.Root, auditdConf)))
			h.symlink(t, "../../proc/cmdline", auditdConf)
		}, "not a regular file"},
		"laurel missing": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			must(t, os.Remove(filepath.Join(h.cfg.Root, "usr/bin/laurel")))
		}, "/usr/bin/laurel"},
		"booted without audit=1": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, "proc/cmdline", []byte("rw audit_backlog_limit=65536\n"), 0o644)
		}, "audit=1"},
		"another rules file": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, rulesDir+"/50-x.rules", []byte("-w /tmp\n"), 0o640)
		}, "50-x.rules"},
		"io_uring set again later": {func(t *testing.T, h *fakeHost, _ *fakeSystem) {
			h.put(t, "etc/sysctl.d/99-local.conf", []byte("kernel.io_uring_disabled = 0\n"), 0o644)
		}, "sets io_uring_disabled"},
	} {
		t.Run(label, func(t *testing.T) {
			h, s := newDecoyHost(t)
			c.change(t, h, s)
			h.refusedDecoys(t, s, label, c.want)
		})
	}
}

// The decoy install writes the sensor's five files as the release has them, keeps the distribution's auditd.conf once
// and a reinstall does not overwrite that copy (ADR 0096; the recorder did this before).
func TestDecoyInstallsTheSensorsConfig(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	for _, f := range decoyTable {
		if !slices.Contains(decoyComponent.late, f.name) {
			continue
		}
		if got, want := string(readFile(t, h, f.dest)), f.name+" of the decoy release\n"; got != want {
			t.Errorf("/%s is %q, want %q", f.dest, got, want)
		}
	}
	if got := string(readFile(t, h, auditdOrig)); got != distroAuditd {
		t.Fatalf("auditd.conf.orig is %q, not the distribution's", got)
	}
	must(t, h.installDecoys(t, s))
	if got := string(readFile(t, h, auditdOrig)); got != distroAuditd {
		t.Fatalf("after a reinstall auditd.conf.orig is %q, not the distribution's", got)
	}
}

// The recorder's release and install no longer carry the sensor's files: they are the decoy component's alone.
func TestTheSensorsConfigIsTheDecoysAlone(t *testing.T) {
	for _, name := range []string{"balistid.rules", "auditd.conf", "laurel-plugin.conf", "laurel-config.toml", "sysctl.conf"} {
		if slices.ContainsFunc(recorderTable, func(f target) bool { return f.name == name }) {
			t.Errorf("%s is still in the recorder's table", name)
		}
		if !slices.ContainsFunc(decoyTable, func(f target) bool { return f.name == name }) ||
			!slices.Contains(decoyComponent.late, name) {
			t.Errorf("%s is not a late file of the decoy component", name)
		}
	}
}

// A decoy install stopped before the units are enabled leaves the next boot as it was: no rules to lock, no io_uring setting, the
// distribution's auditd.conf and no Laurel plugin.
func TestDecoyStoppedBeforeEnablingLeavesTheSensorAlone(t *testing.T) {
	h, s := newDecoyHost(t)
	s.failCmd = "systemctl"
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(s.logs[0], "outcome=stopped") {
		t.Fatalf("%v, logged %q", err, s.logs)
	}
	for _, name := range decoyComponent.late {
		dest := decoyTable[slices.IndexFunc(decoyTable, func(f target) bool { return f.name == name })].dest
		if b, err := os.ReadFile(filepath.Join(h.cfg.Root, dest)); err == nil && string(b) != distroAuditd { //nolint:gosec // test temp dir
			t.Errorf("/%s was written before the units were enabled", dest)
		}
	}
}
