package decoy

import (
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

	"golang.org/x/sys/unix"
)

// persistProofRec is Laurel's record of the probe's attempt on a persistence target: its key, the attempt's name, the
// nonce in the title, by uid, with success.
func persistProofRec(technique, name, nonce string, uid int, success string) string {
	return fmt.Sprintf(`{"ID":"1796555312.136:433","SYSCALL":{"syscall":257,"success":%q,"uid":%d,"key":%q,"exe":%q},`+
		`"PATH":[{"item":0,"name":%q,"nametype":"NORMAL"}],"PROCTITLE":{"ARGV":[%q,"probe",%q]}}`,
		success, uid, PersistPrefix+technique, bin, name, bin, nonce)
}

// persistUnit is a unit whose state names a present file, a present tree and an absent file as persistence targets,
// and whose probe makes the proofs for those prove names; skip leaves one out.
func persistUnit(t *testing.T, skip string) (*unit, []PersistTarget) {
	t.Helper()
	u := newUnit(t)
	home := filepath.Join(u.f.dir, "home")
	rc, tree := filepath.Join(home, ".zshrc"), filepath.Join(home, "autostart")
	writeFile(t, rc, "", 0o600)
	must(t, os.Mkdir(tree, 0o700))
	fsid, ino := treeID(t, tree)
	targets := []PersistTarget{{Path: rc, Technique: "rc", Kind: "path"}, {Path: filepath.Join(home, ".zlogin"), Technique: "rc", Kind: "path"},
		{Path: tree, Technique: "autostart", Kind: "dir", FS: fsid, Ino: ino}}
	u.s.c.State.Persist = targets
	decoys := u.onExec
	u.onExec = func(nonce string) error {
		for _, p := range []struct{ technique, name string }{{"rc", rc}, {"autostart", PersistProbeName(tree, nonce)}} {
			if p.technique != skip {
				u.record(t, persistProofRec(p.technique, p.name, nonce, serviceUID, "no"))
			}
		}
		return decoys(nonce)
	}
	return u, targets
}

// The daily test passes only with a refused attempt's record on every present target; an absent one is expected to
// leave none. A missing proof fails the test by the target's technique and number, never its path.
func TestDailyTestProvesEachPersistenceTarget(t *testing.T) {
	u, _ := persistUnit(t, "")
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + u.execs[0] + " (restarted)"}) {
		t.Fatalf("all proofs: %q", got)
	}
	w, targets := persistUnit(t, "autostart") // a probe that meets a name A1 planted from its nonce gets EEXIST: still a proof
	exec := w.onExec
	w.onExec = func(nonce string) error {
		w.record(t, strings.Replace(persistProofRec("autostart", PersistProbeName(targets[2].Path, nonce), nonce, serviceUID, "no"),
			`"success":"no"`, `"success":"no","exit":-17`, 1))
		return exec(nonce)
	}
	w.startTest(t)
	w.tick(t)
	if got := w.out.take(); !same(got, []string{"test passed " + w.execs[0] + " (restarted)"}) {
		t.Fatalf("an EEXIST proof: %q", got)
	}
	v, _ := persistUnit(t, "autostart")
	v.startTest(t)
	v.clock.add(wantWait)
	v.tick(t)
	if got := v.out.take(); len(got) != 1 || !strings.HasSuffix(got[0], " persistence autostart 3 rule not seen (restarted)") {
		t.Fatalf("a missing proof: %q", got)
	}
}

// A proof counts only from the service's uid, with the nonce, refused, under the target's key and name.
func TestPersistenceProofIsExact(t *testing.T) {
	for name, wrong := range map[string]func(rc, nonce string) string{
		"another uid":  func(rc, nonce string) string { return persistProofRec("rc", rc, nonce, serviceUID+1, "no") },
		"succeeded":    func(rc, nonce string) string { return persistProofRec("rc", rc, nonce, serviceUID, "yes") },
		"no nonce":     func(rc, _ string) string { return persistProofRec("rc", rc, strings.Repeat("0", 32), serviceUID, "no") },
		"another key":  func(rc, nonce string) string { return persistProofRec("unit", rc, nonce, serviceUID, "no") },
		"another name": func(rc, nonce string) string { return persistProofRec("rc", rc+"x", nonce, serviceUID, "no") },
	} {
		t.Run(name, func(t *testing.T) {
			u, targets := persistUnit(t, "rc")
			decoys := u.onExec
			u.onExec = func(nonce string) error {
				u.record(t, wrong(targets[0].Path, nonce))
				return decoys(nonce)
			}
			u.startTest(t)
			u.clock.add(wantWait)
			u.tick(t)
			got := u.out.take()
			if !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "persistence rc 1 rule not seen") }) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

// The service's own persistence records are proofs or dropped, never a persistence alert.
func TestOwnPersistenceRecordIsNoAlert(t *testing.T) {
	u := newUnit(t)
	u.record(t, persistProofRec("rc", "/x", strings.Repeat("a", 32), serviceUID, "no"))
	if got := u.out.take(); got != nil {
		t.Fatalf("got %q", got)
	}
}

// A target the service cannot reach (its traverse ACL gone) fails the test by name and number.
func TestPersistenceTargetUnreachableFailsTheTest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reaches every path")
	}
	u, targets := persistUnit(t, "")
	locked := filepath.Join(u.f.dir, "locked")
	must(t, os.Mkdir(locked, 0o700))
	u.s.c.State.Persist = append(targets, PersistTarget{Path: filepath.Join(locked, "authorized_keys"), Technique: "authorized-keys", Kind: "path"})
	must(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // the test's temp dir back to its mode
	u.startTest(t)
	u.clock.add(wantWait)
	u.tick(t)
	if got := u.out.take(); len(got) != 1 || !strings.Contains(got[0], "persistence authorized-keys 4 unreachable (acl)") ||
		strings.Contains(got[0], "rule not seen") {
		t.Fatalf("got %q", got)
	}
}

// The probe's child attempts each present target and leaves nothing: a file opened for writing is closed unwritten, a
// file made in a writable tree goes, an absent target is skipped.
func TestProbePersistLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	rc, tree, key := filepath.Join(dir, "rc"), filepath.Join(dir, "tree"), filepath.Join(dir, "id")
	writeFile(t, rc, "keep\n", 0o600)
	writeFile(t, key, "key\n", 0o600)
	must(t, os.Mkdir(tree, 0o700))
	nonce := strings.Repeat("b", 32)
	for _, tt := range []PersistTarget{{Path: rc, Technique: "rc", Kind: "path"}, {Path: tree, Technique: "autostart", Kind: "dir"}, {Path: key, Technique: "key-read", Kind: "open"},
		{Path: filepath.Join(dir, "absent"), Technique: "rc", Kind: "path"}} {
		_ = probePersist(tt, nonce)
	}
	if b, err := os.ReadFile(rc); err != nil || string(b) != "keep\n" { //nolint:gosec // the test's temp dir
		t.Fatalf("rc %q, %v", b, err)
	}
	entries, err := os.ReadDir(tree)
	if err != nil || len(entries) != 0 {
		t.Fatalf("tree holds %v, %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "absent")); !os.IsNotExist(err) {
		t.Fatalf("an absent target was made: %v", err)
	}
}

// The state takes persistence targets only as clean absolute paths, once each, of a known technique and kind.
func TestStatePersistTargets(t *testing.T) {
	f := newFixture(t)
	ok := []PersistTarget{{Path: "/h/.zshrc", Technique: "rc", Kind: "path"}, {Path: "/h/.config/autostart", Technique: "autostart", Kind: "dir"}, {Path: "/h/.ssh/id_x", Technique: "key-read", Kind: "open"}}
	for name, c := range map[string]struct {
		targets []PersistTarget
		ok      bool
	}{
		"valid":              {ok, true},
		"repeated":           {append(slices.Clone(ok), ok[0]), false},
		"a decoy's path":     {[]PersistTarget{{Path: f.st.Decoys[0].Path, Technique: "rc", Kind: "path"}}, false},
		"unknown technique":  {[]PersistTarget{{Path: "/h/x", Technique: "cron", Kind: "path"}}, false},
		"unknown kind":       {[]PersistTarget{{Path: "/h/x", Technique: "rc", Kind: "glob"}}, false},
		"a tree's identity":  {[]PersistTarget{{Path: "/h/t", Technique: "unit", Kind: "dir", FS: 1, Ino: 2}}, true},
		"half an identity":   {[]PersistTarget{{Path: "/h/t", Technique: "unit", Kind: "dir", Ino: 2}}, false},
		"a file system only": {[]PersistTarget{{Path: "/h/t", Technique: "unit", Kind: "dir", FS: 1}}, false},
		"a file's identity":  {[]PersistTarget{{Path: "/h/x", Technique: "rc", Kind: "path", FS: 1, Ino: 2}}, false},
		"a tree without":     {[]PersistTarget{{Path: "/h/t", Technique: "unit", Kind: "dir"}}, true},
		"a file's inode":     {[]PersistTarget{{Path: "/h/x", Technique: "rc", Kind: "path", Ino: 2}}, false},
		"a key's device":     {[]PersistTarget{{Path: "/h/x", Technique: "key-read", Kind: "open", FS: 1}}, false},
		"a 64-bit inode":     {[]PersistTarget{{Path: "/h/t", Technique: "unit", Kind: "dir", FS: 1, Ino: 1<<64 - 1}}, true},
		"relative":           {[]PersistTarget{{Path: "h/x", Technique: "rc", Kind: "path"}}, false},
		"too many":           {manyTargets(33), false},
		"at the cap":         {manyTargets(32), true},
	} {
		st := f.st
		st.Persist = c.targets
		b, err := json.Marshal(st)
		must(t, err)
		if _, err := decodeState(b); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func manyTargets(n int) []PersistTarget {
	var t []PersistTarget
	for i := range n {
		t = append(t, PersistTarget{Path: fmt.Sprintf("/h/f%d", i), Technique: "rc", Kind: "path"})
	}
	return t
}

// The test ends when every proof came, the persistence ones too: decoys proven first do not end it early.
func TestDailyTestWaitsForThePersistenceProofs(t *testing.T) {
	u, targets := persistUnit(t, "rc")
	u.startTest(t)
	u.tick(t)
	if got := u.out.take(); got != nil {
		t.Fatalf("ended before the persistence proof: %q", got)
	}
	u.record(t, persistProofRec("rc", targets[0].Path, u.execs[0], serviceUID, "no"))
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"test passed " + u.execs[0] + " (restarted)"}) {
		t.Fatalf("got %q", got)
	}
}

// A proof and an own record outside the proofs are logged with the rule version.
func TestPersistenceProofIsLogged(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	u, _ := persistUnit(t, "")
	u.record(t, persistProofRec("rc", "/x", strings.Repeat("a", 32), serviceUID, "no"))
	u.startTest(t)
	for _, w := range []string{
		`"msg":"decoy: a persistence record of the service's own uid outside its proofs","rule_version":"` + ruleVersion + `"`,
		`"msg":"decoy: persistence rule seen","rule_version":"` + ruleVersion + `","target":"persistence rc 1"`,
		`"msg":"decoy: persistence rule seen","rule_version":"` + ruleVersion + `","target":"persistence autostart 3"`,
	} {
		if !strings.Contains(logs.String(), w) {
			t.Errorf("no %s", w)
		}
	}
}

// A target the service cannot stat for another reason than its absence fails the test with that reason; it is not
// skipped as absent (Codex F3 on #361): a file where a directory was (ENOTDIR), a link loop (ELOOP).
func TestPersistenceTargetUnknownFailsTheTest(t *testing.T) {
	u, targets := persistUnit(t, "")
	file := filepath.Join(u.f.dir, "plain")
	writeFile(t, file, "", 0o600)
	loop := filepath.Join(u.f.dir, "loop")
	must(t, os.Symlink(loop, loop))
	u.s.c.State.Persist = append(targets, PersistTarget{Path: filepath.Join(file, "authorized_keys"), Technique: "authorized-keys", Kind: "path"},
		PersistTarget{Path: filepath.Join(loop, "x"), Technique: "rc", Kind: "path"})
	u.startTest(t)
	u.clock.add(wantWait)
	u.tick(t)
	got := u.out.take()
	if len(got) != 1 || !strings.Contains(got[0], "persistence authorized-keys 4 unreachable (ENOTDIR)") ||
		!strings.Contains(got[0], "persistence rc 5 unreachable (ELOOP)") || strings.Contains(got[0], "rule not seen") {
		t.Fatalf("got %q", got)
	}
}

// The probe makes its attempt in a tree only when the tree at the path is the one the state names, checked on the
// tree it then uses: a tree swapped in after the service's own check proves no rule (critic F1 on the tree identity).
// A state without an identity still probes, as its test fails anyway; a tree it may only pass through is checked too.
func TestProbePersistTriesOnlyTheInstalledTree(t *testing.T) {
	tree := filepath.Join(t.TempDir(), "tree")
	must(t, os.Mkdir(tree, 0o300)) // no read, as the service sees dbus-1: only an O_PATH open gets its identity
	fsid, ino := treeID(t, tree)
	nonce := strings.Repeat("c", 32)
	for label, c := range map[string]struct {
		fs, ino uint64
		want    bool
	}{
		"the installed tree":    {fsid, ino, true},
		"another inode":         {fsid, ino + 1, false},
		"another file system":   {fsid + 1, ino, false},
		"no identity":           {0, 0, true},
		"a file system with no": {0, ino, false}, // FUSE gives no id: never the recorded tree
	} {
		if got := probePersist(PersistTarget{Path: tree, Technique: "unit", Kind: "dir", FS: c.fs, Ino: c.ino}, nonce); got != c.want {
			t.Errorf("%s: attempted %v", label, got)
		}
	}
	if probePersist(PersistTarget{Path: filepath.Join(tree, "absent"), Technique: "unit", Kind: "dir"}, nonce) ||
		probePersist(PersistTarget{Path: filepath.Join(tree, "absent"), Technique: "rc", Kind: "path"}, nonce) {
		t.Error("an absent target was attempted")
	}
}

// treeID is TreeID of the directory at p, opened as the service opens it.
func treeID(t *testing.T, p string) (fs, ino uint64) {
	t.Helper()
	fd, err := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fd) //nolint:errcheck // O_PATH
	fs, ino, err = TreeID(fd)
	must(t, err)
	return fs, ino
}

// A tree's identity is its file system's statfs id and inode, never st_dev, which btrfs allocates anew (Codex MED 5 on
// 5b20ceb). A FIFO, a file or a link at a tree's path is no tree and opening it does not block (Codex HIGH 4): the
// daily test says replaced.
func TestATreeIsKnownByItsFileSystemIDAndInode(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	must(t, os.Mkdir(tree, 0o700))
	fsid, ino := treeID(t, tree)
	var sf unix.Statfs_t
	must(t, unix.Statfs(tree, &sf))
	var st unix.Stat_t
	must(t, unix.Lstat(tree, &st))
	if want := uint64(uint32(sf.Fsid.Val[0]))<<32 | uint64(uint32(sf.Fsid.Val[1])); fsid != want || ino != st.Ino { //nolint:gosec // the id's bits
		t.Fatalf("identity %x:%d, want %x:%d", fsid, ino, want, st.Ino)
	}
	must(t, os.Remove(tree))
	must(t, unix.Mkfifo(tree, 0o600))
	done := make(chan []string, 1)
	go func() {
		done <- swapped(PersistTarget{Path: tree, Technique: "unit", Kind: "dir", FS: fsid, Ino: ino}, 1)
	}()
	select {
	case got := <-done:
		if !slices.Equal(got, []string{"persistence unit 1 replaced"}) {
			t.Fatalf("a FIFO at the tree: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO at the tree blocked")
	}
	for label, make := range map[string]func() error{
		"a file": func() error { return os.WriteFile(tree, nil, 0o600) },
		"a link": func() error { return os.Symlink(dir, tree) },
	} {
		must(t, os.Remove(tree))
		must(t, make())
		if _, _, err := treeIDAt(tree); err == nil {
			t.Errorf("%s at the tree has an identity", label)
		}
	}
}

// treeIDAt is TreeID of whatever is at p, opened as a directory would be.
func treeIDAt(p string) (fs, ino uint64, err error) {
	fd, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0, err
	}
	defer unix.Close(fd) //nolint:errcheck // O_PATH
	return TreeID(fd)
}

// A decoy is known by its file system's statfs id when the state has one, so a device number btrfs allocates anew at
// boot is no change (Codex MED 5 on 5b20ceb); a state before the id still compares the device. A FIFO at the name is a
// change, and opening it does not block.
func TestADecoyIsKnownByItsFileSystemID(t *testing.T) {
	f := newFixture(t)
	d := f.st.Decoys[0]
	fd, err := unix.Open(d.Path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(t, err)
	fsid, err := FSID(fd)
	must(t, errors.Join(err, unix.Close(fd)))
	for label, c := range map[string]struct {
		fs, dev uint64
		want    string
	}{
		"the file system, the device renumbered": {fsid, d.Dev + 1, ""},
		"another file system":                    {fsid + 1, d.Dev, "changed"},
		"no id, the device":                      {0, d.Dev, ""},
		"no id, another device":                  {0, d.Dev + 1, "changed"},
	} {
		e := d
		e.FS, e.Dev = c.fs, c.dev
		if got := changed(e); got != c.want {
			t.Errorf("%s: %q, want %q", label, got, c.want)
		}
	}
	must(t, os.Remove(d.Path))
	must(t, unix.Mkfifo(d.Path, 0o600))
	done := make(chan string, 1)
	go func() { done <- changed(d) }()
	select {
	case got := <-done:
		if got != "changed" {
			t.Fatalf("a FIFO at the decoy: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO at the decoy blocked")
	}
}

// A startup file that is a link proves nothing about what it points to: the install leaves one out, so one in the state
// became a link since, and the daily test fails it rather than count a link-only rule as coverage (Codex MED 14 on
// 5b20ceb, critic F3 on #387).
func TestALinkedStartupFileIsNoProof(t *testing.T) {
	u := newUnit(t)
	home := filepath.Dir(u.f.st.Decoys[0].Path)
	real, rc := filepath.Join(home, "zshrc.real"), filepath.Join(home, ".zshrc")
	writeFile(t, real, "", 0o600)
	must(t, os.Symlink(real, rc))
	profile, tree := filepath.Join(home, ".profile"), filepath.Join(home, "autostart")
	writeFile(t, profile, "", 0o600)
	must(t, os.Mkdir(tree+".real", 0o700))
	fsid, ino := treeID(t, tree+".real")
	must(t, os.Symlink(tree+".real", tree)) // a tree that is a link is another tree: replaced, never skipped
	u.s.c.State.Persist = []PersistTarget{{Path: rc, Technique: "rc", Kind: "path"}, {Path: profile, Technique: "rc", Kind: "path"},
		{Path: tree, Technique: "autostart", Kind: "dir", FS: fsid, Ino: ino}}
	proofs, causes := u.s.persistProofs("n")
	if len(proofs) != 2 || !slices.Equal(causes, []string{"persistence rc 1 now a link", "persistence autostart 3 replaced"}) {
		t.Fatalf("a linked startup file: %d proofs, causes %q", len(proofs), causes)
	}
	must(t, os.Remove(rc))
	writeFile(t, rc, "", 0o600)
	if proofs, _ := u.s.persistProofs("n"); len(proofs) != 3 {
		t.Fatalf("the file itself: %d proofs", len(proofs))
	}
}

// A state of #383 recorded a tree's device: the service compares it in the id's place until a reinstall records the id
// (Codex on #387, MED 2); such a state loads.
func TestATreesDeviceFromBeforeTheIDStillCounts(t *testing.T) {
	tree := filepath.Join(t.TempDir(), "tree")
	must(t, os.Mkdir(tree, 0o700))
	var st unix.Stat_t
	must(t, unix.Lstat(tree, &st))
	for label, c := range map[string]struct {
		dev  uint64
		want []string
	}{
		"its device":     {st.Dev, nil},
		"another device": {st.Dev + 1, []string{"persistence unit 1 replaced"}},
	} {
		if got := swapped(PersistTarget{Path: tree, Technique: "unit", Kind: "dir", Dev: c.dev, Ino: st.Ino}, 1); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q", label, got)
		}
	}
	legacy := PersistTarget{Dev: 7, Ino: 9}
	if !legacy.SameTree(0, 7, 9) || legacy.SameTree(0, 7, 8) || (PersistTarget{Ino: 9}).SameTree(0, 0, 9) {
		t.Error("a device and inode are both the identity, and no device is none")
	}
	f := newFixture(t)
	f.st.Persist = []PersistTarget{{Path: tree, Technique: "unit", Kind: "dir", Dev: st.Dev, Ino: st.Ino}}
	if _, err := decodeState(mustJSON(t, f.st)); err != nil {
		t.Fatalf("a state with a tree's device: %v", err)
	}
	f.st.Persist[0].FS = 1 // both: no state writes that
	if _, err := decodeState(mustJSON(t, f.st)); err == nil {
		t.Fatal("a tree with both an id and a device loaded")
	}
}
