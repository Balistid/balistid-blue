package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
	"golang.org/x/sys/unix"
)

// The rules: -c first; writes and attribute changes of the shell's startup files, the user's units, autostart entries
// and authorized_keys, and opens of each private key, every line under its technique's key.
func TestPersistRulesText(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(string(persistRulesText(persistTargets(fakeHome, []string{"id_ed25519", "id_rsa"}))), "\n"), "\n")
	if lines[0] != "-c" || !strings.HasPrefix(lines[1], "## ") {
		t.Fatalf("head %q", lines[:2])
	}
	w := func(field, p, perm, technique string) string {
		return "-a always,exit -F " + field + "=" + fakeHome + "/" + p + " -F perm=" + perm + " -k balistid-decoy-persist-" + technique
	}
	var want []string
	for _, rc := range []string{".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile"} {
		want = append(want, w("path", rc, "wa", "rc"))
	}
	open := func(arch, k string) string {
		return "-a always,exit -F arch=" + arch + " -S open,openat,openat2 -F path=" + fakeHome + "/.ssh/" + k +
			" -k balistid-decoy-persist-key-read"
	}
	want = append(want, w("dir", ".config/systemd", "wa", "unit"), w("dir", ".local/share/systemd/user", "wa", "unit"),
		w("dir", ".config/environment.d", "wa", "unit"), w("dir", ".local/share/dbus-1", "wa", "unit"), w("dir", ".config/autostart", "wa", "autostart"),
		w("path", ".ssh/authorized_keys", "wa", "authorized-keys"), open("b64", "id_ed25519"), open("b32", "id_ed25519"),
		open("b64", "id_rsa"), open("b32", "id_rsa"))
	if !slices.Equal(lines[2:], want) {
		t.Fatalf("rules\n%q\nwant\n%q", lines[2:], want)
	}
	for _, l := range lines[2:] {
		technique := l[strings.LastIndex(l, decoy.PersistPrefix)+len(decoy.PersistPrefix):]
		if !slices.Contains(decoy.PersistTechniques, technique) {
			t.Errorf("%q: a key the service does not know", l)
		}
	}
}

// Only private keys by a plain id_ name are watched: no public key, link, directory or name a rule line cannot carry;
// a link named like a key is listed apart, as no rule on it sees a read of its key.
func TestSSHKeys(t *testing.T) {
	home := t.TempDir()
	r, err := os.OpenRoot(home)
	must(t, err)
	defer r.Close() //nolint:errcheck // test
	if keys, links, err := sshKeys(r); err != nil || keys != nil || links != nil {
		t.Fatalf("no .ssh: %q, %v", keys, err)
	}
	ssh := filepath.Join(home, ".ssh")
	must(t, os.Mkdir(ssh, 0o700))
	for _, f := range []string{"id_rsa", "id_ed25519", "id_ed25519.pub", "known_hosts", "authorized_keys", "id_a b.pub"} {
		must(t, os.WriteFile(filepath.Join(ssh, f), nil, 0o600))
	}
	must(t, os.Mkdir(filepath.Join(ssh, "id_dir"), 0o700))
	must(t, os.Symlink("id_rsa", filepath.Join(ssh, "id_link")))
	must(t, os.Symlink("id_rsa", filepath.Join(ssh, "id_b link")))
	must(t, os.Symlink("id_rsa.pub", filepath.Join(ssh, "id_link.pub")))
	keys, links, err := sshKeys(r)
	if err != nil || !slices.Equal(keys, []string{"id_ed25519", "id_rsa"}) || !slices.Equal(links, []string{"id_b link", "id_link"}) {
		t.Fatalf("keys %q, links %q, %v", keys, links, err)
	}
	for i := range maxKeys - 2 {
		must(t, os.WriteFile(filepath.Join(ssh, fmt.Sprintf("id_k%02d", i)), nil, 0o600))
	}
	keys, _, err = sshKeys(r)
	if err != nil || len(keys) != 16 || len(persistTargets(fakeHome, keys)) > 32 {
		t.Fatalf("16 keys: %d, %v", len(keys), err)
	}
	must(t, os.WriteFile(filepath.Join(ssh, "id_k99"), nil, 0o600))
	if keys, _, err := sshKeys(r); err == nil {
		t.Fatalf("17 keys accepted: %q", keys)
	}
	for i := range maxSSHEntries {
		must(t, os.WriteFile(filepath.Join(ssh, fmt.Sprintf("x%d", i)), nil, 0o600))
	}
	if keys, _, err := sshKeys(r); err == nil {
		t.Fatalf("a listing over its cap: %q", keys)
	}
}

// A key reached through a link is not watched, and the install says so in one line naming it; it still installs, as a
// dotfiles manager links keys, and no rule is written for the link.
func TestDecoyInstallSaysALinkedKeyIsNotWatched(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.mkdir(t, home+"/.ssh", 0o700)
	h.put(t, home+"/.ssh/id_real", nil, 0o600)
	must(t, os.Symlink("id_real", filepath.Join(h.cfg.Root, home, ".ssh", "id_ed25519")))
	var said []string
	h.cfg.Notice = func(line string) { said = append(said, line) }
	must(t, h.installDecoys(t, s))
	want := []string{`not watched: ~/.ssh/"id_ed25519" is a link; a rule on a link sees no read through it`}
	if !slices.Equal(said, want) {
		t.Fatalf("said %q", said)
	}
	rules := string(readFile(t, h, strings.TrimPrefix(persistRules, "/")))
	if !strings.Contains(rules, fakeHome+"/.ssh/id_real ") || strings.Contains(rules, "id_ed25519") {
		t.Fatalf("rules:\n%s", rules)
	}
}

// A link at a startup file or authorized_keys is named too: its rule sees no write through it and the lock skips it
// (critic F1 on #384); the install goes on, as dotfiles managers link them. A file there names nothing.
func TestDecoyInstallSaysALinkedStartupFileIsNotWatched(t *testing.T) {
	h, s := newDecoyHost(t)
	home := strings.TrimPrefix(fakeHome, "/")
	h.put(t, home+"/.zshrc.real", []byte("alias x=y\n"), 0o600)
	must(t, os.Symlink(".zshrc.real", filepath.Join(h.cfg.Root, home, ".zshrc")))
	h.put(t, home+"/.bashrc", []byte("alias x=y\n"), 0o600)
	h.mkdir(t, home+"/.ssh", 0o700)
	must(t, os.Symlink("/elsewhere", filepath.Join(h.cfg.Root, home, ".ssh", "authorized_keys")))
	var said []string
	h.cfg.Notice = func(line string) { said = append(said, line) }
	must(t, h.installDecoys(t, s))
	want := []string{"not watched: ~/.zshrc is a link; a rule on a link sees no write through it, and it is not locked",
		"not watched: ~/.ssh/authorized_keys is a link; a rule on a link sees no write through it, and it is not locked"}
	if !slices.Equal(said, want) {
		t.Fatalf("said %q", said)
	}
	for _, p := range installedState(t, h, s).Persist { // left out, so one that becomes a link later fails the test
		if p.Path == fakeHome+"/.zshrc" || p.Path == fakeHome+"/.ssh/authorized_keys" {
			t.Errorf("a linked %s is a target", p.Path)
		}
	}
	if rules := string(readFile(t, h, persistRules)); strings.Contains(rules, "path="+fakeHome+"/.zshrc ") ||
		!strings.Contains(rules, "path="+fakeHome+"/.bashrc ") {
		t.Errorf("a linked .zshrc has a rule, or .bashrc none:\n%s", rules)
	}
}

// A private key by a name no rule can carry stops the install: left out in silence, its reads reach no one.
func TestSSHKeysRefusesAKeyNoRuleCanName(t *testing.T) {
	for _, name := range []string{"id_a b", "id_x\n", "id_", "id_" + strings.Repeat("k", 65)} {
		home := t.TempDir()
		must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
		must(t, os.WriteFile(filepath.Join(home, ".ssh", name), nil, 0o600))
		r, err := os.OpenRoot(home)
		must(t, err)
		if keys, _, err := sshKeys(r); err == nil || !strings.Contains(err.Error(), "name no rule can carry") || !strings.Contains(err.Error(), strconv.Quote(name)) {
			t.Errorf("%q: keys %q, %v", name, keys, err)
		}
		must(t, r.Close())
	}
}

// A watched directory the kernel would take no rule for, or the daily test could not prove, stops the install before
// its first write and says what to run.
func TestDecoyInstallRefusesATreeNoRuleWatches(t *testing.T) {
	trees := 0
	for _, target := range persistTargets(fakeHome, nil) {
		if target.Kind != "dir" {
			continue
		}
		trees++
		for want, spoil := range map[string]func(p string){
			"is missing: as the user, mkdir -p ~/": func(p string) { must(t, os.Remove(p)) },
			"is closed to the service: as the user, chmod o+x ~/": func(p string) {
				must(t, os.Chmod(p, 0o750)) //nolint:gosec // umask 027's mode
			},
			"not a directory": func(p string) { must(t, os.Remove(p)); must(t, os.WriteFile(p, nil, 0o600)) },
		} {
			h, s := newDecoyHost(t)
			spoil(filepath.Join(h.cfg.Root, target.Path))
			before := snapshot(t, h.cfg.Root)
			err := h.installDecoys(t, s)
			unchanged(t, target.Path, h.cfg.Root, before)
			if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), strings.TrimPrefix(target.Path, fakeHome)) {
				t.Errorf("%s: %v, want %q", target.Path, err, want)
			}
			if len(s.cmds) != 0 {
				t.Errorf("%s: commands ran before the refusal: %q", target.Path, s.cmds)
			}
		}
	}
	if trees != 5 {
		t.Fatalf("%d watched trees", trees)
	}
	for _, parent := range []string{".config", ".local", ".local/share", ".local/share/systemd"} { // mkdir -p left it closed
		h, s := newDecoyHost(t)
		must(t, os.Chmod(filepath.Join(h.cfg.Root, fakeHome, parent), 0o750)) //nolint:gosec // umask 027's mode
		before := snapshot(t, h.cfg.Root)
		if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "closed to the service: as the user, chmod o+x ~/"+parent+";") {
			t.Errorf("%s closed: %v", parent, err)
		}
		unchanged(t, parent, h.cfg.Root, before)
	}
}

// A first install that stops while it places its files says what it left behind.
func TestAStoppedFirstInstallSaysWhatItLeft(t *testing.T) {
	h, s := newDecoyHost(t)
	run := h.cfg.Run
	h.cfg.Run = func(ctx context.Context, argv []string) error {
		err := run(ctx, argv)
		if filepath.Base(argv[0]) == "systemd-tmpfiles" { // after the checks the state's name turns into a directory
			err = errors.Join(err, os.MkdirAll(filepath.Join(h.cfg.Root, decoyState, "x"), 0o750))
		}
		return err
	}
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "new files are left in the home that no state names") {
		t.Fatalf("%v", err)
	}
}

// A FIFO or a link at ~/.ssh is refused at once: the root installer never waits on what the user put there.
func TestSSHKeysRefusesAFIFOAtOnce(t *testing.T) {
	for name, mk := range map[string]func(string) error{
		"fifo": func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"link": func(p string) error { return os.Symlink("/proc", p) },
	} {
		home := t.TempDir()
		must(t, mk(filepath.Join(home, ".ssh")))
		r, err := os.OpenRoot(home)
		must(t, err)
		done := make(chan error, 1)
		go func() { _, _, err := sshKeys(r); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: accepted", name)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the listing waits", name)
		}
		must(t, r.Close())
	}
}

// A home whose path makes the state longer than the service reads is refused before the first write, not after
// the decoys and the state are written (Codex F7 on #361).
func TestDecoyInstallRefusesAStateTooLongBeforeWriting(t *testing.T) {
	h, s := newDecoyHost(t)
	long := "home"
	for range 15 {
		long += "/" + strings.Repeat("h", 200)
	}
	h.homeWithTrees(t, "/"+long)
	acct := Account{UID: s.uid, GID: s.gid, Home: "/" + long}
	h.cfg.LookupAccount = func(string) (Account, error) { s.noWriteYet(); return acct, nil }
	before := snapshot(t, h.cfg.Root)
	err := h.installDecoys(t, s)
	if err == nil || !strings.Contains(err.Error(), "the service reads") {
		t.Fatalf("err %v", err)
	}
	if got := snapshot(t, h.cfg.Root); !maps.Equal(got, before) {
		t.Fatal("wrote before refusing")
	}
}

// A watched tree made after boot has no rule until a reboot: the install asks for one, not a restart (critic F3).
func TestATreeMadeSinceBootAsksForAReboot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	boot := time.Now()
	h.cfg.BootTime = func() (time.Time, error) { return boot, nil }
	must(t, h.installDecoys(t, s))
	if !s.rulesLoaded {
		t.Fatal("nothing made since boot, and a reboot asked for")
	}
	tree := filepath.Join(h.cfg.Root, fakeHome, ".config", "environment.d")
	must(t, os.RemoveAll(tree))
	must(t, os.Mkdir(tree, 0o700))
	must(t, os.Chmod(tree, 0o755))             //nolint:gosec // the mode the service needs
	editState(t, h, s, func(st *decoy.State) { // the maintainer clears the tree's identity, as the refusal asks
		for i := range st.Persist {
			if st.Persist[i].Path == fakeHome+"/.config/environment.d" {
				st.Persist[i].FS, st.Persist[i].Ino = 0, 0
			}
		}
	})
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a tree made since boot, and only a restart asked for")
	}
}

// The state names each watched tree's device and inode as installed, which the daily test compares (ADR 0097); a file
// or key has none. A reinstall stops before its first write at a tree that is not the one installed, as a planted tree
// would be blessed otherwise (critic F2); the maintainer removes its identity from the state as root, and the next
// install records the tree as it is.
func TestDecoyInstallRecordsEachTreesIdentity(t *testing.T) {
	h, s := newDecoyHost(t)
	check := func(label string) {
		t.Helper()
		trees := 0
		for _, p := range installedState(t, h, s).Persist {
			if p.Kind != "dir" {
				if p.FS != 0 || p.Ino != 0 {
					t.Errorf("%s: %s has an identity", label, p.Path)
				}
				continue
			}
			trees++
			fs, ino := treeIdentity(t, filepath.Join(h.cfg.Root, p.Path))
			if p.Ino == 0 || p.FS != fs || p.Ino != ino {
				t.Errorf("%s: %s recorded %x:%d, is %x:%d", label, p.Path, p.FS, p.Ino, fs, ino)
			}
		}
		if trees != 5 {
			t.Fatalf("%s: %d trees", label, trees)
		}
	}
	must(t, h.installDecoys(t, s))
	check("first install")
	other := func(fs uint64) {
		editState(t, h, s, func(st *decoy.State) {
			for i := range st.Persist {
				if strings.HasSuffix(st.Persist[i].Path, "/autostart") {
					st.Persist[i].FS += fs
				}
			}
		})
	}
	other(1) // the same inode on another file system is another tree
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "~/.config/autostart is not the one installed") {
		t.Fatalf("another file system: %v", err)
	}
	other(^uint64(0)) // back: minus one
	must(t, h.installDecoys(t, s))
	tree := filepath.Join(h.cfg.Root, fakeHome, ".config", "environment.d")
	must(t, os.Rename(tree, tree+".old"))
	must(t, os.Mkdir(tree, 0o700))
	must(t, os.Chmod(tree, 0o755)) //nolint:gosec // the mode the service needs
	before := snapshot(t, h.cfg.Root)
	err := h.installDecoys(t, s)
	unchanged(t, "a new tree", h.cfg.Root, before)
	if err == nil || !strings.Contains(err.Error(), "watched directory ~/.config/environment.d is not the one installed") ||
		!strings.Contains(err.Error(), "as root, "+forgetTree("/home/user/.config/environment.d")+"; then install again") {
		t.Fatalf("a new tree: %v", err)
	}
	if len(s.cmds) != 0 {
		t.Fatalf("ran before refusing: %q", s.cmds)
	}
	editState(t, h, s, func(st *decoy.State) {
		for i := range st.Persist {
			if strings.HasSuffix(st.Persist[i].Path, "/environment.d") {
				st.Persist[i].FS, st.Persist[i].Ino = 0, 0
			}
		}
	})
	must(t, h.installDecoys(t, s))
	check("reinstall after the maintainer cleared it")
}

// treeIdentity is decoy.TreeID of the directory at p.
func treeIdentity(t *testing.T, p string) (fs, ino uint64) {
	t.Helper()
	fd, err := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fd) //nolint:errcheck // O_PATH
	fs, ino, err = decoy.TreeID(fd)
	must(t, err)
	return fs, ino
}

// A tree moved into place keeps its birth time, so only an identity the state recorded before boot says the boot's
// rule hangs on it: a tree the state has no identity for asks for a reboot, even in a state from before boot (Codex
// HIGH 3 on 5b20ceb), as a state 5b1a55f wrote has none.
func TestAnAdoptedTreeAsksForAReboot(t *testing.T) {
	h, s := newDecoyHost(t)
	tree := filepath.Join(h.cfg.Root, fakeHome, ".config", "environment.d")
	must(t, os.Mkdir(tree+".old", 0o700))
	must(t, os.Chmod(tree+".old", 0o755)) //nolint:gosec // the mode the service needs
	must(t, h.installDecoys(t, s))
	editState(t, h, s, func(st *decoy.State) { // the identity cleared before boot, as a state before it has none
		for i := range st.Persist {
			if st.Persist[i].Path == fakeHome+"/.config/environment.d" {
				st.Persist[i].FS, st.Persist[i].Ino = 0, 0
			}
		}
	})
	time.Sleep(20 * time.Millisecond)
	boot := time.Now()
	h.cfg.BootTime = func() (time.Time, error) { return boot, nil }
	must(t, os.Rename(tree, tree+".gone"))
	must(t, os.Rename(tree+".old", tree))
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a tree moved in since boot, and only a restart asked for")
	}
}

// The installer opens a watched tree once, for its identity alone: a FIFO, a file or a link put at its path after the
// stat is refused at once, never opened to read (Codex HIGH 4 on 5b20ceb).
func TestATreesIdentityOpensNothingButADirectory(t *testing.T) {
	dir := t.TempDir()
	home, err := os.OpenRoot(dir)
	must(t, err)
	defer home.Close() //nolint:errcheck // read only
	must(t, os.Mkdir(filepath.Join(dir, "tree"), 0o700))
	if fs, dev, ino, err := treeAt(home, "tree"); err != nil || fs == 0 || dev != lstat(t, filepath.Join(dir, "tree")).Dev ||
		ino != lstat(t, filepath.Join(dir, "tree")).Ino {
		t.Fatalf("a directory: %x:%d, %v", fs, ino, err)
	}
	must(t, unix.Mkfifo(filepath.Join(dir, "fifo"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "file"), nil, 0o600))
	must(t, os.Symlink("tree", filepath.Join(dir, "link")))
	for _, name := range []string{"fifo", "file", "link"} {
		done := make(chan error, 1)
		go func() { _, _, _, err := treeAt(home, name); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: taken for a tree", name)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the open waits", name)
		}
	}
}

// Each decoy's file system id is recorded; a state before the ids gets them on the next install, from the decoy it
// just proved by its device. After that the device no longer counts, so btrfs numbering it anew at boot refuses
// nothing (Codex MED 5 on 5b20ceb).
func TestAnInstallRecordsEachDecoysFileSystemID(t *testing.T) {
	h, s := newDecoyHost(t)
	ids := func(label string) {
		t.Helper()
		for _, d := range installedState(t, h, s).Decoys {
			fd, err := unix.Open(inHome(h, d.Path), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			must(t, err)
			fsid, err := decoy.FSID(fd)
			must(t, errors.Join(err, unix.Close(fd)))
			if d.FS == 0 || d.FS != fsid {
				t.Fatalf("%s: decoy %d recorded %x, is %x", label, d.Number, d.FS, fsid)
			}
		}
	}
	must(t, h.installDecoys(t, s))
	ids("first install")
	editState(t, h, s, func(st *decoy.State) {
		for i := range st.Decoys {
			st.Decoys[i].FS = 0
		}
	})
	must(t, h.installDecoys(t, s))
	ids("a state before the ids")
	editState(t, h, s, func(st *decoy.State) {
		for i := range st.Decoys {
			st.Decoys[i].Dev++
		}
	})
	must(t, h.installDecoys(t, s))
}

// The refusal's command forgets one tree's identity through a new file renamed over the state, with the state's owner
// and mode: the state stays whole if any step fails, and the next install records the tree (Codex MED 6 on 5b20ceb).
func TestForgettingATreeLeavesAWholeState(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	tree := decoy.PersistTarget{Path: "/home/m/.config/autostart", Technique: "autostart", Kind: "dir", FS: 7, Ino: 9}
	kept := decoy.PersistTarget{Path: "/home/m/.config/systemd/user", Technique: "unit", Kind: "dir", FS: 7, Ino: 8}
	b, err := json.Marshal(decoy.State{SchemaVersion: decoy.SchemaVersion, Persist: []decoy.PersistTarget{tree, kept}})
	must(t, err)
	must(t, os.WriteFile(state, b, 0o640)) //nolint:gosec // the state's own mode
	cmd := strings.ReplaceAll(forgetTree(tree.Path), "/"+decoyState, state)
	run := func(path string) error {
		c := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd) //nolint:gosec // the refusal's command, as root runs it
		c.Env = []string{"PATH=" + path}
		return c.Run()
	}
	if err := run(t.TempDir()); err == nil || string(readAll(t, state)) != string(b) { // no jq: a step fails
		t.Fatalf("a failed step: %v, state %s", err, readAll(t, state))
	}
	must(t, run(os.Getenv("PATH")))
	var got decoy.State
	must(t, json.Unmarshal(readAll(t, state), &got))
	tree.FS, tree.Ino = 0, 0
	if !slices.Equal(got.Persist, []decoy.PersistTarget{tree, kept}) || lstat(t, state).Mode&0o777 != 0o640 {
		t.Fatalf("after: %+v, mode %o", got.Persist, lstat(t, state).Mode&0o777)
	}
}

func readAll(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // a test file
	must(t, err)
	return b
}

// A state written in this boot, by a run before or by hand, recorded nothing the boot's rules saw: the next run asks
// for a reboot until one comes (Codex HIGH 3 on 5b20ceb).
func TestAStateWrittenThisBootAsksForAReboot(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	time.Sleep(20 * time.Millisecond)
	boot := time.Now()
	h.cfg.BootTime = func() (time.Time, error) { return boot, nil }
	must(t, h.installDecoys(t, s))
	if !s.rulesLoaded {
		t.Fatal("a state from before boot, and a reboot asked for")
	}
	must(t, h.installDecoys(t, s))
	if s.rulesLoaded {
		t.Fatal("a state the run before wrote in this boot, and only a restart asked for")
	}
}

// A decoy is read through a descriptor that opens the name alone: a FIFO there stops a reinstall at once, and a link to
// the decoy moved aside is not the decoy (Codex HIGH 4 on 5b20ceb, the same shape).
func TestAReinstallTakesNothingButTheDecoyItself(t *testing.T) {
	for label, swap := range map[string]func(p string) error{
		"a FIFO": func(p string) error { return errors.Join(os.Remove(p), unix.Mkfifo(p, 0o600)) },
		"a link to it": func(p string) error {
			return errors.Join(os.Rename(p, p+".aside"), os.Symlink(filepath.Base(p)+".aside", p))
		},
	} {
		h, s := newDecoyHost(t)
		must(t, h.installDecoys(t, s))
		must(t, swap(inHome(h, installedState(t, h, s).Decoys[0].Path)))
		done := make(chan error, 1)
		go func() { done <- h.installDecoys(t, s) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "installed decoy 1 is not the file the state records") {
				t.Errorf("%s: %v", label, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the reinstall waits", label)
		}
	}
}

// A watched tree that is a link is refused before the first write with advice to move it aside.
func TestALinkedTreeIsRefused(t *testing.T) {
	h, s := newDecoyHost(t)
	tree := filepath.Join(h.cfg.Root, fakeHome, ".config", "autostart")
	must(t, os.Rename(tree, tree+".real"))
	must(t, os.Symlink("autostart.real", tree))
	err := h.installDecoys(t, s)
	if err == nil || !strings.Contains(err.Error(), "watched directory ~/.config/autostart is a link or not a directory: as the user, move it aside") {
		t.Fatalf("a linked tree: %v", err)
	}
}

// A state of #383 recorded a tree's device, not its file system id: the reinstall compares the device once, refuses a
// tree that is not that one, and records the id in its place (Codex on #387, MED 2).
func TestAStateWithATreesDeviceIsMigrated(t *testing.T) {
	h, s := newDecoyHost(t)
	must(t, h.installDecoys(t, s))
	legacy := func(dev uint64) {
		editState(t, h, s, func(st *decoy.State) {
			for i, p := range st.Persist {
				if p.Kind == "dir" {
					st.Persist[i].FS, st.Persist[i].Dev = 0, lstat(t, filepath.Join(h.cfg.Root, p.Path)).Dev+dev
				}
			}
		})
	}
	legacy(1) // another device: another tree
	if err := h.installDecoys(t, s); err == nil || !strings.Contains(err.Error(), "is not the one installed") {
		t.Fatalf("another device: %v", err)
	}
	legacy(0)
	must(t, h.installDecoys(t, s))
	for _, p := range installedState(t, h, s).Persist {
		if p.Kind == "dir" && (p.FS == 0 || p.Dev != 0) {
			t.Fatalf("%s: fs %x, dev %d after the migration", p.Path, p.FS, p.Dev)
		}
	}
}
