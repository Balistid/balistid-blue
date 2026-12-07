package install

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// The rules: -c first; writes and attribute changes of the shell's startup files, the user's units, autostart entries
// and authorized_keys, and opens of each private key, every line under its technique's key; then the user's connects.
func TestPersistRulesText(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(string(persistRulesText(persistTargets(fakeHome, []string{"id_ed25519", "id_rsa"}), fakeUID)), "\n"), "\n")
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
	want = append(want, w("dir", ".config/systemd/user", "wa", "unit"), w("dir", ".config/systemd/user.control", "wa", "unit"),
		w("dir", ".local/share/systemd/user", "wa", "unit"), w("dir", ".config/autostart", "wa", "autostart"),
		w("path", ".ssh/authorized_keys", "wa", "authorized-keys"), open("b64", "id_ed25519"), open("b32", "id_ed25519"),
		open("b64", "id_rsa"), open("b32", "id_rsa"),
		fmt.Sprintf("-a always,exit -F arch=b64 -S connect -F uid=%d -F a2=16 -k balistid-decoy-net", fakeUID),
		fmt.Sprintf("-a always,exit -F arch=b64 -S connect -F uid=%d -F a2=28 -k balistid-decoy-net", fakeUID),
		fmt.Sprintf("-a always,exit -F arch=b32 -S connect -F uid=%d -F a2=16 -k balistid-decoy-net", fakeUID),
		fmt.Sprintf("-a always,exit -F arch=b32 -S connect -F uid=%d -F a2=28 -k balistid-decoy-net", fakeUID))
	if !slices.Equal(lines[2:], want) {
		t.Fatalf("rules\n%q\nwant\n%q", lines[2:], want)
	}
	for _, l := range lines[2:] {
		if strings.HasSuffix(l, " -k "+decoy.NetKey) {
			continue
		}
		technique := l[strings.LastIndex(l, decoy.PersistPrefix)+len(decoy.PersistPrefix):]
		if !slices.Contains(decoy.PersistTechniques, technique) {
			t.Errorf("%q: a key the service does not know", l)
		}
	}
}

// Only private keys by a plain id_ name are watched: no public key, link, directory or name a rule line cannot carry.
func TestSSHKeys(t *testing.T) {
	home := t.TempDir()
	r, err := os.OpenRoot(home)
	must(t, err)
	defer r.Close() //nolint:errcheck // test
	if keys, err := sshKeys(r); err != nil || keys != nil {
		t.Fatalf("no .ssh: %q, %v", keys, err)
	}
	ssh := filepath.Join(home, ".ssh")
	must(t, os.Mkdir(ssh, 0o700))
	for _, f := range []string{"id_rsa", "id_ed25519", "id_ed25519.pub", "known_hosts", "authorized_keys", "id_a b", "id_x\n", "id_"} {
		must(t, os.WriteFile(filepath.Join(ssh, f), nil, 0o600))
	}
	must(t, os.Mkdir(filepath.Join(ssh, "id_dir"), 0o700))
	must(t, os.Symlink("id_rsa", filepath.Join(ssh, "id_link")))
	keys, err := sshKeys(r)
	if err != nil || !slices.Equal(keys, []string{"id_ed25519", "id_rsa"}) {
		t.Fatalf("keys %q, %v", keys, err)
	}
	for i := range maxKeys - 2 {
		must(t, os.WriteFile(filepath.Join(ssh, fmt.Sprintf("id_k%02d", i)), nil, 0o600))
	}
	keys, err = sshKeys(r)
	if err != nil || len(keys) != 16 || len(persistTargets(fakeHome, keys)) > 32 {
		t.Fatalf("16 keys: %d, %v", len(keys), err)
	}
	must(t, os.WriteFile(filepath.Join(ssh, "id_k99"), nil, 0o600))
	if keys, err := sshKeys(r); err == nil {
		t.Fatalf("17 keys accepted: %q", keys)
	}
	for i := range maxSSHEntries {
		must(t, os.WriteFile(filepath.Join(ssh, fmt.Sprintf("x%d", i)), nil, 0o600))
	}
	if keys, err := sshKeys(r); err == nil {
		t.Fatalf("a listing over its cap: %q", keys)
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
		go func() { _, err := sshKeys(r); done <- err }()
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
	h.mkdir(t, long, 0o700)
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
