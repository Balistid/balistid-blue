package install

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// The rules: -c first; writes and attribute changes of the shell's startup files, the user's units, autostart entries
// and authorized_keys, and opens of each private key, every line under its technique's key.
func TestPersistRulesText(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(string(persistRulesText(fakeHome, []string{"id_ed25519", "id_rsa"})), "\n"), "\n")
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
	want = append(want, w("dir", ".config/systemd/user", "wa", "unit"), w("dir", ".config/autostart", "wa", "autostart"),
		w("path", ".ssh/authorized_keys", "wa", "authorized-keys"), w("path", ".ssh/id_ed25519", "r", "key-read"),
		w("path", ".ssh/id_rsa", "r", "key-read"))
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
	for i := range maxSSHEntries {
		must(t, os.WriteFile(filepath.Join(ssh, fmt.Sprintf("x%d", i)), nil, 0o600))
	}
	if keys, err := sshKeys(r); err == nil {
		t.Fatalf("a listing over its cap: %q", keys)
	}
}
