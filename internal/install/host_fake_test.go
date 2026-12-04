package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const maint = "maint"

// fakeSystem stands in for what the installer asks of the host besides its files: systemd's answers before and
// after the reload, users and groups, the commands it runs and the decision it logs.
type fakeSystem struct {
	root         string
	cmds, logs   []string
	rulesLoaded  bool                         // what the last Decoy returned
	units, after map[string]map[string]string // unit to properties overriding a unit not installed yet
	reloaded     bool
	showErr      error
	failCmd      string // the base name of a command that fails
	groupMade    bool
	untouched    map[string]string // the root before the run: no check may see it changed
	checkedLate  bool
	t            *testing.T
	uid, gid     int
	noLaurel     bool
}

// newComponentHost is a fake host with the directories every Linux host has, the maintainer's key installed and a
// signed decoy release downloaded.
func newComponentHost(t *testing.T) (*fakeHost, *fakeSystem) {
	t.Helper()
	h := newHost(t)
	for _, dir := range []string{"etc/systemd/system", "usr/local/lib", "var/lib"} {
		h.mkdir(t, dir, 0o755)
	}
	h.release(t)
	s := &fakeSystem{root: h.cfg.Root, units: map[string]map[string]string{}, after: map[string]map[string]string{},
		t: t, uid: os.Getuid(), gid: os.Getgid()}
	if s.uid < 1000 || s.uid > 60000 {
		t.Fatalf("the tests stand for the maintainer with their own uid, %d, which is not a regular user's", s.uid)
	}
	h.cfg.Run, h.cfg.Show, h.cfg.LookupUser, h.cfg.LookupGroup, h.cfg.Log = s.run, s.show, s.lookupUser, s.lookupGroup, s.log
	return h, s
}

func (s *fakeSystem) run(_ context.Context, argv []string) error {
	s.cmds = append(s.cmds, strings.Join(argv, " "))
	switch path.Base(argv[0]) {
	case s.failCmd:
		return errors.New("exit status 1")
	case "systemd-sysusers":
		s.groupMade = true
	case "systemd-tmpfiles":
		p := filepath.Join(s.root, "var/lib/balistid")
		if err := os.Mkdir(p, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { //nolint:gosec // as tmpfiles.conf makes it
			return err
		}
		return os.Chmod(p, 0o755) //nolint:gosec // as tmpfiles.conf makes it
	case "systemctl":
		s.reloaded = true
	}
	return nil
}

// noWriteYet records a check that ran after the root had changed.
func (s *fakeSystem) noWriteYet() {
	if s.untouched != nil && !s.reloaded && !maps.Equal(snapshot(s.t, s.root), s.untouched) {
		s.checkedLate = true
	}
}

func (s *fakeSystem) show(_ context.Context, names, props []string) ([]map[string]string, error) {
	s.noWriteYet()
	if !slices.Equal(props, unitProps) {
		return nil, errors.New("asked for other properties")
	}
	if s.showErr != nil {
		return nil, s.showErr
	}
	out := []map[string]string{}
	for _, u := range names {
		b := map[string]string{"Id": u, "ActiveState": "inactive", "DropInPaths": "", "FragmentPath": ""}
		over := s.units[u]
		if s.reloaded {
			b["FragmentPath"], over = unitDir+u, s.after[u]
		}
		maps.Copy(b, over)
		out = append(out, b)
	}
	return out, nil
}

func (s *fakeSystem) lookupUser(name string) (int, error) {
	s.noWriteYet()
	uid, ok := map[string]int{maint: s.uid, "daemon": 2, "nobody": 65534,
		"_laurel": 950, "balistid-ledger": s.uid, "balistid-collector": s.uid}[name]
	if !ok || name == "_laurel" && s.noLaurel || name != "_laurel" && strings.HasPrefix(name, "balistid-") && !s.groupMade {
		return 0, errors.New("unknown user")
	}
	return uid, nil
}

func (s *fakeSystem) lookupGroup(name string) (int, error) {
	if !slices.Contains([]string{"balistid-ledger", "balistid-collector"}, name) || !s.groupMade {
		return 0, errors.New("unknown group")
	}
	return s.gid, nil
}

func (s *fakeSystem) log(_ context.Context, d Decision) { s.logs = append(s.logs, d.Line()) }

func entryOf(mode fs.FileMode, uid, gid int, data []byte) string {
	what := ""
	if data != nil {
		sum := sha256.Sum256(data)
		what = hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%v %d:%d %s", mode, uid, gid, what)
}

func (h *fakeHost) relink(t *testing.T, dir string) {
	t.Helper()
	real := filepath.Join(h.cfg.Root, dir+"-real")
	must(t, os.Rename(filepath.Join(h.cfg.Root, dir), real))
	must(t, os.Symlink(filepath.Base(real), filepath.Join(h.cfg.Root, dir)))
}

func (h *fakeHost) chmod(t *testing.T, name string, mode fs.FileMode) {
	t.Helper()
	if fi, err := os.Lstat(filepath.Join(h.cfg.Root, name)); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		must(t, os.Chmod(filepath.Join(h.cfg.Root, name), mode))
	}
}

func (h *fakeHost) symlink(t *testing.T, target, name string) {
	t.Helper()
	must(t, os.Symlink(target, filepath.Join(h.cfg.Root, name)))
}
