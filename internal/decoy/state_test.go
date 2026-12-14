package decoy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const testTopic = "AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMM"

// fixture is a host in a temp dir: Laurel's directory, three decoys in a home, the test decoy and the state.
type fixture struct {
	dir, log, state, topic string
	st                     State
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir()}
	for _, d := range []string{"laurel", "home", "lib"} {
		if err := os.Mkdir(filepath.Join(f.dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.log = filepath.Join(f.dir, "laurel", "audit.log")
	writeFile(t, f.log, "", 0o640)
	f.st = State{SchemaVersion: 1, TestPath: filepath.Join(f.dir, "lib", "test-key")}
	writeFile(t, f.st.TestPath, "test decoy\n", 0o640)
	f.st.TestIno = statDecoy(t, 0, f.st.TestPath).Ino
	for n := 1; n <= 3; n++ {
		p := filepath.Join(f.dir, "home", "key-"+string(rune('0'+n)))
		writeFile(t, p, "not a key\n", 0o600)
		f.st.Decoys = append(f.st.Decoys, statDecoy(t, n, p))
	}
	f.state = filepath.Join(f.dir, "lib", "state.json")
	writeFile(t, f.state, string(mustJSON(t, f.st)), 0o640)
	f.topic = filepath.Join(f.dir, "lib", "topic")
	writeFile(t, f.topic, testTopic+"\n", 0o640)
	return f
}

// mine is the test's own uid and group, standing in for root and balistid-decoy.
func mine() Owner { return Owner{UID: os.Getuid(), GID: os.Getgid()} }

func statDecoy(t *testing.T, n int, p string) Decoy {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return Decoy{Number: n, Path: p, Dev: st.Dev, Ino: st.Ino, UID: st.Uid, CtimeSec: st.Ctim.Sec, CtimeNsec: st.Ctim.Nsec}
}

func writeFile(t *testing.T, p, data string, mode os.FileMode) {
	t.Helper()
	_ = os.Chmod(p, 0o600) // a read-only mode from an earlier case; a missing file is created below
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // the umask may have taken bits away
		t.Fatal(err)
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadState(t *testing.T) {
	f := newFixture(t)
	st, err := LoadState(f.state, mine())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Decoys) != 3 || st.Decoys[1] != f.st.Decoys[1] || st.TestPath != f.st.TestPath {
		t.Fatalf("loaded %+v", st)
	}
	five := append(append([]Decoy{}, f.st.Decoys...), Decoy{4, "/d/4", 1, 4, 0, 0, 1, 0}, Decoy{5, "/d/5", 1, 5, 0, 0, 1, 999999999})
	if _, err := decodeState(mustJSON(t, State{SchemaVersion: 1, Decoys: five, TestPath: "/t", TestIno: 9})); err != nil {
		t.Errorf("five decoys: %v", err)
	}
	if _, err := decodeState(append(mustJSON(t, f.st), " \n"...)); err != nil {
		t.Errorf("trailing space: %v", err)
	}
}

func TestLoadStateRefuses(t *testing.T) {
	f := newFixture(t)
	good := string(mustJSON(t, f.st))
	edit := func(fn func(s *State)) string {
		s := f.st
		s.Decoys = append([]Decoy{}, f.st.Decoys...)
		fn(&s)
		return string(mustJSON(t, s))
	}
	d := func(i int, fn func(d *Decoy)) string { return edit(func(s *State) { fn(&s.Decoys[i]) }) }
	for name, data := range map[string]string{
		"an unknown key":           strings.Replace(good, `"test_path"`, `"extra":1,"test_path"`, 1),
		"an unknown decoy key":     strings.Replace(good, `"number":1,`, `"number":1,"mode":1,`, 1),
		"data after the object":    good + "{}",
		"a list":                   "[" + good + "]",
		"schema 2":                 edit(func(s *State) { s.SchemaVersion = 2 }),
		"no schema":                strings.Replace(good, `"schema_version":1,`, "", 1),
		"two decoys":               edit(func(s *State) { s.Decoys = s.Decoys[:2] }),
		"six decoys":               edit(func(s *State) { s.Decoys = append(s.Decoys, s.Decoys...) }),
		"a number repeated":        d(1, func(d *Decoy) { d.Number = 1 }),
		"number 0":                 d(0, func(d *Decoy) { d.Number = 0 }),
		"number 6":                 d(0, func(d *Decoy) { d.Number = 6 }),
		"a relative path":          d(0, func(d *Decoy) { d.Path = "home/key" }),
		"a path with ..":           d(0, func(d *Decoy) { d.Path = "/h/../key" }),
		"a path ending in /":       d(0, func(d *Decoy) { d.Path = "/h/key/" }),
		"a path with a space":      d(0, func(d *Decoy) { d.Path = "/h/a key" }),
		"a path with a newline":    d(0, func(d *Decoy) { d.Path = "/h/a\nkey" }),
		"a path not ASCII":         d(0, func(d *Decoy) { d.Path = "/h/klíč" }),
		"a path too long":          d(0, func(d *Decoy) { d.Path = "/" + strings.Repeat("a", maxPath) }),
		"a path repeated":          d(1, func(d *Decoy) { d.Path = f.st.Decoys[0].Path }),
		"the test path a decoy":    d(2, func(d *Decoy) { d.Path = f.st.TestPath }),
		"no inode":                 d(2, func(d *Decoy) { d.Ino = 0 }),
		"an inode past int64":      d(2, func(d *Decoy) { d.Ino = math.MaxInt64 + 1 }),
		"an inode repeated":        d(2, func(d *Decoy) { d.Ino = f.st.Decoys[0].Ino }),
		"the test inode a decoy's": edit(func(s *State) { s.TestIno = s.Decoys[1].Ino }),
		"no test inode":            edit(func(s *State) { s.TestIno = 0 }),
		"a test inode past int64":  edit(func(s *State) { s.TestIno = math.MaxInt64 + 1 }),
		"a negative uid":           strings.Replace(good, `"uid":`, `"uid":-`, 1),
		"no ctime":                 strings.Replace(good, `"ctime_sec":`, `"ctime_secs":`, 1),
		"ctime 0":                  d(1, func(d *Decoy) { d.CtimeSec, d.CtimeNsec = 0, 0 }),
		"ctime nsec past a second": d(1, func(d *Decoy) { d.CtimeNsec = 1e9 }),
		"ctime nsec negative":      d(1, func(d *Decoy) { d.CtimeNsec = -1 }),
		"a relative test path":     edit(func(s *State) { s.TestPath = "lib/test-key" }),
		"no test path":             strings.Replace(good, `"test_path"`, `"test_paths"`, 1),
		"over the cap":             good + strings.Repeat(" ", maxStateBytes),
		"not JSON":                 "schema_version=1",
		"a string for a number":    strings.Replace(good, `"number":1,`, `"number":"1",`, 1),
		"a decoy that is a list":   strings.Replace(good, `"decoys":[`, `"decoys":[[],`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			writeFile(t, f.state, data, 0o640)
			if _, err := LoadState(f.state, mine()); err == nil {
				t.Fatal("loaded")
			} else if strings.Contains(err.Error(), f.dir) {
				t.Fatalf("the error names a path: %v", err)
			}
		})
	}
}

func TestLoadStateChecksTheFile(t *testing.T) {
	f := newFixture(t)
	good := string(mustJSON(t, f.st))
	for _, mode := range []os.FileMode{0o640, 0o600, 0o400} {
		writeFile(t, f.state, good, mode)
		if _, err := LoadState(f.state, mine()); err != nil {
			t.Errorf("mode %v: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o644, 0o660, 0o641, 0o740, 0o700} {
		writeFile(t, f.state, good, mode)
		if _, err := LoadState(f.state, mine()); err == nil {
			t.Errorf("mode %v loaded", mode)
		}
	}
	writeFile(t, f.state, good, 0o640)
	if _, err := LoadState(f.state, Owner{UID: os.Getuid() + 1, GID: os.Getgid()}); err == nil {
		t.Error("a file of another uid loaded")
	}
	if _, err := LoadState(f.state, Owner{UID: os.Getuid(), GID: os.Getgid() + 1}); err == nil {
		t.Error("a file of another group than the service's loaded")
	}
	link := filepath.Join(f.dir, "link")
	if err := os.Symlink(f.state, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(f.dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o640); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo, filepath.Join(f.dir, "lib"), filepath.Join(f.dir, "missing")} {
		_, err := LoadState(p, mine())
		if err == nil {
			t.Errorf("%s loaded", filepath.Base(p))
		} else if strings.Contains(err.Error(), f.dir) {
			t.Errorf("the error names a path: %v", err)
		}
	}
}

func TestGroupIsTheServicesOnly(t *testing.T) {
	mine := uint32(os.Getgid()) //nolint:gosec // a gid fits uint32
	for gid, want := range map[uint32]bool{0: mine == 0, mine: true, mine + 1: false, 65534: mine == 65534} {
		if got := groupOK(gid, int(mine)); got != want {
			t.Errorf("groupOK(%d) = %v, want %v", gid, got, want)
		}
	}
}

func TestLoadStateRefusesAnotherGroup(t *testing.T) {
	f := newFixture(t)
	other := -1
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getgid() && g != 0 && os.Chown(f.state, -1, g) == nil {
			other = g
			break
		}
	}
	if other < 0 {
		t.Skip("no second group to give the state file")
	}
	if _, err := LoadState(f.state, mine()); err == nil {
		t.Fatalf("a state of group %d loaded", other)
	}
}

func TestLoadTopic(t *testing.T) {
	f := newFixture(t)
	for data, ok := range map[string]bool{
		testTopic + "\n":                      true,
		testTopic:                             true,
		strings.Repeat("a_-9", 16):            true,
		testTopic[:31]:                        false,
		strings.Repeat("a", 65):               false,
		testTopic + "\n\n":                    false,
		"\n" + testTopic:                      false,
		testTopic[:40] + "/" + testTopic[:11]: false,
		testTopic[:40] + " " + testTopic[:11]: false,
		testTopic[:40] + "." + testTopic[:11]: false,
		"":                                    false,
	} {
		writeFile(t, f.topic, data, 0o640)
		got, err := LoadTopic(f.topic, mine())
		if (err == nil) != ok || (ok && got != strings.TrimSuffix(data, "\n")) {
			t.Errorf("%q: %q, %v; want ok %v", data, got, err, ok)
		}
		if err != nil && strings.Contains(err.Error(), data[:min(len(data), 8)]) && data != "" {
			t.Errorf("%q: the error carries the topic: %v", data, err)
		}
	}
	writeFile(t, f.topic, testTopic, 0o644)
	if _, err := LoadTopic(f.topic, mine()); err == nil {
		t.Error("a topic every uid reads loaded")
	}
}

func FuzzDecodeState(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"decoys":[{"number":1,"path":"/a","dev":1,"ino":2,"uid":3,"ctime_sec":1,"ctime_nsec":0},` +
		`{"number":2,"path":"/b","dev":1,"ino":3,"uid":3,"ctime_sec":1,"ctime_nsec":1},` +
		`{"number":3,"path":"/c","dev":1,"ino":4,"uid":3,"ctime_sec":2,"ctime_nsec":0}],"test_path":"/t","test_ino":5}`))
	f.Add([]byte(`{"schema_version":1,"decoys":[],"test_path":"/t"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := decodeState(data)
		if err != nil {
			return
		}
		if len(s.Decoys) < minDecoys || len(s.Decoys) > maxDecoys || s.SchemaVersion != SchemaVersion || !plainPath(s.TestPath) ||
			s.TestIno == 0 || s.TestIno > math.MaxInt64 {
			t.Fatalf("decoded %+v", s)
		}
		seen := map[string]bool{s.TestPath: true}
		for _, d := range s.Decoys {
			if !plainPath(d.Path) || seen[d.Path] || d.Ino == s.TestIno || d.Ino == 0 || d.Ino > math.MaxInt64 || d.Number < 1 || d.Number > maxDecoys ||
				d.CtimeSec < 1 || d.CtimeNsec < 0 || d.CtimeNsec >= 1e9 {
				t.Fatalf("decoded decoy %+v", d)
			}
			seen[d.Path] = true
		}
		again, err := decodeState(mustJSON(t, s))
		if err != nil || len(again.Decoys) != len(s.Decoys) {
			t.Fatalf("a decoded state does not decode again: %v", err)
		}
	})
}

func TestStateErrorsSayWhy(t *testing.T) {
	f := newFixture(t)
	good := string(mustJSON(t, f.st))
	if _, err := LoadState(f.state+".missing", mine()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing state: %v", err)
	}
	if _, err := LoadTopic(f.topic+".missing", mine()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing topic: %v", err)
	}
	var syntax *json.SyntaxError
	if _, err := decodeState([]byte("schema_version=1")); !errors.As(err, &syntax) {
		t.Errorf("not JSON: %v", err)
	}
	six := append(append([]Decoy{}, f.st.Decoys...), Decoy{4, "/d/4", 1, 4, 0, 0, 1, 0}, Decoy{5, "/d/5", 1, 5, 0, 0, 1, 0},
		Decoy{6, "/d/6", 1, 6, 0, 0, 1, 0})
	if _, err := decodeState(mustJSON(t, State{SchemaVersion: 1, Decoys: six, TestPath: "/t", TestIno: 9})); err == nil || !strings.Contains(err.Error(), "6 decoys, want 3 to 5") {
		t.Errorf("six decoys: %v", err)
	}
	for _, c := range []struct {
		name, want string
		path       string
		owner      Owner
		mode       os.FileMode
	}{
		{"a directory", "not a regular file", filepath.Join(f.dir, "lib"), mine(), 0o640},
		{"another uid", "not of uid", f.state, Owner{UID: os.Getuid() + 1, GID: os.Getgid()}, 0o640},
		{"another group", "not the service's", f.state, Owner{UID: os.Getuid(), GID: os.Getgid() + 1}, 0o640},
		{"a mode for all", "more than -rw-r-----", f.state, mine(), 0o644},
	} {
		writeFile(t, f.state, good, c.mode)
		if _, err := LoadState(c.path, c.owner); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// state.json is read up to 16 KiB and the topic's file up to 128 bytes.
func TestReadOwnedCaps(t *testing.T) {
	f := newFixture(t)
	good := string(mustJSON(t, f.st))
	writeFile(t, f.state, good+strings.Repeat(" ", 16<<10-len(good)), 0o640)
	if _, err := LoadState(f.state, mine()); err != nil {
		t.Errorf("a state of 16 KiB: %v", err)
	}
	writeFile(t, f.state, good+strings.Repeat(" ", 16<<10+1-len(good)), 0o640)
	if _, err := LoadState(f.state, mine()); err == nil || !strings.Contains(err.Error(), "over 16384 bytes") {
		t.Errorf("a state past 16 KiB: %v", err)
	}
	writeFile(t, f.topic, strings.Repeat("a", 128), 0o640)
	if _, err := LoadTopic(f.topic, mine()); err == nil || !strings.Contains(err.Error(), "not 32 to 64") {
		t.Errorf("a topic file of 128 bytes: %v", err)
	}
	writeFile(t, f.topic, strings.Repeat("a", 129), 0o640)
	if _, err := LoadTopic(f.topic, mine()); err == nil || !strings.Contains(err.Error(), "over 128 bytes") {
		t.Errorf("a topic file past 128 bytes: %v", err)
	}
	p := filepath.Join(f.dir, "ten")
	writeFile(t, p, "0123456789", 0o640)
	if b, err := readOwned(p, 10, mine()); err != nil || string(b) != "0123456789" {
		t.Errorf("a file of its cap: %q, %v", b, err)
	}
}

func TestStateTakesTheLargestInodeAndPath(t *testing.T) {
	f := newFixture(t)
	s := f.st
	s.Decoys = append([]Decoy{}, f.st.Decoys...)
	s.Decoys[0].Ino, s.TestIno = math.MaxInt64, math.MaxInt64-1
	if _, err := decodeState(mustJSON(t, s)); err != nil {
		t.Errorf("a decoy's inode of int64's largest: %v", err)
	}
	s.Decoys[0].Ino, s.TestIno = math.MaxInt64-1, math.MaxInt64
	if _, err := decodeState(mustJSON(t, s)); err != nil {
		t.Errorf("the test inode of int64's largest: %v", err)
	}
	long := "/" + strings.Repeat("a", 4095)
	for p, ok := range map[string]bool{long: true, long + "a": false, "/h/~key": true, "/h/a key": false, "/h/a\x7fkey": false} {
		if plainPath(p) != ok {
			t.Errorf("plainPath of %d bytes %q: want %v", len(p), p[len(p)-6:], ok)
		}
	}
}

func TestBareDropsThePathAndTheURL(t *testing.T) {
	for _, err := range []error{
		&fs.PathError{Op: "open", Path: "/h/key", Err: syscall.ENOENT},
		&url.Error{Op: "Post", URL: "https://ntfy.sh/topic", Err: syscall.ENOENT},
		syscall.ENOENT,
	} {
		if got := bare(err); got != syscall.ENOENT { //nolint:errorlint // the very error, unwrapped
			t.Errorf("bare(%v) = %v", err, got)
		}
	}
}

// The mode is the sensor's or none, and over the sensor the state names no persistence target and no lock (ADR 0104).
func TestStateModeIsTheSensorsAlone(t *testing.T) {
	f := newFixture(t)
	st := f.st
	st.Persist, st.Locks, st.Mode = nil, nil, ModeSensor
	if got, err := decodeState(mustJSON(t, st)); err != nil || got.Mode != ModeSensor {
		t.Fatalf("the sensor's mode: %+v, %v", got, err)
	}
	st.Mode = "recorder"
	if _, err := decodeState(mustJSON(t, st)); err == nil || !strings.Contains(err.Error(), `mode "recorder"`) {
		t.Errorf("another mode: %v", err)
	}
	st.Mode = ModeSensor
	for name, change := range map[string]func(*State){
		"a lock": func(s *State) { s.Locks = []string{"/h/.bashrc"} },
		"a persistence target": func(s *State) {
			s.Persist = []PersistTarget{{Path: "/h/.bashrc", Technique: PersistTechniques[0], Kind: "path"}}
		},
	} {
		s := st
		change(&s)
		if _, err := decodeState(mustJSON(t, s)); err == nil || !strings.Contains(err.Error(), "over the sensor") {
			t.Errorf("%s over the sensor: %v", name, err)
		}
	}
}
