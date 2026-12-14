package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

const (
	testTopic = "test-topic-of-thirty-two-chars-x"
	testNonce = "0123456789abcdef0123456789abcdef"
)

// testHost is a host of files the test owns: a valid state whose test decoy exists, a topic, an empty log.
func testHost(t *testing.T) (host, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	h := host{state: filepath.Join(dir, "state.json"), topic: filepath.Join(dir, "topic"), log: filepath.Join(dir, "audit.log"),
		bin: "/usr/bin/balistid-decoy", base: "https://127.0.0.1:9/", owner: decoy.Owner{UID: os.Getuid(), GID: os.Getgid()}}
	test := filepath.Join(dir, "test-decoy")
	st := fmt.Sprintf(`{"schema_version":1,"decoys":[{"number":1,"path":"/h/a","dev":1,"ino":11,"uid":1000,"ctime_sec":1,"ctime_nsec":0},`+
		`{"number":2,"path":"/h/b","dev":1,"ino":12,"uid":1000,"ctime_sec":1,"ctime_nsec":0},`+
		`{"number":3,"path":"/h/c","dev":1,"ino":13,"uid":1000,"ctime_sec":1,"ctime_nsec":0}],`+
		`"test_path":%q,"test_ino":14}`, test)
	for path, data := range map[string]string{h.state: st, h.topic: testTopic + "\n", h.log: "", test: "key"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	h.stderr = &stderr
	return h, &stderr
}

// stopped is a context that has ended: serve's Run then sends nothing out and returns.
func stopped() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestRunRefusesOtherArguments(t *testing.T) {
	h, stderr := testHost(t)
	for _, args := range [][]string{{"serve"}, {"probe"}, {"probe", "a", "b"}, {"-h"}, {"x", testNonce}} {
		stderr.Reset()
		if got := run(t.Context(), args, h); got != 2 || !strings.Contains(stderr.String(), "usage: balistid-decoy") {
			t.Errorf("%q: exit %d, log %s", args, got, stderr)
		}
	}
	stderr.Reset()
	if got := run(t.Context(), []string{"probe", "not-a-nonce"}, h); got != 1 || !strings.Contains(stderr.String(), "nonce") {
		t.Errorf("a bad nonce: exit %d, log %s", got, stderr)
	}
}

func TestRunProbeReadsTheTestDecoy(t *testing.T) {
	h, stderr := testHost(t)
	if got := run(t.Context(), []string{"probe", testNonce}, h); got != 0 {
		t.Errorf("probe: exit %d, log %s", got, stderr)
	}
}

func TestRunServesUntilItsContextEnds(t *testing.T) {
	h, stderr := testHost(t)
	if got := run(stopped(), nil, h); got != 0 || !strings.Contains(stderr.String(), `"event":"started, no cursor"`) {
		t.Errorf("serve: exit %d, log %s", got, stderr)
	}
}

func TestRunStopsOnEachMissingPiece(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		spoil      func(*host)
	}{
		{"state", "decoy: state: ", func(h *host) { h.state += ".gone" }},
		{"topic", "decoy: topic: ", func(h *host) { h.topic += ".gone" }},
		{"base", "decoy: ntfy wants an https base", func(h *host) { h.base = "http://127.0.0.1:9/" }},
		{"binary", "decoy: no absolute path of its own binary", func(h *host) { h.bin = "" }},
	} {
		h, stderr := testHost(t)
		tc.spoil(&h)
		if got := run(stopped(), nil, h); got != 1 || !strings.Contains(stderr.String(), `"msg":"decoy stopped","err":"`+tc.want) {
			t.Errorf("without its %s: exit %d, log %s", tc.name, got, stderr)
		}
	}
}

func TestConfigCarriesTheHost(t *testing.T) {
	h, _ := testHost(t)
	h.cursor, h.drain = "/var/lib/balistid-decoy-follow", 3*time.Second
	st := decoy.State{SchemaVersion: 1, TestPath: "/h/t", TestIno: 14}
	send, err := decoy.NewNtfy(h.base, testTopic, newClient())
	if err != nil {
		t.Fatal(err)
	}
	c := config(h, st, send)
	switch {
	case !reflect.DeepEqual(c.State, st), c.Log != h.log, c.Bin != h.bin, c.Send != send, c.Cursor != h.cursor:
		t.Errorf("config %+v", c)
	case c.UID != os.Getuid(): // the probe's records are told apart by the service's own uid
		t.Errorf("uid %d, runs as %d", c.UID, os.Getuid())
	case c.Poll != time.Second, c.Silence != decoy.SilenceLimit, c.Beat != decoy.BeatEvery:
		t.Errorf("poll %v, silence %v, beat %v", c.Poll, c.Silence, c.Beat)
	case c.Now == nil || time.Since(c.Now()).Abs() > time.Minute:
		t.Error("no wall clock")
	case c.Jitter == nil || reflect.ValueOf(c.Jitter).Pointer() != reflect.ValueOf(decoy.Jitter).Pointer():
		t.Error("the checks' schedule is not drawn") // defence in depth against timed swaps (ADR 0102)
	case c.Exec == nil || reflect.ValueOf(c.Exec).Pointer() != reflect.ValueOf(decoy.RunProbe).Pointer():
		t.Error("the test's child is not RunProbe")
	case c.Immutable == nil || reflect.ValueOf(c.Immutable).Pointer() != reflect.ValueOf(decoy.Immutable).Pointer():
		t.Error("the locks are not checked by statx")
	case c.Drain != 3*time.Second:
		t.Errorf("a stop drains for %s", c.Drain)
	case c.Locks == nil:
		t.Error("the daily test does not reread the locks")
	}
	b, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.state, bytes.Replace(b, []byte(`"test_ino":14`), []byte(`"test_ino":14,"locks":["/h/x"]`), 1), 0o600); err != nil { //nolint:gosec // the test's own file
		t.Fatal(err)
	}
	if l, err := c.Locks(); err != nil || len(l) != 1 || l[0] != "/h/x" {
		t.Errorf("the reread locks: %q, %v", l, err)
	}
	if err := os.Remove(h.state); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Locks(); err == nil {
		t.Error("a missing state reread as locks")
	}
}

func TestOwnerIsRootWithTheServicesGroup(t *testing.T) {
	if got := owner(); got != (decoy.Owner{UID: 0, GID: os.Getgid()}) {
		t.Errorf("owner %+v", got)
	}
}

func TestRunSetsItsLoggerAndMemoryLimit(t *testing.T) {
	h, _ := testHost(t)
	prevLog, prevLimit := slog.Default(), debug.SetMemoryLimit(-1)
	t.Cleanup(func() { slog.SetDefault(prevLog); debug.SetMemoryLimit(prevLimit) })
	t.Setenv("GOMEMLIMIT", "")
	debug.SetMemoryLimit(math.MaxInt64)
	run(t.Context(), []string{"x"}, h)
	if got := debug.SetMemoryLimit(-1); got != memLimit {
		t.Errorf("memory limit %d without GOMEMLIMIT, want %d", got, memLimit)
	}
	if _, ok := slog.Default().Handler().(*slog.JSONHandler); !ok {
		t.Errorf("the default logger is %T, not JSON", slog.Default().Handler())
	}
	t.Setenv("GOMEMLIMIT", "48MiB") // systemd's: the runtime read it at start
	debug.SetMemoryLimit(math.MaxInt64)
	run(t.Context(), []string{"x"}, h)
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Errorf("memory limit %d set over GOMEMLIMIT", got)
	}
}

// Outside the unit the command sets the unit's own limit itself.
func TestMemoryLimitIsTheUnits(t *testing.T) {
	unit, err := os.ReadFile("../../deploy/decoy/balistid-decoy.service")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^Environment=GOMEMLIMIT=(\d+)MiB$`).FindSubmatch(unit)
	if m == nil {
		t.Fatal("the unit sets no GOMEMLIMIT in MiB")
	}
	if mib, err := strconv.Atoi(string(m[1])); err != nil || mib<<20 != memLimit {
		t.Errorf("unit's GOMEMLIMIT %s MiB, the command's %d bytes", m[1], memLimit)
	}
}

func TestClientHasNoProxy(t *testing.T) {
	tr, ok := newClient().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport %T, proxy set %v", newClient().Transport, ok && tr.Proxy != nil)
	}
}

// piped is newClient with every dial answered by the other end of a pipe, which serve runs on.
func piped(serve func(net.Conn)) *http.Client {
	c := newClient()
	srv, cli := net.Pipe()
	go func() {
		defer srv.Close() //nolint:errcheck // the test's end of the pipe
		serve(srv)
	}()
	tr := c.Transport.(*http.Transport) //nolint:forcetypeassert // newClient's
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return cli, nil }
	return c
}

func TestClientCapsReplyHeadersAt16KiB(t *testing.T) {
	for _, tc := range []struct {
		size int
		ok   bool
	}{{16<<10 - 100, true}, {16<<10 + 100, false}} {
		c := piped(func(conn net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
				return
			}
			head := "HTTP/1.1 204 No Content\r\nX-Pad: "
			_, _ = io.WriteString(conn, head+strings.Repeat("a", tc.size-len(head)-4)+"\r\n\r\n")
		})
		resp, err := c.Get("http://ntfy.test/topic") //nolint:noctx // a test request
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != tc.ok {
			t.Errorf("headers of %d bytes: %v", tc.size, err)
		}
	}
}

func TestClientGivesUpAfterTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := piped(func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }) // takes the post, never answers
		start := time.Now()
		resp, err := c.Get("http://ntfy.test/topic") //nolint:noctx // a test request
		if err == nil {
			_ = resp.Body.Close()
		}
		if took := time.Since(start); err == nil || took != 10*time.Second {
			t.Errorf("gave up after %v: %v", took, err)
		}
	})
}

func TestClientFollowsNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	c := newClient()
	if c.Timeout != httpTimeout {
		t.Fatalf("timeout %v", c.Timeout)
	}
	resp, err := c.Post(srv.URL+"/topic", "text/plain", nil) //nolint:noctx // a test request
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Request.URL.Path != "/topic" {
		t.Fatalf("followed to %s, status %d", resp.Request.URL.Path, resp.StatusCode)
	}
}

// The cursor's directory is systemd's one absolute StateDirectory; anything else keeps no cursor.
func TestCursorDirIsTheOneStateDirectory(t *testing.T) {
	for env, want := range map[string]string{
		"/var/lib/balistid-decoy-follow":  "/var/lib/balistid-decoy-follow",
		"/var/lib/balistid-decoy-follow/": "/var/lib/balistid-decoy-follow",
		"":                                "",
		"var/lib/x":                       "",
		"/var/lib/a:/var/lib/b":           "",
	} {
		if got := cursorDir(env); got != want {
			t.Errorf("%q: %q, want %q", env, got, want)
		}
	}
}

// The machine's host: the fixed paths, its binary and the unit's StateDirectory, which turns the cursor on.
func TestHostOfTheMachine(t *testing.T) {
	h := hostOf("/usr/local/lib/balistid/balistid-decoy", "/var/lib/balistid-decoy-follow")
	want := host{state: stateFile, topic: topicFile, log: laurelLog, bin: "/usr/local/lib/balistid/balistid-decoy",
		base: decoy.NtfyURL, cursor: "/var/lib/balistid-decoy-follow", drain: 5 * time.Second, owner: owner(), stderr: os.Stderr}
	if h != want {
		t.Fatalf("%+v", h)
	}
	if hostOf("x", "").cursor != "" {
		t.Fatal("a cursor without a StateDirectory")
	}
}

// Over the sensor the service gets no silence limit (ADR 0104).
func TestConfigOverTheSensorHasNoSilence(t *testing.T) {
	h, _ := testHost(t)
	st := decoy.State{SchemaVersion: 1, TestPath: "/h/t", TestIno: 14, Mode: decoy.ModeSensor}
	send, err := decoy.NewNtfy(h.base, testTopic, newClient())
	if err != nil {
		t.Fatal(err)
	}
	if c := config(h, st, send); c.Silence != 0 {
		t.Errorf("silence %v over the sensor", c.Silence)
	}
}
