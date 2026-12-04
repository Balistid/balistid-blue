// Command balistid-decoy tells the phone when a decoy key file on the host is read, in shadow (ADR 0085). With
// `probe <nonce>` it is its own daily test's child, which reads the test decoy. It reads the installer's state and
// the topic, root's files of its group, and writes only its cursor in its own StateDirectory.
package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

const (
	stateFile = "/var/lib/balistid-decoy/state.json"
	topicFile = "/var/lib/balistid-decoy/topic"
	laurelLog = "/var/log/laurel/audit.log"
	// memLimit keeps the heap under the unit's MemoryMax.
	memLimit    = 48 << 20
	httpTimeout = 10 * time.Second
	poll        = time.Second
	maxHeader   = 16 << 10
)

// host is what the command reads of the machine: the installer's state and topic, of owner, Laurel's log, its own
// binary and ntfy's base. main fills it; tests point it at their own files.
type host struct {
	state, topic, log, bin, base string
	cursor                       string // systemd's $STATE_DIRECTORY; "" keeps no cursor
	owner                        decoy.Owner
	stderr                       io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	bin, err := os.Executable()
	if err != nil {
		bin = "" // not absolute, so serve refuses it
	}
	code := run(ctx, os.Args[1:], hostOf(bin, os.Getenv("STATE_DIRECTORY")))
	stop()
	os.Exit(code)
}

// hostOf is the machine's host: the fixed paths, its own binary and systemd's $STATE_DIRECTORY for the cursor.
func hostOf(bin, stateDirectory string) host {
	return host{state: stateFile, topic: topicFile, log: laurelLog, bin: bin, base: decoy.NtfyURL,
		cursor: cursorDir(stateDirectory), owner: owner(), stderr: os.Stderr}
}

func run(ctx context.Context, args []string, h host) int {
	log := slog.New(slog.NewJSONHandler(h.stderr, nil))
	slog.SetDefault(log)
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memLimit)
	}
	var err error
	switch {
	case len(args) == 0:
		err = serve(ctx, h)
	case len(args) == 1 && (args[0] == "sleep" || args[0] == "wake"):
		err = sleep(ctx, h, args[0] == "wake")
	case len(args) == 2 && args[0] == "probe":
		err = decoy.Probe(ctx, h.state, h.owner, args[1], os.Stdout) //nolint:gosec // G602: this case holds only when len(args) == 2
	default:
		log.Error("usage: balistid-decoy [sleep | wake | probe <nonce>]")
		return 2
	}
	if err != nil {
		log.Error("decoy stopped", "err", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context, h host) error {
	st, err := decoy.LoadState(h.state, h.owner)
	if err != nil {
		return err //nolint:wrapcheck // decoy errors carry their context
	}
	topic, err := decoy.LoadTopic(h.topic, h.owner)
	if err != nil {
		return err //nolint:wrapcheck // as above
	}
	send, err := decoy.NewNtfy(h.base, topic, newClient())
	if err != nil {
		return err //nolint:wrapcheck // as above
	}
	if !filepath.IsAbs(h.bin) {
		return errors.New("decoy: no absolute path of its own binary")
	}
	return decoy.Run(ctx, config(h, st, send)) //nolint:wrapcheck // as above
}

func config(h host, st decoy.State, send *decoy.Ntfy) decoy.Config {
	return decoy.Config{State: st, Log: h.log, Bin: h.bin, UID: os.Getuid(), Now: time.Now, Poll: poll,
		Silence: decoy.SilenceLimit, Send: send, Exec: decoy.RunProbe, Cursor: h.cursor, Heartbeat: send}
}

// sleep runs from the sleep unit: before a suspend the dead-man waits decoy.SleepIn instead of decoy.DeadmanIn, and
// at the resume (wake) decoy.DeadmanIn again, at once rather than at the service's next heartbeat, whose clock did
// not run while asleep (ADR 0091). One schedule gets sleepWait, so a dead network does not hold the suspend.
func sleep(ctx context.Context, h host, wake bool) error {
	topic, err := decoy.LoadTopic(h.topic, h.owner)
	if err != nil {
		return err //nolint:wrapcheck // decoy errors carry their context
	}
	send, err := decoy.NewNtfy(h.base, topic, newClient())
	if err != nil {
		return err //nolint:wrapcheck // as above
	}
	ctx, cancel := context.WithTimeout(ctx, sleepWait)
	defer cancel()
	return sleepWith(ctx, send, wake)
}

// sleepWait bounds the schedule at a suspend or a resume, under the unit's TimeoutStartSec and TimeoutStopSec.
const sleepWait = 8 * time.Second

// sleepWith schedules the dead-man under its one sequence, replacing the waiting one: decoy.SleepIn before a
// suspend, decoy.DeadmanIn after it.
func sleepWith(ctx context.Context, s decoy.Scheduler, wake bool) error {
	in := decoy.SleepIn
	if wake {
		in = decoy.DeadmanIn
	}
	return s.Schedule(ctx, decoy.DeadmanText, decoy.DeadmanSequence, in) //nolint:wrapcheck // decoy errors carry their context
}

// cursorDir is the unit's one StateDirectory: systemd sets $STATE_DIRECTORY to its absolute path. Anything else, a
// relative path or a colon-separated list, keeps no cursor.
func cursorDir(env string) string {
	if !filepath.IsAbs(env) || strings.Contains(env, ":") {
		return ""
	}
	return filepath.Clean(env)
}

// owner of the state and the topic: the installer, as root, with the service's own group.
func owner() decoy.Owner { return decoy.Owner{UID: 0, GID: os.Getgid()} }

// newClient reaches ntfy directly: no proxy from the environment, no redirect.
func newClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // the standard library's own type
	t.Proxy = nil
	t.MaxResponseHeaderBytes = maxHeader
	return &http.Client{Timeout: httpTimeout, CheckRedirect: noRedirect, Transport: t}
}

// noRedirect keeps every post on the topic's URL: a redirect would carry the message elsewhere.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
