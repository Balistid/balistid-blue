// Command balistid-decoy tells the phone when a decoy key file on the host is read, in shadow (ADR 0085). With
// `probe <nonce>` it is its own daily test's child, which reads the test decoy. It reads the installer's state and
// the topic, root's files of its group, and writes nothing.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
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

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memLimit)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var err error
	switch {
	case len(args) == 0:
		err = serve(ctx)
	case len(args) == 2 && args[0] == "probe":
		err = decoy.Probe(ctx, stateFile, owner(), args[1], os.Stdout) //nolint:gosec // G602: this case holds only when len(args) == 2
	default:
		log.Error("usage: balistid-decoy [probe <nonce>]")
		return 2
	}
	if err != nil {
		log.Error("decoy stopped", "err", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context) error {
	st, err := decoy.LoadState(stateFile, owner())
	if err != nil {
		return err //nolint:wrapcheck // decoy errors carry their context
	}
	topic, err := decoy.LoadTopic(topicFile, owner())
	if err != nil {
		return err //nolint:wrapcheck // as above
	}
	send, err := decoy.NewNtfy(decoy.NtfyURL, topic, newClient())
	if err != nil {
		return err //nolint:wrapcheck // as above
	}
	bin, err := os.Executable()
	if err != nil || !filepath.IsAbs(bin) {
		return errors.New("decoy: no absolute path of its own binary")
	}
	return decoy.Run(ctx, decoy.Config{State: st, Log: laurelLog, Bin: bin, UID: os.Getuid(), Now: time.Now, Poll: poll, Silence: decoy.SilenceLimit, Send: send, //nolint:wrapcheck // as above
		Exec: decoy.RunProbe})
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
