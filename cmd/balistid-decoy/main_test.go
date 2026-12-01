package main

import (
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"testing"
)

func TestRunRefusesOtherArguments(t *testing.T) {
	for _, args := range [][]string{{"serve"}, {"probe"}, {"probe", "a", "b"}, {"-h"}} {
		if got := run(args); got != 2 {
			t.Errorf("%q: exit %d, want 2", args, got)
		}
	}
	// A bad nonce fails before the state is read.
	if got := run([]string{"probe", "not-a-nonce"}); got != 1 {
		t.Errorf("a bad nonce: exit %d, want 1", got)
	}
}

func TestRunSetsItsLoggerAndMemoryLimit(t *testing.T) {
	prevLog, prevLimit := slog.Default(), debug.SetMemoryLimit(-1)
	t.Cleanup(func() { slog.SetDefault(prevLog); debug.SetMemoryLimit(prevLimit) })
	t.Setenv("GOMEMLIMIT", "")
	debug.SetMemoryLimit(math.MaxInt64)
	run([]string{"x"})
	if got := debug.SetMemoryLimit(-1); got != memLimit {
		t.Errorf("memory limit %d without GOMEMLIMIT, want %d", got, memLimit)
	}
	if _, ok := slog.Default().Handler().(*slog.JSONHandler); !ok {
		t.Errorf("the default logger is %T, not JSON", slog.Default().Handler())
	}
	t.Setenv("GOMEMLIMIT", "48MiB") // systemd's: the runtime read it at start
	debug.SetMemoryLimit(math.MaxInt64)
	run([]string{"x"})
	if got := debug.SetMemoryLimit(-1); got != math.MaxInt64 {
		t.Errorf("memory limit %d set over GOMEMLIMIT", got)
	}
}

func TestRunWithoutTheStateStops(t *testing.T) {
	if _, err := os.Stat(stateFile); err == nil {
		t.Skip("an installed state: serve would run")
	}
	if got := run(nil); got != 1 {
		t.Errorf("serve without its state: exit %d, want 1", got)
	}
}

func TestClientHasNoProxyAndCapsHeaders(t *testing.T) {
	tr, ok := newClient().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || tr.MaxResponseHeaderBytes != maxHeader {
		t.Fatalf("transport %T, proxy set %v, header cap %d", newClient().Transport, ok && tr.Proxy != nil, tr.MaxResponseHeaderBytes)
	}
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
