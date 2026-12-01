package main

import (
	"net/http"
	"net/http/httptest"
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
