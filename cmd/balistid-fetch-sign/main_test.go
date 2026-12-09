package main

import (
	"slices"
	"testing"
)

// gh auth token gets only what finds the stored token; the user's proxy, gh host, sk provider and askpass do not.
func TestTokenEnvKeepsOnlyWhatFindsTheToken(t *testing.T) {
	got := tokenEnv([]string{"HOME=/home/m", "HTTPS_PROXY=http://evil", "GH_HOST=evil.example", "XDG_CONFIG_HOME=/home/m/.c",
		"GH_CONFIG_DIR=/home/m/gh", "SSH_SK_PROVIDER=/tmp/x.so", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1/bus",
		"XDG_RUNTIME_DIR=/run/user/1", "SSH_ASKPASS=/tmp/a", "PATH=/tmp/bin", "GH_TOKEN=other"})
	want := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/home/m", "XDG_CONFIG_HOME=/home/m/.c", "GH_CONFIG_DIR=/home/m/gh",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1/bus", "XDG_RUNTIME_DIR=/run/user/1"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

// Wrong arguments stop before any tool runs.
func TestRunRefusesWrongArguments(t *testing.T) {
	if err := run([]string{"1", "2"}); err == nil {
		t.Fatal("two arguments accepted")
	}
}
