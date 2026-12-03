package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/install"
)

// Anything but the five subcommands with their arguments is a usage error, and recorder, judge, runner and decoy refuse
// without root before they read anything; no case here reaches the host.
func TestRunRefusesUsageAndAnUnprivilegedRunner(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"nothing":               {nil, 2},
		"another command":       {[]string{"install", dir}, 2},
		"verify without dir":    {[]string{"verify", "runner"}, 2},
		"verify, extra words":   {[]string{"verify", "runner", dir, "SHA256:x", "more"}, 2},
		"runner without user":   {[]string{"runner", dir}, 2},
		"runner, extra words":   {[]string{"runner", dir, "maint", "SHA256:x", "more"}, 2},
		"runner not as root":    {[]string{"runner", dir, "maint"}, 1},
		"verify an empty dir":   {[]string{"verify", "runner", dir}, 1},
		"verify, no component":  {[]string{"verify", "witness", dir}, 1},
		"recorder without dir":  {[]string{"recorder"}, 2},
		"recorder, extra words": {[]string{"recorder", dir, "SHA256:x", "more"}, 2},
		"recorder not as root":  {[]string{"recorder", dir}, 1},
		"judge without dir":     {[]string{"judge"}, 2},
		"judge, extra words":    {[]string{"judge", dir, "SHA256:x", "more"}, 2},
		"judge not as root":     {[]string{"judge", dir}, 1},
		"decoy without user":    {[]string{"decoy", dir}, 2},
		"decoy, extra words":    {[]string{"decoy", dir, "maint", "SHA256:x", "more"}, 2},
		"decoy not as root":     {[]string{"decoy", dir, "maint"}, 1},
		"verify, no decoy here": {[]string{"verify", "decoy", dir}, 1},
	} {
		if got := run(t.Context(), c.args, 1000); got != c.want {
			t.Errorf("%s: exit %d, want %d", name, got, c.want)
		}
	}
}

// The decoys' install names the topic's file and never holds the topic: root reads it with the phone in hand. It
// asks the same after every install, as a run that stopped may have drawn a topic it never announced.
func TestDecoyDoneNamesTheTopicsFile(t *testing.T) {
	if install.DecoyTopic != "/var/lib/balistid-decoy/topic" || !strings.Contains(decoyDone, " "+install.DecoyTopic) ||
		!strings.Contains(decoyDone, "nothing started") ||
		!strings.Contains(decoyDone, "check that the phone is subscribed to the topic in this file") ||
		!strings.HasSuffix(decoyDone, "\nreboot now: the decoys are readable without an alert until the rules load") {
		t.Fatalf("%q", decoyDone)
	}
}

// A reinstall that kept the rules file names the topic's file like a first install and says both cases: a host that
// booted since the rules were written only restarts the service, one that did not still reboots.
func TestDecoyKeptNamesBothCases(t *testing.T) {
	for _, want := range []string{" " + install.DecoyTopic + ":", "rules file was already in place and is kept",
		"check that the phone is subscribed to the topic in this file",
		"\nif the host booted since the rules file was first written: systemctl restart balistid-decoy",
		"\nif it did not: reboot now, the decoys are readable without an alert until the rules load"} {
		if !strings.Contains(decoyKept, want) {
			t.Errorf("%q lacks %q", decoyKept, want)
		}
	}
	if strings.Contains(decoyKept, "Reboot to load") || strings.Contains(decoyKept, "systemctl start ") {
		t.Fatalf("%q", decoyKept)
	}
	if decoyMessage(true) != decoyKept || decoyMessage(false) != decoyDone {
		t.Fatal("the message after a kept rules file and after written rules are swapped")
	}
}

// Root never changes the home's permissions: the install names the home's owner's command with the home's path.
func TestDecoyTraverseIsTheOwnersCommand(t *testing.T) {
	if got := decoyTraverse("/home/user"); got != "as the home's owner, without root: setfacl -m u:balistid-decoy:--x /home/user" {
		t.Fatalf("%q", got)
	}
}

// output runs run with its stdout and stderr captured.
func output(t *testing.T, args []string, euid int) (code int, stdout, stderr string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	code = run(t.Context(), args, euid)
	os.Stdout, os.Stderr = prevOut, prevErr
	_ = outW.Close() // the test's own pipes
	_ = errW.Close()
	o, _ := io.ReadAll(outR)
	e, _ := io.ReadAll(errR)
	return code, string(o), string(e)
}

// Without root the decoys' install says so and nothing else, with or without a fingerprint, before it reads anything;
// any euid but 0 is not root.
func TestDecoyRefusesWithoutRootSayingSo(t *testing.T) {
	dir := t.TempDir()
	for _, euid := range []int{1000, 1, -1} {
		for _, args := range [][]string{{"decoy", dir, "maint"}, {"decoy", dir, "maint", "SHA256:x"}} {
			if code, out, errs := output(t, args, euid); code != 1 || out != "" || errs != "balistid-install: decoy installs as root only\n" {
				t.Errorf("euid %d, %q: exit %d, stdout %q, stderr %q", euid, args, code, out, errs)
			}
		}
	}
}
