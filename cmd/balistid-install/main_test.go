package main

import (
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

// Root never changes the home's permissions: the install names the home's owner's command with the home's path.
func TestDecoyTraverseIsTheOwnersCommand(t *testing.T) {
	if got := decoyTraverse("/home/user"); got != "as the home's owner, without root: setfacl -m u:balistid-decoy:--x /home/user" {
		t.Fatalf("%q", got)
	}
}
