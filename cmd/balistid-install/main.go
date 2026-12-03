// Command balistid-install installs a Balistid Blue component only from a release whose MANIFEST the maintainer
// signed (ADR 0053, 0058, 0068). `verify` is the unprivileged dry run; `recorder`, `judge`, `runner` and `decoy`
// install as root.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Balistid/balistid-blue/internal/install"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Geteuid())) }

const usage = "usage: balistid-install verify recorder|judge|runner|decoy <dir> [<fingerprint>] | " +
	"balistid-install recorder <dir> [<fingerprint>] | balistid-install judge <dir> [<fingerprint>] | " +
	"balistid-install runner <dir> <maintainer> [<fingerprint>] | balistid-install decoy <dir> <user> [<fingerprint>]"

// decoyDone names where the topic is, never the topic: root reads it with the phone in hand (ADR 0085 point 5). It
// asks the same after every install, as a run that stopped may have drawn a topic it never announced. The decoys are
// the user's from the install on, and no rule sees a read of them before the reboot loads the rules.
const decoyDone = "installed and enabled, nothing started. Reboot to load the decoys' audit rules. The topic is in " +
	install.DecoyTopic + ": as root, with the phone in hand, check that the phone is subscribed to the topic in this file." +
	"\nreboot now: the decoys are readable without an alert until the rules load"

// decoyKept follows a reinstall that found the rules file in place and kept it. The installer cannot see whether the
// kernel loaded the rules, so it names both cases and keeps the reboot for the one it cannot rule out; restart, as a
// running service keeps its old binary and unit otherwise.
const decoyKept = "installed and enabled, nothing started. The decoys' audit rules file was already in place and is kept. " +
	"The topic is in " + install.DecoyTopic + ": as root, with the phone in hand, check that the phone is subscribed to " +
	"the topic in this file.\nif the host booted since the rules file was first written: systemctl restart balistid-decoy" +
	"\nif it did not: reboot now, the decoys are readable without an alert until the rules load"

// decoyMessage is what a decoy install prints after it: the reboot after rules it wrote, both cases after kept ones.
func decoyMessage(rulesKept bool) string {
	if rulesKept {
		return decoyKept
	}
	return decoyDone
}

// decoyTraverse is the command that gives the service traverse on home. Root never changes the home's permissions, so
// no change racing the install can widen them; the home's owner runs it (ADR 0087 point 1).
func decoyTraverse(home string) string {
	return "as the home's owner, without root: setfacl -m u:balistid-decoy:--x " + home
}

// run is the exit status: 0 verified or installed, 1 refused or stopped, 2 a usage error.
func run(ctx context.Context, args []string, euid int) int {
	cfg := install.DefaultConfig()
	switch {
	case len(args) >= 3 && len(args) <= 4 && args[0] == "verify":
		r, err := install.Check(ctx, cfg, args[1], args[2], optional(args, 3))
		if err != nil {
			fmt.Fprintln(os.Stderr, "balistid-install: refused: "+err.Error())
			return 1
		}
		fmt.Printf("verified: component %s, commit %s, signed by %s\n", r.Manifest.Component, r.Manifest.Commit,
			r.Signer.Fingerprint())
		for _, f := range r.Manifest.Files {
			fmt.Printf("%x  %s\n", f.SHA256, f.Name)
		}
		if r.Manifest.Component == "recorder" {
			fmt.Println(install.RecorderNotice)
		}
		return 0
	case len(args) >= 2 && len(args) <= 3 && args[0] == "recorder":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: recorder installs as root only")
			return 1
		}
		fmt.Fprintln(os.Stderr, "balistid-install: "+install.RecorderNotice)
		if install.Recorder(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Recorder logged the reason
		}
		fmt.Println("installed and enabled, nothing started. Reboot to load and lock the rules, then run balistid status.")
		return 0
	case len(args) >= 2 && len(args) <= 3 && args[0] == "judge":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: judge installs as root only")
			return 1
		}
		if install.Judge(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Judge logged the reason
		}
		fmt.Println("installed, nothing enabled or started. To judge: systemctl start balistid-judge; results are in /var/lib/balistid/judge.")
		return 0
	case len(args) >= 3 && len(args) <= 4 && args[0] == "decoy":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: decoy installs as root only")
			return 1
		}
		kept, err := install.Decoy(ctx, cfg, args[1], args[2], optional(args, 3))
		if err != nil {
			return 1 // Decoy logged the reason
		}
		fmt.Println(decoyMessage(kept))
		home := "~" + args[2] // the shell's name for the user's home, should passwd no longer answer
		if a, err := cfg.LookupAccount(args[2]); err == nil {
			home = a.Home
		}
		fmt.Println(decoyTraverse(home))
		return 0
	case len(args) >= 3 && len(args) <= 4 && args[0] == "runner":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: runner installs as root only")
			return 1
		}
		if install.Runner(ctx, cfg, args[1], args[2], optional(args, 3)) != nil {
			return 1 // Runner logged the reason
		}
		fmt.Println("installed. As the maintainer: copy the commit's .git/objects into /var/lib/balistid/objects/.git/objects;")
		fmt.Println("then as root: systemctl start balistid-runner-build && systemctl enable --now balistid-runner-tick.timer")
		return 0
	}
	fmt.Fprintln(os.Stderr, usage)
	return 2
}

// optional is args[i], or "" when it was not given.
func optional(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}
