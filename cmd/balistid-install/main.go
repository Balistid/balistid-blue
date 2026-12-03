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

// decoyLoaded follows a reinstall that kept a rules file older than the last boot, which loaded it; restart, as a
// running service keeps its old binary and unit otherwise.
const decoyLoaded = "installed and enabled, nothing started. The decoys' audit rules file was kept and is older than " +
	"the last boot, which loaded it. The topic is in " + install.DecoyTopic + ": as root, with the phone in hand, check " +
	"that the phone is subscribed to the topic in this file.\nrestart now: systemctl restart balistid-decoy"

// decoyMessage is what a decoy install prints: a restart only after rules the last boot loaded, else the reboot.
func decoyMessage(rulesLoaded bool) string {
	if rulesLoaded {
		return decoyLoaded
	}
	return decoyDone
}

// decoyTraverse is the command that gives the service traverse on home. Root never changes the home's permissions, so
// no change racing the install can widen them; the home's owner runs it (ADR 0087 point 1).
func decoyTraverse(home string) string {
	return "as the home's owner, without root: setfacl -m u:balistid-decoy:--x " + home
}

// installers are the install package's entry points. A test replaces them to reach what run prints after each
// outcome, which on the real host only root sees.
type installers struct {
	check    func(ctx context.Context, cfg install.Config, name, dir, fingerprint string) (install.Release, error)
	recorder func(ctx context.Context, cfg install.Config, dir, fingerprint string) error
	judge    func(ctx context.Context, cfg install.Config, dir, fingerprint string) error
	decoy    func(ctx context.Context, cfg install.Config, dir, user, fingerprint string) (bool, error)
	runner   func(ctx context.Context, cfg install.Config, dir, maintainer, fingerprint string) error
}

var hostInstallers = installers{check: install.Check, recorder: install.Recorder, judge: install.Judge,
	decoy: install.Decoy, runner: install.Runner}

// run is the exit status: 0 verified or installed, 1 refused or stopped, 2 a usage error.
func run(ctx context.Context, args []string, euid int) int {
	return runWith(ctx, install.DefaultConfig(), hostInstallers, args, euid)
}

// runWith is run on cfg with the installers in.
func runWith(ctx context.Context, cfg install.Config, in installers, args []string, euid int) int {
	switch {
	case len(args) >= 3 && len(args) <= 4 && args[0] == "verify":
		r, err := in.check(ctx, cfg, args[1], args[2], optional(args, 3))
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
		if in.recorder(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Recorder logged the reason
		}
		fmt.Println("installed and enabled, nothing started. Reboot to load and lock the rules, then run balistid status.")
		return 0
	case len(args) >= 2 && len(args) <= 3 && args[0] == "judge":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: judge installs as root only")
			return 1
		}
		if in.judge(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Judge logged the reason
		}
		fmt.Println("installed, nothing enabled or started. To judge: systemctl start balistid-judge; results are in /var/lib/balistid/judge.")
		return 0
	case len(args) >= 3 && len(args) <= 4 && args[0] == "decoy":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: decoy installs as root only")
			return 1
		}
		kept, err := in.decoy(ctx, cfg, args[1], args[2], optional(args, 3))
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
		if in.runner(ctx, cfg, args[1], args[2], optional(args, 3)) != nil {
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
