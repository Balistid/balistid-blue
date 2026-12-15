// Command balistid-install installs a Balistid Blue component only from a release whose MANIFEST the maintainer
// signed (ADR 0053, 0058, 0068, 0104). `verify` is the unprivileged dry run; `recorder`, `sensor` and `decoy` install
// as root.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/Balistid/balistid-blue/internal/install"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Geteuid())) }

const usage = "usage: balistid-install verify recorder|decoy|sensor|cage <dir> [<fingerprint>] | " +
	"balistid-install recorder <dir> [<fingerprint>] | balistid-install sensor <dir> [<fingerprint>] | " +
	"balistid-install decoy <dir> <user> [<fingerprint>] | balistid-install remove decoy <user> [--yes] | " +
	"balistid-install cage <dir> [<fingerprint>] | balistid-install remove cage [--yes]"

// decoyDone names where the topic is, never the topic: root reads it with the phone in hand (ADR 0085 point 5). It
// asks the same after every install, as a run that stopped may have drawn a topic it never announced. The decoys are
// the user's from the install on, and no rule sees a read of them before the reboot loads the rules; a reboot also ends
// every program that had a file open before its lock (ADR 0099).
const decoyDone = "installed and enabled, nothing started. Reboot to load the decoys' audit rules. The topic is in " +
	install.DecoyTopic + ": as root, with the phone in hand, check that the phone is subscribed to the topic in this file." +
	"\nreboot now: until then new rules are not loaded, and a file locked just now can still be written by a program that has it open"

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

// decoyTraverse is the command that gives the service traverse on home, and on its .ssh for the daily test's proof of
// the authorized_keys and key rules (ADR 0097). Root never changes the home's permissions, so no change racing the
// install can widen them; the home's owner runs it (ADR 0087 point 1). It passes in an account without .ssh, which
// gets its ACL when the command runs again after .ssh is made; the daily test fails until then (ADR 0097 point 5).
// Over the sensor no rule watches .ssh, so the service needs the home alone (ADR 0104, critic on 5b62ff4).
func decoyTraverse(home string, sensor bool) string {
	acl := "setfacl -m u:balistid-decoy:--x "
	if sensor {
		return "as the home's owner, without root: " + acl + home
	}
	return "as the home's owner, without root: " + acl + home + " && { [ ! -d " + home + "/.ssh ] || " + acl + home + "/.ssh; }" +
		"\nand again after making ~/.ssh: the daily test fails until then"
}

// removeAfter follows a remove that took everything it could: the kernel keeps the rules it loaded until the reboot, and the home's owner takes back
// the traverse they gave, by the removed user's number, as passwd no longer names it (ADR 0103).
func removeAfter(r install.Removal) string {
	acl := "as the home's owner, without root: getfacl " + r.Home + " " + r.Home + "/.ssh, and setfacl -x each entry of the removed user balistid-decoy"
	if r.UID >= 0 {
		u := strconv.Itoa(r.UID)
		acl = "as the home's owner, without root: setfacl -x u:" + u + " " + r.Home + " && { [ ! -d " + r.Home + "/.ssh ] || setfacl -x u:" + u + " " + r.Home + "/.ssh; }"
	}
	return "Nothing sends to the phone's topic any more: unsubscribe it there.\n" + acl +
		"\nreboot now: until then the kernel keeps the decoys' audit rules"
}

// installers are the install package's entry points. A test replaces them to reach what run prints after each
// outcome, which on the real host only root sees.
type installers struct {
	check    func(ctx context.Context, cfg install.Config, name, dir, fingerprint string) (install.Release, error)
	recorder func(ctx context.Context, cfg install.Config, dir, fingerprint string) error
	sensor   func(ctx context.Context, cfg install.Config, dir, fingerprint string) error
	decoy    func(ctx context.Context, cfg install.Config, dir, user, fingerprint string) (bool, error)
	remove   func(ctx context.Context, cfg install.Config, user string, yes bool) (install.Removal, error)
	cage     func(ctx context.Context, cfg install.Config, dir, fingerprint string) error
	unCage   func(ctx context.Context, cfg install.Config, yes bool) (install.CageRemoval, error)
}

var hostInstallers = installers{check: install.Check, recorder: install.Recorder, sensor: install.Sensor,
	decoy: install.Decoy, remove: install.RemoveDecoy, cage: install.Cage, unCage: install.RemoveCage}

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
	case len(args) >= 2 && len(args) <= 3 && args[0] == "sensor":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: sensor installs as root only")
			return 1
		}
		if in.sensor(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Sensor logged the reason
		}
		// The decoys' rules load with the sensor's at the one reboot after both installs (ADR 0104).
		fmt.Println("installed; auditd enabled, nothing started. Next: /usr/local/lib/balistid/balistid-install decoy <the same download dir> <user>, then reboot.")
		return 0
	case len(args) >= 3 && len(args) <= 4 && args[0] == "decoy":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: decoy installs as root only")
			return 1
		}
		cfg.Notice = func(line string) { fmt.Fprintln(os.Stderr, "balistid-install: "+line) } // what it leaves unwatched; not a line the advice's readers take
		kept, err := in.decoy(ctx, cfg, args[1], args[2], optional(args, 3))
		if err != nil {
			return 1 // Decoy logged the reason
		}
		fmt.Println(decoyMessage(kept))
		home := "~" + args[2] // the shell's name for the user's home, should passwd no longer answer
		if a, err := cfg.LookupAccount(args[2]); err == nil {
			home = a.Home
		}
		fmt.Println(decoyTraverse(home, install.OverSensor(cfg)))
		return 0
	case len(args) >= 2 && len(args) <= 3 && args[0] == "cage":
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: cage installs as root only")
			return 1
		}
		if in.cage(ctx, cfg, args[1], optional(args, 2)) != nil {
			return 1 // Cage logged the reason
		}
		fmt.Println("installed /usr/local/bin/cage, nothing run. Next: sudo cage setup <project> (ADR 0105).")
		return 0
	case len(args) >= 2 && len(args) <= 3 && args[0] == "remove" && args[1] == "cage" && (len(args) == 2 || args[2] == "--yes"):
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: remove runs as root only")
			return 1
		}
		yes := len(args) == 3
		r, err := in.unCage(ctx, cfg, yes)
		for _, l := range r.Lines {
			fmt.Println(l)
		}
		switch {
		case err != nil:
			return 1 // RemoveCage logged the reason
		case r.Nothing:
		case !yes:
			fmt.Println("nothing is removed: run again with --yes to remove it")
		default:
			fmt.Println("removed")
		}
		return 0
	case len(args) >= 3 && len(args) <= 4 && args[0] == "remove" && args[1] == "decoy" && (len(args) == 3 || args[3] == "--yes"):
		if euid != 0 {
			fmt.Fprintln(os.Stderr, "balistid-install: remove runs as root only")
			return 1
		}
		yes := len(args) == 4
		r, err := in.remove(ctx, cfg, args[2], yes)
		for _, l := range r.Lines {
			fmt.Println(l)
		}
		switch {
		case errors.Is(err, install.ErrDecoysAway): // the rest went: no success, the count, what to do next
			fmt.Fprintln(os.Stderr, "balistid-install: not all removed: "+err.Error())
			fmt.Println(removeAfter(r))
			return 1
		case err != nil:
			return 1 // RemoveDecoy logged the reason
		case r.Nothing:
		case !yes:
			fmt.Println("nothing is removed: run again with --yes to remove it")
		default:
			fmt.Println("removed. " + removeAfter(r))
		}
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
