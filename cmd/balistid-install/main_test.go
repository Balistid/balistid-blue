package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Balistid/balistid-blue/internal/install"
)

// Anything but the four subcommands with their arguments is a usage error, and recorder, sensor and decoy refuse
// without root before they read anything; no case here reaches the host.
func TestRunRefusesUsageAndAnUnprivilegedInstall(t *testing.T) {
	dir := t.TempDir()
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"nothing":               {nil, 2},
		"another command":       {[]string{"install", dir}, 2},
		"verify without dir":    {[]string{"verify", "decoy"}, 2},
		"verify, extra words":   {[]string{"verify", "decoy", dir, "SHA256:x", "more"}, 2},
		"runner is gone":        {[]string{"runner", dir, "maint"}, 2},
		"verify the runner":     {[]string{"verify", "runner", dir}, 1},
		"verify, no component":  {[]string{"verify", "witness", dir}, 1},
		"recorder without dir":  {[]string{"recorder"}, 2},
		"recorder, extra words": {[]string{"recorder", dir, "SHA256:x", "more"}, 2},
		"recorder not as root":  {[]string{"recorder", dir}, 1},
		"judge is gone":         {[]string{"judge", dir}, 2},
		"sensor without dir":    {[]string{"sensor"}, 2},
		"sensor, extra words":   {[]string{"sensor", dir, "SHA256:x", "more"}, 2},
		"sensor not as root":    {[]string{"sensor", dir}, 1},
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

// run gives Check the host's config: on an empty release directory it refuses for the missing bundle, not for a root
// it could not open.
func TestRunVerifiesWithTheHostsConfig(t *testing.T) {
	code, out, errs := output(t, []string{"verify", "decoy", t.TempDir()}, 1000)
	if code != 1 || out != "" || errs != "balistid-install: refused: balistid-decoy-bundle.tar: missing\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// The decoys' install names the topic's file and never holds the topic: root reads it with the phone in hand. It
// asks the same after every install, as a run that stopped may have drawn a topic it never announced.
func TestDecoyDoneNamesTheTopicsFile(t *testing.T) {
	if install.DecoyTopic != "/var/lib/balistid-decoy/topic" || !strings.Contains(decoyDone, " "+install.DecoyTopic) ||
		!strings.Contains(decoyDone, "nothing started") ||
		!strings.Contains(decoyDone, "check that the phone is subscribed to the topic in this file") ||
		!strings.HasSuffix(decoyDone, "\nreboot now: until then new rules are not loaded, and a file locked just now can still be written by a program that has it open") {
		t.Fatalf("%q", decoyDone)
	}
}

// After rules the last boot loaded, the install names the topic's file like a first install and asks for a restart,
// never a start (a running service keeps its old binary) and never a reboot; any other install keeps the reboot.
func TestDecoyLoadedAsksForARestart(t *testing.T) {
	for _, want := range []string{" " + install.DecoyTopic + ":", "kept and is older than the last boot",
		"check that the phone is subscribed to the topic in this file", "\nrestart now: systemctl restart balistid-decoy"} {
		if !strings.Contains(decoyLoaded, want) {
			t.Errorf("%q lacks %q", decoyLoaded, want)
		}
	}
	if strings.Contains(decoyLoaded, "eboot") || strings.Contains(decoyLoaded, "systemctl start ") {
		t.Fatalf("%q", decoyLoaded)
	}
	if decoyMessage(true) != decoyLoaded || decoyMessage(false) != decoyDone {
		t.Fatal("the message after loaded rules and after any other install are swapped")
	}
}

// Root never changes the home's permissions: the install names the home's owner's command with the home's path.
func TestDecoyTraverseIsTheOwnersCommand(t *testing.T) {
	const prefix = "as the home's owner, without root: "
	const later = "\nand again after making ~/.ssh: the daily test fails until then" // its own line, as a pasted line runs whole
	got := decoyTraverse("/home/user", false)
	if got != prefix+"setfacl -m u:balistid-decoy:--x /home/user && { [ ! -d /home/user/.ssh ] || setfacl -m u:balistid-decoy:--x /home/user/.ssh; }"+later {
		t.Fatalf("%q", got)
	}
	// The printed command, run by a shell with a recording setfacl, passes with and without ~/.ssh (Product, a fresh
	// account, 2026-12-13) and names .ssh only when it is there.
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	must(t, os.WriteFile(filepath.Join(bin, "setfacl"), []byte("#!/bin/sh\necho \"$*\" >> "+log+"\n[ ! -e "+bin+"/fail ]\n"), 0o700)) //nolint:gosec // the test's own script
	for _, withSSH := range []bool{false, true} {
		home := t.TempDir()
		if withSSH {
			must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
		}
		must(t, os.WriteFile(log, nil, 0o600))
		cmd := strings.TrimSuffix(strings.TrimPrefix(decoyTraverse(home, false), prefix), later)
		run := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd) //nolint:gosec // the command under test
		run.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		if out, err := run.CombinedOutput(); err != nil {
			t.Fatalf(".ssh %v: %v %s", withSSH, err, out)
		}
		calls, err := os.ReadFile(log) //nolint:gosec // the test's temp dir
		must(t, err)
		want := "-m u:balistid-decoy:--x " + home + "\n"
		if withSSH {
			want += "-m u:balistid-decoy:--x " + home + "/.ssh\n"
		}
		if string(calls) != want {
			t.Errorf(".ssh %v: setfacl ran %q", withSSH, calls)
		}
	}
	// A home setfacl refuses stops the command there, with its status: no .ssh ACL without the home's.
	home := t.TempDir()
	must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
	must(t, os.WriteFile(filepath.Join(bin, "fail"), nil, 0o600))
	must(t, os.WriteFile(log, nil, 0o600))
	run := exec.CommandContext(t.Context(), "/bin/sh", "-c", strings.TrimSuffix(strings.TrimPrefix(decoyTraverse(home, false), prefix), later)) //nolint:gosec // the command under test
	run.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	if err := run.Run(); err == nil {
		t.Error("a refused home ACL passed")
	}
	if calls, _ := os.ReadFile(log); string(calls) != "-m u:balistid-decoy:--x "+home+"\n" { //nolint:gosec // the test's temp dir
		t.Errorf("after a refused home ACL, setfacl ran %q", calls)
	}
}

// output runs run with its stdout and stderr captured.
func output(t *testing.T, args []string, euid int) (code int, stdout, stderr string) {
	t.Helper()
	return capture(t, func() int { return run(t.Context(), args, euid) })
}

// capture runs f with stdout and stderr captured.
func capture(t *testing.T, f func() int) (code int, stdout, stderr string) {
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
	defer func() { os.Stdout, os.Stderr = prevOut, prevErr }()
	o, e := make(chan []byte, 1), make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(outR); o <- b }()
	go func() { b, _ := io.ReadAll(errR); e <- b }()
	code = f()
	_ = outW.Close() // the test's own pipes
	_ = errW.Close()
	return code, string(<-o), string(<-e)
}

// Without root each install says so and nothing else, with or without a fingerprint, before it reads anything; any
// euid but 0 is not root.
func TestInstallsRefuseWithoutRootSayingSo(t *testing.T) {
	dir := t.TempDir()
	for _, euid := range []int{1000, 1, -1} {
		for _, args := range [][]string{{"decoy", dir, "maint"}, {"decoy", dir, "maint", "SHA256:x"},
			{"recorder", dir}, {"recorder", dir, "SHA256:x"}, {"sensor", dir}, {"sensor", dir, "SHA256:x"}} {
			want := "balistid-install: " + args[0] + " installs as root only\n"
			if code, out, errs := output(t, args, euid); code != 1 || out != "" || errs != want {
				t.Errorf("euid %d, %q: exit %d, stdout %q, stderr %q", euid, args, code, out, errs)
			}
		}
	}
}

// A usage error prints the usage on stderr and nothing on stdout.
func TestUsageErrorPrintsTheUsage(t *testing.T) {
	if code, out, errs := output(t, []string{"install"}, 0); code != 2 || out != "" || errs != usage+"\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// On the host, run uses the install package's own entry points.
func TestRunUsesTheInstallPackage(t *testing.T) {
	ptr := func(f any) uintptr { return reflect.ValueOf(f).Pointer() }
	for name, pair := range map[string][2]any{
		"check": {hostInstallers.check, install.Check}, "recorder": {hostInstallers.recorder, install.Recorder},
		"decoy": {hostInstallers.decoy, install.Decoy}, "sensor": {hostInstallers.sensor, install.Sensor},
		"cage": {hostInstallers.cage, install.Cage}, "unCage": {hostInstallers.unCage, install.RemoveCage},
	} {
		if pair[0] == nil || ptr(pair[0]) != ptr(pair[1]) {
			t.Errorf("%s is not install's", name)
		}
	}
}

// testRoot marks the config a test passes: every installer must get the caller's.
const testRoot = "/test-root"

// testSigner is an allowed_signers line ParseSigners accepts, so "signed by" names a key that is not the zero one.
func testSigner(t *testing.T) install.Signer {
	t.Helper()
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(install.SKKeyType)))
	blob = append(append(blob, install.SKKeyType...), "a key for the test"...)
	line := install.Principal + ` namespaces="` + install.Namespace + `" ` + install.SKKeyType + " " +
		base64.StdEncoding.EncodeToString(blob) + "\n"
	s, err := install.ParseSigners([]byte(line))
	if err != nil || s.Fingerprint() == (install.Signer{}).Fingerprint() {
		t.Fatalf("test signer: %v", err)
	}
	return s
}

// runCtx marks the test's context: every installer must get the caller's.
type runCtx struct{}

// fakeInstallers returns installers that check the arguments run passes and fail with err when it is set.
func fakeInstallers(t *testing.T, dir, user, fp string, loaded bool, err error) (installers, *[]string) {
	t.Helper()
	var calls []string
	got := func(ctx context.Context, cfg install.Config, name string, args ...string) {
		calls = append(calls, name)
		if ctx.Value(runCtx{}) != true {
			t.Errorf("%s: not the caller's context", name)
		}
		if cfg.Root != testRoot {
			t.Errorf("%s: config with root %q, not the caller's", name, cfg.Root)
		}
		want := []string{dir, user, fp}
		if name != "decoy" {
			want = []string{dir, fp}
		}
		if name == "check" {
			want = []string{"decoy", dir, fp}
		}
		if !slices.Equal(args, want) {
			t.Errorf("%s: arguments %q, want %q", name, args, want)
		}
	}
	release := install.Release{Manifest: install.Manifest{Component: "decoy", Commit: "c0ffee",
		Files: []install.File{{Name: "balistid-decoy", SHA256: [32]byte{1}}}}, Signer: testSigner(t)}
	return installers{
		check: func(ctx context.Context, cfg install.Config, name, d, f string) (install.Release, error) {
			got(ctx, cfg, "check", name, d, f)
			return release, err
		},
		recorder: func(ctx context.Context, cfg install.Config, d, f string) error {
			got(ctx, cfg, "recorder", d, f)
			return err
		},
		sensor: func(ctx context.Context, cfg install.Config, d, f string) error {
			got(ctx, cfg, "sensor", d, f)
			return err
		},
		decoy: func(ctx context.Context, cfg install.Config, d, u, f string) (bool, error) {
			got(ctx, cfg, "decoy", d, u, f)
			if err == nil {
				cfg.Notice("not watched: a line from the install")
			}
			return loaded, err
		},
	}, &calls
}

// outputWith runs runWith on cfg and in with stdout and stderr captured.
func outputWith(t *testing.T, cfg install.Config, in installers, args []string, euid int) (code int, stdout, stderr string) {
	t.Helper()
	ctx := context.WithValue(t.Context(), runCtx{}, true)
	return capture(t, func() int { return runWith(ctx, cfg, in, args, euid) })
}

// What run prints after each installer's success, and that a failure prints nothing on stdout and exits 1: on the
// real host only root reaches these lines.
func TestRunPrintsEachOutcome(t *testing.T) {
	const dir, user, fp = "/bundle", "maint", "SHA256:x"
	const unwatched = "balistid-install: not watched: a line from the install\n" // on stderr, apart from the advice's lines
	home := install.Config{Root: testRoot, LookupAccount: func(name string) (install.Account, error) {
		if name != user {
			return install.Account{}, errors.New("looked up " + name)
		}
		return install.Account{Home: "/home/m"}, nil
	}}
	noHome := install.Config{Root: testRoot, LookupAccount: func(string) (install.Account, error) {
		return install.Account{}, errors.New("no passwd")
	}}
	fpOf := testSigner(t).Fingerprint()
	for _, c := range []struct {
		name         string
		cfg          install.Config
		args         []string
		loaded       bool
		out, errText string
	}{
		{"verify", home, []string{"verify", "decoy", dir, fp}, false,
			"verified: component decoy, commit c0ffee, signed by " + fpOf + "\n" +
				"0100000000000000000000000000000000000000000000000000000000000000  balistid-decoy\n", ""},
		{"recorder", home, []string{"recorder", dir, fp}, false,
			"installed and enabled, nothing started. Reboot to load and lock the rules, then run balistid status.\n",
			"balistid-install: " + install.RecorderNotice + "\n"},
		{"sensor", home, []string{"sensor", dir, fp}, false,
			"installed; auditd enabled, nothing started. Next: /usr/local/lib/balistid/balistid-install decoy <the same download dir> <user>, then reboot.\n", ""},
		{"decoy, rules written", home, []string{"decoy", dir, user, fp}, false,
			decoyDone + "\n" + decoyTraverse("/home/m", false) + "\n", unwatched},
		{"decoy, rules loaded", home, []string{"decoy", dir, user, fp}, true,
			decoyLoaded + "\n" + decoyTraverse("/home/m", false) + "\n", unwatched},
		{"decoy, no passwd entry", noHome, []string{"decoy", dir, user, fp}, false,
			decoyDone + "\n" + decoyTraverse("~maint", false) + "\n", unwatched},
	} {
		in, calls := fakeInstallers(t, dir, user, fp, c.loaded, nil)
		want := []string{c.args[0]}
		if c.args[0] == "verify" {
			want = []string{"check"}
		}
		code, out, errs := outputWith(t, c.cfg, in, c.args, 0)
		if code != 0 || out != c.out || errs != c.errText || !slices.Equal(*calls, want) {
			t.Errorf("%s: exit %d, calls %q\nstdout %q\nwant   %q\nstderr %q\nwant   %q", c.name, code, *calls, out, c.out, errs, c.errText)
		}
		in, calls = fakeInstallers(t, dir, user, fp, c.loaded, errors.New("boom"))
		code, out, errs = outputWith(t, c.cfg, in, c.args, 0)
		if !slices.Equal(*calls, want) {
			t.Errorf("%s, failed: calls %q", c.name, *calls)
		}
		wantErr := ""
		switch c.args[0] {
		case "verify":
			wantErr = "balistid-install: refused: boom\n"
		case "recorder":
			wantErr = c.errText
		}
		if code != 1 || out != "" || errs != wantErr {
			t.Errorf("%s, failed: exit %d, stdout %q, stderr %q", c.name, code, out, errs)
		}
	}
}

// A verified recorder release names what installing it does to the host.
func TestVerifyOfARecorderPrintsItsNotice(t *testing.T) {
	in, _ := fakeInstallers(t, "/bundle", "", "", false, nil)
	inner := in.check
	in.check = func(ctx context.Context, cfg install.Config, name, dir, fp string) (install.Release, error) {
		r, err := inner(ctx, cfg, "decoy", dir, fp)
		r.Manifest.Component = name
		return r, err
	}
	_, out, _ := outputWith(t, install.Config{Root: testRoot}, in, []string{"verify", "recorder", "/bundle"}, 1000)
	if !strings.HasSuffix(out, "\n"+install.RecorderNotice+"\n") {
		t.Fatalf("stdout %q", out)
	}
}

// must stops the test at an error it does not expect.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// remove decoy runs as root only: the plan without --yes, the removal with it, and any other word a usage error.
func TestRunRemovesTheDecoyComponent(t *testing.T) {
	plan := install.Removal{Lines: []string{"stop and disable balistid-decoy.service"}, Home: "/home/m", UID: 961}
	var yeses []bool
	in := installers{remove: func(ctx context.Context, cfg install.Config, user string, yes bool) (install.Removal, error) {
		if ctx.Value(runCtx{}) != true || cfg.Root != testRoot || user != "maint" {
			t.Errorf("remove got another context, root %q or user %q", cfg.Root, user)
		}
		yeses = append(yeses, yes)
		if yes && len(yeses) == 3 {
			return plan, errors.New("boom")
		}
		return plan, nil
	}}
	cfg := install.Config{Root: testRoot}
	code, out, _ := outputWith(t, cfg, in, []string{"remove", "decoy", "maint"}, 0)
	if code != 0 || out != plan.Lines[0]+"\nnothing is removed: run again with --yes to remove it\n" {
		t.Errorf("plan: exit %d, stdout %q", code, out)
	}
	code, out, _ = outputWith(t, cfg, in, []string{"remove", "decoy", "maint", "--yes"}, 0)
	if code != 0 || out != plan.Lines[0]+"\n"+"removed. "+removeAfter(plan)+"\n" ||
		!strings.Contains(out, "setfacl -x u:961 /home/m && { [ ! -d /home/m/.ssh ] || setfacl -x u:961 /home/m/.ssh; }") ||
		!strings.Contains(out, "\nreboot now: ") {
		t.Errorf("removed: exit %d, stdout %q", code, out)
	}
	if code, _, _ = outputWith(t, cfg, in, []string{"remove", "decoy", "maint", "--yes"}, 0); code != 1 {
		t.Errorf("a stopped remove exits %d", code)
	}
	if !slices.Equal(yeses, []bool{false, true, true}) {
		t.Errorf("remove called with %v", yeses)
	}
	nothing := installers{remove: func(context.Context, install.Config, string, bool) (install.Removal, error) {
		return install.Removal{Lines: []string{"nothing of the decoy component is installed"}, Nothing: true, UID: -1}, nil
	}}
	if code, out, _ := outputWith(t, cfg, nothing, []string{"remove", "decoy", "maint", "--yes"}, 0); code != 0 ||
		out != "nothing of the decoy component is installed\n" {
		t.Errorf("nothing installed: exit %d, stdout %q", code, out) // no reboot, no ACL, for a run that changed nothing
	}
	if gone := removeAfter(install.Removal{Home: "/home/m", UID: -1}); !strings.Contains(gone, "getfacl /home/m /home/m/.ssh") {
		t.Errorf("without the uid: %q", gone)
	}
	for _, args := range [][]string{{"remove", "decoy", "maint", "--force"}, {"remove", "recorder", "maint"}, {"remove", "decoy"}} {
		if code, _, _ := outputWith(t, cfg, in, args, 0); code != 2 {
			t.Errorf("%q: exit %d, want the usage error", args, code)
		}
	}
	if code, _, errs := outputWith(t, cfg, in, []string{"remove", "decoy", "maint", "--yes"}, 1000); code != 1 ||
		!strings.Contains(errs, "root only") || len(yeses) != 3 {
		t.Errorf("not root: exit %d, stderr %q", code, errs)
	}
}

// cage and remove cage are root's, print their outcome, and remove without --yes changes nothing (ADR 0105).
func TestRunCage(t *testing.T) {
	var gotYes []bool
	in := installers{
		cage: func(context.Context, install.Config, string, string) error { return nil },
		unCage: func(_ context.Context, _ install.Config, yes bool) (install.CageRemoval, error) {
			gotYes = append(gotYes, yes)
			return install.CageRemoval{Lines: []string{"remove /usr/local/bin/cage"}}, nil
		},
	}
	for _, c := range []struct {
		args []string
		euid int
		want int
	}{
		{[]string{"cage", "/d"}, 0, 0}, {[]string{"cage", "/d"}, 1000, 1}, {[]string{"remove", "cage"}, 0, 0},
		{[]string{"remove", "cage", "--yes"}, 0, 0}, {[]string{"remove", "cage", "--no"}, 0, 2},
		{[]string{"remove", "cage"}, 1000, 1},
	} {
		if got := runWith(t.Context(), install.Config{}, in, c.args, c.euid); got != c.want {
			t.Errorf("%q as %d: %d, want %d", c.args, c.euid, got, c.want)
		}
	}
	if len(gotYes) != 2 || gotYes[0] || !gotYes[1] {
		t.Errorf("yes passed as %v", gotYes)
	}
}

// Decoys moved away: the rest went, so the next steps print, but no success, the count on stderr and exit 1 (M1).
func TestRunSaysDecoysAwayWithoutSuccess(t *testing.T) {
	plan := install.Removal{Lines: []string{"delete user balistid-decoy"}, Home: "/home/m", UID: 961}
	in := installers{remove: func(context.Context, install.Config, string, bool) (install.Removal, error) {
		return plan, fmt.Errorf("%w: 1 of them, moved or deleted, stay", install.ErrDecoysAway)
	}}
	code, out, errs := outputWith(t, install.Config{Root: testRoot}, in, []string{"remove", "decoy", "maint", "--yes"}, 0)
	if code != 1 || strings.Contains(out, "removed") || !strings.Contains(out, "\nreboot now: ") ||
		!strings.Contains(errs, "not all removed: decoys are not where the install put them: 1 of them") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
}

// Over the sensor the advice gives the service the home alone: no rule there needs ~/.ssh (ADR 0104).
func TestTraverseOverTheSensorIsTheHomeAlone(t *testing.T) {
	if got := decoyTraverse("/home/u", true); got != "as the home's owner, without root: setfacl -m u:balistid-decoy:--x /home/u" {
		t.Errorf("%q", got)
	}
}
