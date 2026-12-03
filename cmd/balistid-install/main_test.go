package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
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

// run gives Check the host's config: on an empty release directory it refuses for the missing bundle, not for a root
// it could not open.
func TestRunVerifiesWithTheHostsConfig(t *testing.T) {
	code, out, errs := output(t, []string{"verify", "runner", t.TempDir()}, 1000)
	if code != 1 || out != "" || errs != "balistid-install: refused: balistid-runner-bundle.tar: missing\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errs)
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
	if got := decoyTraverse("/home/user"); got != "as the home's owner, without root: setfacl -m u:balistid-decoy:--x /home/user" {
		t.Fatalf("%q", got)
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
			{"runner", dir, "maint"}, {"runner", dir, "maint", "SHA256:x"}, {"recorder", dir}, {"recorder", dir, "SHA256:x"},
			{"judge", dir}, {"judge", dir, "SHA256:x"}} {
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
		"judge": {hostInstallers.judge, install.Judge}, "decoy": {hostInstallers.decoy, install.Decoy},
		"runner": {hostInstallers.runner, install.Runner},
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
		if name != "decoy" && name != "runner" {
			want = []string{dir, fp}
		}
		if name == "check" {
			want = []string{"runner", dir, fp}
		}
		if !slices.Equal(args, want) {
			t.Errorf("%s: arguments %q, want %q", name, args, want)
		}
	}
	release := install.Release{Manifest: install.Manifest{Component: "runner", Commit: "c0ffee",
		Files: []install.File{{Name: "balistid-runner", SHA256: [32]byte{1}}}}, Signer: testSigner(t)}
	return installers{
		check: func(ctx context.Context, cfg install.Config, name, d, f string) (install.Release, error) {
			got(ctx, cfg, "check", name, d, f)
			return release, err
		},
		recorder: func(ctx context.Context, cfg install.Config, d, f string) error {
			got(ctx, cfg, "recorder", d, f)
			return err
		},
		judge: func(ctx context.Context, cfg install.Config, d, f string) error {
			got(ctx, cfg, "judge", d, f)
			return err
		},
		decoy: func(ctx context.Context, cfg install.Config, d, u, f string) (bool, error) {
			got(ctx, cfg, "decoy", d, u, f)
			return loaded, err
		},
		runner: func(ctx context.Context, cfg install.Config, d, m, f string) error {
			got(ctx, cfg, "runner", d, m, f)
			return err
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
		{"verify", home, []string{"verify", "runner", dir, fp}, false,
			"verified: component runner, commit c0ffee, signed by " + fpOf + "\n" +
				"0100000000000000000000000000000000000000000000000000000000000000  balistid-runner\n", ""},
		{"recorder", home, []string{"recorder", dir, fp}, false,
			"installed and enabled, nothing started. Reboot to load and lock the rules, then run balistid status.\n",
			"balistid-install: " + install.RecorderNotice + "\n"},
		{"judge", home, []string{"judge", dir, fp}, false,
			"installed, nothing enabled or started. To judge: systemctl start balistid-judge; results are in /var/lib/balistid/judge.\n", ""},
		{"runner", home, []string{"runner", dir, user, fp}, false,
			"installed. As the maintainer: copy the commit's .git/objects into /var/lib/balistid/objects/.git/objects;\n" +
				"then as root: systemctl start balistid-runner-build && systemctl enable --now balistid-runner-tick.timer\n", ""},
		{"decoy, rules written", home, []string{"decoy", dir, user, fp}, false,
			decoyDone + "\n" + decoyTraverse("/home/m") + "\n", ""},
		{"decoy, rules loaded", home, []string{"decoy", dir, user, fp}, true,
			decoyLoaded + "\n" + decoyTraverse("/home/m") + "\n", ""},
		{"decoy, no passwd entry", noHome, []string{"decoy", dir, user, fp}, false,
			decoyDone + "\n" + decoyTraverse("~maint") + "\n", ""},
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
		r, err := inner(ctx, cfg, "runner", dir, fp)
		r.Manifest.Component = name
		return r, err
	}
	_, out, _ := outputWith(t, install.Config{Root: testRoot}, in, []string{"verify", "recorder", "/bundle"}, 1000)
	if !strings.HasSuffix(out, "\n"+install.RecorderNotice+"\n") {
		t.Fatalf("stdout %q", out)
	}
}
