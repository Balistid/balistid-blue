package fetchsign

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const (
	commit = "86dffc70d41432d92aeb56ff386a205b2275dc3e"
	other  = "644f90a414a2350832647764cd98f9194b810aff"
	sha    = "a5dfac572707073d3f8ae6c187d5a845775072a2efb539951d380a8ec8cfc7e3"
	runID  = "48289474589"
	jobID  = "148255584966"
)

func manifest(c string) string {
	return "balistid-manifest 1\ncomponent decoy\ncommit " + c + "\n" + sha + "  balistid-decoy\n" + sha + "  balistid-install\n"
}

// ciLog is a go-release job log as gh prints it: job, step and time before each line, the recorder's MANIFEST, the
// decoy's, then the bootstrap command the same step prints.
func ciLog(decoy string) string {
	var b strings.Builder
	for _, l := range strings.Split("MANIFEST of the recorder at "+commit+":\n"+strings.Replace(manifest(commit),
		"component decoy", "component recorder", 1)+"MANIFEST of the decoy at "+commit+":\n"+decoy+
		"bootstrap: install -m 0644 /dev/stdin /etc/balistid/allowed_signers\n", "\n") {
		b.WriteString("go-release\tMANIFESTs\t2026-12-09T11:58:01.1234567Z " + l + "\r\n")
	}
	return b.String()
}

// The decoy MANIFEST is the lines after its one header, by the MANIFEST's own grammar, whatever the step prints
// after it, with gh's time and a carriage return gone; each malformed block is refused for its own reason.
func TestPrintedFollowsTheGrammar(t *testing.T) {
	got, err := Printed([]byte(ciLog(manifest(commit))), commit)
	if want := strings.Split(strings.TrimSuffix(manifest(commit), "\n"), "\n"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	head := "MANIFEST of the decoy at " + commit + ":\n"
	for label, c := range map[string]struct{ log, commit, want string }{
		"another commit":    {ciLog(manifest(commit)), other, "prints no decoy MANIFEST for " + other},
		"no file":           {ciLog("balistid-manifest 1\ncomponent decoy\ncommit " + commit + "\n"), commit, "lists no file"},
		"wrong head line":   {ciLog(strings.Replace(manifest(commit), "component decoy", "component recorder", 1)), commit, "head lines"},
		"cut short":         {head + "balistid-manifest 1\ncomponent decoy", commit, "head lines"},
		"printed twice":     {ciLog(manifest(commit)) + ciLog(manifest(commit)), commit, "twice"},
		"twice from line 0": {head + manifest(commit) + head + manifest(commit), commit, "twice"},
		"head lines only":   {head + "balistid-manifest 1\ncomponent decoy\ncommit " + commit, commit, "lists no file"},
		"a prefixed fake":   {strings.ReplaceAll(ciLog(manifest(commit)), "Z MANIFEST of the decoy", "Z guest: MANIFEST of the decoy"), commit, "prints no decoy MANIFEST"},
	} {
		if got, err := Printed([]byte(c.log), c.commit); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q, %v, want %q", label, got, err, c.want)
		}
	}
	short, err := Printed([]byte(head+"balistid-manifest 1\ncomponent decoy\ncommit "+commit+"\n"+sha+"  balistid-decoy"), commit)
	if err != nil || len(short) != 4 {
		t.Fatalf("a block that ends the log: %q, %v", short, err)
	}
}

// fake answers the tools' calls: the run, the job, the log, the download (writing MANIFEST), the signature and its
// check; it records every call, and fails the one named in fail.
type fake struct {
	run, job, log, downloaded, fail string
	signEnv                         []string
	calls                           [][]string
}

// errTool is every failing tool's error, so a caller that drops it from its own error is caught.
var errTool = errors.New("exit status 1")

func (f *fake) Run(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	if ctx == nil {
		return errors.New("no context")
	}
	f.calls = append(f.calls, append([]string{name}, args...))
	kind := args[0] + " " + args[1]
	switch {
	case kind == "run view" && slices.Contains(args, "--json"):
		kind = "run json"
	case kind == "run view":
		kind = "run log"
	}
	if kind == f.fail {
		_, _ = io.WriteString(stderr, "tool said no")
		return errTool
	}
	switch kind {
	case "run json":
		_, _ = io.WriteString(stdout, f.run)
	case "api repos/Balistid/balistid-blue/actions/jobs/" + jobID:
		_, _ = io.WriteString(stdout, f.job)
	case "run log":
		_, _ = io.WriteString(stdout, f.log)
	case "run download":
		dest := args[len(args)-1]
		if err := os.Mkdir(dest, 0o700); err != nil {
			return err
		}
		if f.downloaded != "" {
			return os.WriteFile(filepath.Join(dest, "MANIFEST"), []byte(f.downloaded), 0o600)
		}
	case "-Y sign":
		f.signEnv = env
		if b, _ := io.ReadAll(stdin); string(b) != f.downloaded {
			return errors.New("signed another content")
		}
		_, _ = io.WriteString(stdout, "-----BEGIN SSH SIGNATURE-----\n")
	case "-Y verify":
		if b, _ := io.ReadAll(stdin); string(b) != f.downloaded {
			return errors.New("verify read another file")
		}
		_, _ = io.WriteString(stdout, `Good "install@balistid.dev" signature for maintainer@balistid.dev`+"\n")
	}
	return nil
}

func setup(t *testing.T, f *fake) (Config, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return Config{Repo: "Balistid/balistid-blue", GH: "/usr/bin/gh", SSHKeygen: "/usr/bin/ssh-keygen", Home: t.TempDir(),
		Key: "/k", Signers: "/etc/balistid/allowed_signers", Run: f.Run, Env: []string{"PATH=/usr/bin", "SSH_AUTH_SOCK=/tmp/a"},
		Out: &out, Err: io.Discard}, &out
}

func good() *fake {
	return &fake{run: commit + " main push success\n", job: runID + " go-release success\n", log: ciLog(manifest(commit)),
		downloaded: manifest(commit)}
}

// A green push run, its go-release job and an equal MANIFEST: the exact calls in order, SHODA, a signature made
// without the agent, verified against the root-owned signers.
func TestFetchSignSignsOnlyAnEqualManifest(t *testing.T) {
	old := syscall.Umask(0) // the signature's own mode, not the runner's umask
	t.Cleanup(func() { syscall.Umask(old) })
	f := good()
	c, out := setup(t, f)
	if err := c.FetchSign(t.Context(), runID, jobID, commit); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(c.Home, "balistid-decoy-86dffc7")
	want := [][]string{
		{"/usr/bin/gh", "run", "view", runID, "-R", "Balistid/balistid-blue", "--json", "headSha,headBranch,event,conclusion",
			"--jq", `"\(.headSha) \(.headBranch) \(.event) \(.conclusion)"`},
		{"/usr/bin/gh", "api", "repos/Balistid/balistid-blue/actions/jobs/" + jobID, "--jq", `"\(.run_id) \(.name) \(.conclusion)"`},
		{"/usr/bin/gh", "run", "view", runID, "-R", "Balistid/balistid-blue", "--job", jobID, "--log"},
		{"/usr/bin/gh", "run", "download", runID, "-R", "Balistid/balistid-blue", "-n", "balistid-decoy-bundle", "-D", dest},
		{"/usr/bin/ssh-keygen", "-Y", "sign", "-f", "/k", "-n", "install@balistid.dev"},
		{"/usr/bin/ssh-keygen", "-Y", "verify", "-f", "/etc/balistid/allowed_signers", "-I", "maintainer@balistid.dev",
			"-n", "install@balistid.dev", "-s", filepath.Join(dest, "MANIFEST.sig")},
	}
	if !slices.EqualFunc(f.calls, want, slices.Equal) {
		t.Fatalf("calls\n%q\nwant\n%q", f.calls, want)
	}
	if o := out.String(); !strings.Contains(o, "SHODA: MANIFEST is the one CI printed for "+commit) ||
		!strings.Contains(o, "touch the key") || !strings.HasSuffix(o, "Good \"install@balistid.dev\" signature for maintainer@balistid.dev\n") {
		t.Fatalf("output %q", o)
	}
	if !slices.Equal(f.signEnv, []string{"PATH=/usr/bin"}) {
		t.Fatalf("signed with env %q", f.signEnv)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "MANIFEST.sig")); err != nil || //nolint:gosec // the test's own temp dir
		string(b) != "-----BEGIN SSH SIGNATURE-----\n" {
		t.Fatalf("signature file %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(dest, "MANIFEST.sig")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("signature file mode %v, %v", fi.Mode(), err)
	}
}

// The signature covers the compared bytes even if the file is swapped after the comparison, and is never written
// through a link planted where it goes.
func TestFetchSignSignsTheComparedBytes(t *testing.T) {
	f := good()
	c, _ := setup(t, f)
	dest := filepath.Join(c.Home, "balistid-decoy-86dffc7")
	run := f.Run
	c.Run = func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
		if args[0] == "-Y" && args[1] == "sign" {
			if err := os.WriteFile(filepath.Join(dest, "MANIFEST"), []byte("swapped\n"), 0o600); err != nil {
				return err
			}
		}
		return run(ctx, env, stdin, stdout, stderr, name, args...)
	}
	if err := c.FetchSign(t.Context(), runID, jobID, commit); err != nil {
		t.Fatalf("the compared bytes were not the ones signed: %v", err)
	}
	g := good()
	c2, out := setup(t, g)
	run2 := g.Run
	target := filepath.Join(c2.Home, "elsewhere")
	c2.Run = func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
		if args[0] == "-Y" && args[1] == "sign" {
			if err := os.Symlink(target, filepath.Join(c2.Home, "balistid-decoy-86dffc7", "MANIFEST.sig")); err != nil {
				return err
			}
		}
		return run2(ctx, env, stdin, stdout, stderr, name, args...)
	}
	err := c2.FetchSign(t.Context(), runID, jobID, commit)
	if _, statErr := os.Lstat(target); err == nil || !strings.Contains(err.Error(), "write the signature") || !errors.Is(err, os.ErrExist) ||
		!errors.Is(statErr, os.ErrNotExist) || strings.Contains(out.String(), "Good") {
		t.Fatalf("err %v, target %v, out %q", err, statErr, out.String())
	}
}

// Every refusal comes before a signature, for its own reason: bad input, an existing directory, a run that is no
// green push to main at the commit, a job of another run, name or outcome, a log without the block, a downloaded
// MANIFEST that differs or is missing, and each tool's failure, named.
func TestFetchSignRefusesBeforeSigning(t *testing.T) {
	for label, c := range map[string]struct {
		edit             func(f *fake)
		run, job, commit string
		exists           bool
		want             string
	}{
		"bad run id":           {run: "48a", want: "usage"},
		"zero run id":          {run: "0", want: "usage"},
		"bad job id":           {job: "x", want: "usage"},
		"bad commit":           {commit: commit[:7], want: "usage"},
		"directory exists":     {exists: true, want: "already exists"},
		"another commit":       {edit: func(f *fake) { f.run = other + " main push success" }, want: "not a green push"},
		"a pull request":       {edit: func(f *fake) { f.run = commit + " main pull_request success" }, want: "not a green push"},
		"another branch":       {edit: func(f *fake) { f.run = commit + " feat push success" }, want: "not a green push"},
		"a failed run":         {edit: func(f *fake) { f.run = commit + " main push failure" }, want: "not a green push"},
		"a job of another run": {edit: func(f *fake) { f.job = "2 go-release success" }, want: "not run " + runID + "'s green go-release"},
		"another job":          {edit: func(f *fake) { f.job = runID + " range-kvm success" }, want: "green go-release"},
		"a failed job":         {edit: func(f *fake) { f.job = runID + " go-release failure" }, want: "green go-release"},
		"no block in the log":  {edit: func(f *fake) { f.log = "nothing\n" }, want: "prints no decoy MANIFEST"},
		"a differing MANIFEST": {edit: func(f *fake) { f.downloaded = strings.Replace(manifest(commit), sha, strings.Repeat("0", 64), 1) }, want: "differs"},
		"a file added":         {edit: func(f *fake) { f.downloaded = manifest(commit) + sha + "  balistid-extra\n" }, want: "differs"},
		"a file dropped":       {edit: func(f *fake) { f.downloaded = strings.TrimSuffix(manifest(commit), sha+"  balistid-install\n") }, want: "differs"},
		"no MANIFEST":          {edit: func(f *fake) { f.downloaded = "" }, want: "read the downloaded MANIFEST"},
		"gh run fails":         {edit: func(f *fake) { f.fail = "run json" }, want: "gh run: exit status 1: tool said no"},
		"gh api fails":         {edit: func(f *fake) { f.fail = "api repos/Balistid/balistid-blue/actions/jobs/" + jobID }, want: "gh api: exit status 1"},
		"gh log fails":         {edit: func(f *fake) { f.fail = "run log" }, want: "gh run: exit status 1"},
		"gh download fails":    {edit: func(f *fake) { f.fail = "run download" }, want: "gh run: exit status 1"},
	} {
		f := good()
		if c.edit != nil {
			c.edit(f)
		}
		cfg, out := setup(t, f)
		if c.exists {
			if err := os.Mkdir(filepath.Join(cfg.Home, "balistid-decoy-"+commit[:7]), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		run, job, comm := cmp(c.run, runID), cmp(c.job, jobID), cmp(c.commit, commit)
		err := cfg.FetchSign(t.Context(), run, job, comm)
		signed := slices.ContainsFunc(f.calls, func(call []string) bool { return slices.Contains(call, "sign") })
		if err == nil || !strings.Contains(err.Error(), c.want) || signed || strings.Contains(out.String(), "SHODA") {
			t.Errorf("%s: err %v (want %q), signed %v, out %q", label, err, c.want, signed, out.String())
		}
		if f.fail != "" && !errors.Is(err, errTool) || label == "no MANIFEST" && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the cause is not wrapped: %v", label, err)
		}
	}
}

func cmp(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// A failed signature or verification is no success: nothing is verified after a failed signature, and a failed
// verification prints no Good.
func TestFetchSignStopsOnAFailedSignatureOrCheck(t *testing.T) {
	for kind, want := range map[string]string{"-Y sign": "ssh-keygen sign", "-Y verify": "ssh-keygen verify against /etc/balistid/allowed_signers"} {
		f := good()
		f.fail = kind
		c, out := setup(t, f)
		err := c.FetchSign(t.Context(), runID, jobID, commit)
		verified := slices.ContainsFunc(f.calls, func(call []string) bool { return slices.Contains(call, "verify") })
		if err == nil || !strings.Contains(err.Error(), want) || !errors.Is(err, errTool) || strings.Contains(out.String(), "Good") ||
			kind == "-Y sign" && verified {
			t.Errorf("%s: err %v, out %q, verified %v", kind, err, out.String(), verified)
		}
	}
}
