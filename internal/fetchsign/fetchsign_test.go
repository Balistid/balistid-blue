package fetchsign

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/signal"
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
	token  = "test_token_not_a_real_one_0123"
)

func manifest(c string) string {
	return "balistid-manifest 1\ncomponent decoy\ncommit " + c + "\n" + sha + "  balistid-decoy\n" + sha + "  balistid-install\n"
}

// ciLog is a go-release job log as gh prints it: job, step and time before each line (a BOM before the first time),
// the recorder's MANIFEST, the decoy's, then the bootstrap command the same step prints.
func ciLog(decoy string) string {
	var b strings.Builder
	for i, l := range strings.Split("MANIFEST of the recorder at "+commit+":\n"+strings.Replace(manifest(commit),
		"component decoy", "component recorder", 1)+"MANIFEST of the decoy at "+commit+":\n"+decoy+
		"bootstrap: install -m 0644 /dev/stdin /etc/balistid/allowed_signers\n", "\n") {
		bom := ""
		if i == 0 {
			bom = "\uFEFF"
		}
		b.WriteString("go-release\tMANIFESTs\t" + bom + "2026-12-09T11:58:01.1234567Z " + l + "\r\n")
	}
	return b.String()
}

// The decoy MANIFEST is the lines after its one header, by the MANIFEST's own grammar, whatever the step prints
// after it, with gh's prefix and a carriage return gone; each malformed block is refused for its own reason.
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
		"head lines only":   {head + "balistid-manifest 1\ncomponent decoy\ncommit " + commit, commit, "lists no file"},
		"printed twice":     {ciLog(manifest(commit)) + ciLog(manifest(commit)), commit, "twice"},
		"twice from line 0": {head + manifest(commit) + head + manifest(commit), commit, "twice"},
		"a prefixed fake":   {strings.ReplaceAll(ciLog(manifest(commit)), "Z MANIFEST of the decoy", "Z guest: MANIFEST of the decoy"), commit, "prints no decoy MANIFEST"},
		"a time in the text": {strings.ReplaceAll(ciLog(manifest(commit)), "Z MANIFEST of the decoy",
			"Z x 2026-01-01T00:00:00Z MANIFEST of the decoy"), commit, "prints no decoy MANIFEST"},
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

// tarOf is a bundle tar of the named files.
func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// call is one tool call as the fake saw it.
type call struct {
	env  []string
	argv []string
}

// fake answers the tools' calls: the token, the run, the job, the log, the download (writing the bundle tar and a
// loose MANIFEST), and the signature; it records every call and fails the one named in fail.
type fake struct {
	tok, run, on, job, log, fail string
	bundle                       []byte
	loose                        string
	extra                        map[string]string
	gone                         bool // the directory is moved away after the download
	signed                       []byte
	calls                        []call
}

// errTool is every failing tool's error, so a caller that drops it from its own error is caught.
var errTool = errors.New("exit status 1")

func kindOf(args []string) string {
	switch {
	case args[0] == "run" && slices.Contains(args, "--log"):
		return "run log"
	case args[0] == "api" && strings.Contains(args[1], "/runs/"):
		return "api run"
	case args[0] == "api" && strings.Contains(args[1], "/compare/"):
		return "api compare"
	case args[0] == "api":
		return "api job"
	}
	return args[0] + " " + args[1]
}

func (f *fake) Run(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	if ctx == nil {
		return errors.New("no context")
	}
	f.calls = append(f.calls, call{env: env, argv: append([]string{name}, args...)})
	kind := kindOf(args)
	if kind == f.fail {
		_, _ = io.WriteString(stderr, "tool said no")
		return errTool
	}
	switch kind {
	case "auth token":
		_, _ = io.WriteString(stdout, f.tok)
	case "api run":
		_, _ = io.WriteString(stdout, f.run)
	case "api compare":
		_, _ = io.WriteString(stdout, f.on)
	case "api job":
		_, _ = io.WriteString(stdout, f.job)
	case "run log":
		_, _ = io.WriteString(stdout, f.log)
	case "run download":
		dest := args[len(args)-1]
		if f.gone {
			return os.Rename(dest, dest+".moved")
		}
		files := map[string]string{"MANIFEST": f.loose, bundle: string(f.bundle)}
		maps.Copy(files, f.extra)
		for k, v := range files {
			if v == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dest, k), []byte(v), 0o600); err != nil {
				return err
			}
		}
	case "-Y sign":
		b, _ := io.ReadAll(stdin)
		f.signed = b
		_, _ = io.WriteString(stdout, "-----BEGIN SSH SIGNATURE-----\n")
	}
	return nil
}

// verifier is the installer's check as a fake: it reads the signature the run wrote and reports what it is told
// to, or refuses.
type verifier struct {
	got      Verified
	err      error
	dir, sig string
}

func (v *verifier) Verify(ctx context.Context, dir string) (Verified, error) {
	if ctx == nil {
		return Verified{}, errors.New("no context")
	}
	v.dir = dir
	b, _ := os.ReadFile(filepath.Join(dir, "MANIFEST.sig")) //nolint:gosec // the test's own temp dir
	v.sig = string(b)
	return v.got, v.err
}

func bundleOf(t *testing.T, m string) []byte {
	t.Helper()
	return tarOf(t, map[string]string{"MANIFEST": m, "balistid-decoy": "\x7fELF", "balistid-install": "\x7fELF"})
}

func setup(t *testing.T, f *fake, v *verifier) (Config, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return Config{Repo: "Balistid/balistid-blue", GH: "/usr/bin/gh", SSHKeygen: "/usr/bin/ssh-keygen", Home: t.TempDir(),
		Key: "/k", Run: f.Run, TokenEnv: []string{"HOME=/home/m"}, Verify: v.Verify, Out: &out, Err: io.Discard}, &out
}

func good(t *testing.T) (*fake, *verifier) {
	t.Helper()
	return &fake{tok: token + "\n", run: commit + " main push success .github/workflows/ci.yml\n", on: "identical\n",
			job: runID + " go-release success\n", log: ciLog(manifest(commit)), bundle: bundleOf(t, manifest(commit)),
			loose: manifest(commit)},
		&verifier{got: Verified{Component: "decoy", Commit: commit, Signer: "SHA256:abc"}}
}

var ghEnv = append([]string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/proc/balistid-fetch-sign",
	"GH_CONFIG_DIR=/proc/balistid-fetch-sign", "GH_HOST=github.com", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1"},
	"GH_TOKEN="+token)

// A green push run of ci.yml, its go-release job and a bundle whose MANIFEST equals the printed one: the exact calls
// in order, each with exactly its environment (nothing of the user's reaches gh's requests or ssh-keygen), the
// bundle's MANIFEST signed, and SHODA only after the installer's check.
func TestFetchSignSignsOnlyAnEqualManifest(t *testing.T) {
	old := syscall.Umask(0) // the signature's own mode, not the runner's umask
	t.Cleanup(func() { syscall.Umask(old) })
	f, v := good(t)
	c, out := setup(t, f, v)
	if err := c.FetchSign(t.Context(), runID, jobID, commit); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(c.Home, "balistid-decoy-86dffc7")
	want := []call{
		{[]string{"HOME=/home/m"}, []string{"/usr/bin/gh", "auth", "token", "-h", "github.com"}},
		{ghEnv, []string{"/usr/bin/gh", "api", "repos/Balistid/balistid-blue/actions/runs/" + runID,
			"--jq", `"\(.head_sha) \(.head_branch) \(.event) \(.conclusion) \(.path)"`}},
		{ghEnv, []string{"/usr/bin/gh", "api", "repos/Balistid/balistid-blue/compare/" + commit + "...main", "--jq", ".status"}},
		{ghEnv, []string{"/usr/bin/gh", "api", "repos/Balistid/balistid-blue/actions/jobs/" + jobID, "--jq", `"\(.run_id) \(.name) \(.conclusion)"`}},
		{ghEnv, []string{"/usr/bin/gh", "run", "view", runID, "-R", "Balistid/balistid-blue", "--job", jobID, "--log"}},
		{ghEnv, []string{"/usr/bin/gh", "run", "download", runID, "-R", "Balistid/balistid-blue", "-n", "balistid-decoy-bundle", "-D", dest}},
		{[]string{"LC_ALL=C"}, []string{"/usr/bin/ssh-keygen", "-Y", "sign", "-f", "/k", "-n", "install@balistid.dev"}},
	}
	if !slices.EqualFunc(f.calls, want, func(a, b call) bool { return slices.Equal(a.env, b.env) && slices.Equal(a.argv, b.argv) }) {
		t.Fatalf("calls\n%q\nwant\n%q", f.calls, want)
	}
	if string(f.signed) != manifest(commit) || v.dir != dest || v.sig != "-----BEGIN SSH SIGNATURE-----\n" {
		t.Fatalf("signed %q, verified %s with signature %q", f.signed, v.dir, v.sig)
	}
	if fi, err := os.Stat(filepath.Join(dest, "MANIFEST.sig")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("signature file %v, %v", fi, err)
	}
	if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("bundle directory %v, %v", fi, err)
	}
	if o := out.String(); !strings.Contains(o, "is the one CI printed for "+commit+" - touch the key") ||
		!strings.HasSuffix(o, "SHODA: "+dest+" signed, verified as the installer will (signer SHA256:abc)\n") {
		t.Fatalf("output %q", o)
	}
}

// A commit main has moved past is still on main.
func TestFetchSignTakesACommitMainMovedPast(t *testing.T) {
	f, v := good(t)
	f.on = "ahead\n"
	c, out := setup(t, f, v)
	if err := c.FetchSign(t.Context(), runID, jobID, commit); err != nil || !strings.Contains(out.String(), "SHODA") {
		t.Fatalf("err %v, out %q", err, out.String())
	}
}

// Every refusal comes before a signature, for its own reason, and prints no SHODA.
func TestFetchSignRefusesBeforeSigning(t *testing.T) {
	changed := strings.Replace(manifest(commit), sha, strings.Repeat("0", 64), 1)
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
		"no token":             {edit: func(f *fake) { f.tok = "\n" }, want: "printed no token"},
		"a token with a space": {edit: func(f *fake) { f.tok = token + " x" }, want: "printed no token"},
		"gh auth fails":        {edit: func(f *fake) { f.fail = "auth token" }, want: "gh auth token: exit status 1: tool said no"},
		"another commit":       {edit: func(f *fake) { f.run = other + " main push success .github/workflows/ci.yml" }, want: "not a green push"},
		"a pull request":       {edit: func(f *fake) { f.run = commit + " main pull_request success .github/workflows/ci.yml" }, want: "not a green push"},
		"another branch":       {edit: func(f *fake) { f.run = commit + " feat push success .github/workflows/ci.yml" }, want: "not a green push"},
		"a failed run":         {edit: func(f *fake) { f.run = commit + " main push failure .github/workflows/ci.yml" }, want: "not a green push"},
		"another workflow":     {edit: func(f *fake) { f.run = commit + " main push success .github/workflows/codeql.yml" }, want: "not a green push"},
		"a commit off main":    {edit: func(f *fake) { f.on = "behind" }, want: "is not on main (main is \"behind\" of it)"},
		"a diverged commit":    {edit: func(f *fake) { f.on = "diverged" }, want: "is not on main"},
		"gh compare fails":     {edit: func(f *fake) { f.fail = "api compare" }, want: "gh api: exit status 1"},
		"a job of another run": {edit: func(f *fake) { f.job = "2 go-release success" }, want: "not run " + runID + "'s green go-release"},
		"another job":          {edit: func(f *fake) { f.job = runID + " range-kvm success" }, want: "green go-release"},
		"a failed job":         {edit: func(f *fake) { f.job = runID + " go-release failure" }, want: "green go-release"},
		"no block in the log":  {edit: func(f *fake) { f.log = "nothing\n" }, want: "prints no decoy MANIFEST"},
		"directory exists":     {exists: true, want: "it must not exist"},
		"a changed line":       {edit: func(f *fake) { f.bundle = bundleOf(t, changed) }, want: "differs"},
		"a file added":         {edit: func(f *fake) { f.bundle = bundleOf(t, manifest(commit)+sha+"  balistid-extra\n") }, want: "differs"},
		"a file dropped": {edit: func(f *fake) {
			f.bundle = bundleOf(t, strings.TrimSuffix(manifest(commit), sha+"  balistid-install\n"))
		}, want: "differs"},
		"no final newline":               {edit: func(f *fake) { f.bundle = bundleOf(t, strings.TrimSuffix(manifest(commit), "\n")) }, want: "differs"},
		"only the loose MANIFEST equals": {edit: func(f *fake) { f.bundle = bundleOf(t, changed); f.loose = manifest(commit) }, want: "differs"},
		"no bundle":                      {edit: func(f *fake) { f.bundle = nil }, want: "balistid-decoy-bundle.tar: missing"},
		"the directory is gone":          {edit: func(f *fake) { f.gone = true }, want: "open "},
		"not a tar":                      {edit: func(f *fake) { f.bundle = []byte("not a tar file, just text") }, want: "balistid-decoy-bundle.tar: bundle"},
		"no MANIFEST in the bundle": {edit: func(f *fake) { f.bundle = tarOf(t, map[string]string{"balistid-decoy": "x"}) },
			want: "bundle: no MANIFEST"},
		"a signature came with it": {edit: func(f *fake) { f.extra = map[string]string{"MANIFEST.sig": "old"} }, want: "already there"},
		"gh run fails":             {edit: func(f *fake) { f.fail = "api run" }, want: "gh api: exit status 1: tool said no"},
		"gh job fails":             {edit: func(f *fake) { f.fail = "api job" }, want: "gh api: exit status 1"},
		"gh log fails":             {edit: func(f *fake) { f.fail = "run log" }, want: "gh run: exit status 1"},
		"gh download fails":        {edit: func(f *fake) { f.fail = "run download" }, want: "gh run: exit status 1"},
	} {
		f, v := good(t)
		if c.edit != nil {
			c.edit(f)
		}
		cfg, out := setup(t, f, v)
		if c.exists {
			if err := os.Mkdir(filepath.Join(cfg.Home, "balistid-decoy-"+commit[:7]), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		err := cfg.FetchSign(t.Context(), cmp(c.run, runID), cmp(c.job, jobID), cmp(c.commit, commit))
		signed := slices.ContainsFunc(f.calls, func(cl call) bool { return slices.Contains(cl.argv, "sign") })
		if err == nil || !strings.Contains(err.Error(), c.want) || signed || strings.Contains(out.String(), "SHODA") {
			t.Errorf("%s: err %v (want %q), signed %v, out %q", label, err, c.want, signed, out.String())
		}
		if f.fail != "" && !errors.Is(err, errTool) || label == "directory exists" && !errors.Is(err, os.ErrExist) ||
			label == "the directory is gone" && !errors.Is(err, os.ErrNotExist) ||
			(label == "no bundle" || label == "not a tar") && errors.Unwrap(err) == nil {
			t.Errorf("%s: the cause is not wrapped: %v", label, err)
		}
	}
}

// A short write of the signature (here the file size limit, EFBIG) is an error, not a signature.
func TestWriteNewReportsAShortWrite(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 1, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	err := writeNew(filepath.Join(t.TempDir(), "MANIFEST.sig"), []byte("-----BEGIN SSH SIGNATURE-----\n"))
	if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); rerr != nil {
		t.Fatal(rerr)
	}
	if !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("a 1-byte write passed as %v", err)
	}
}

func cmp(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// A failed signature, a refusal by the installer's check or a check of another bundle is no success: no SHODA, and
// the error names what stays.
func TestFetchSignStopsAfterTheTouch(t *testing.T) {
	for label, c := range map[string]struct {
		edit func(f *fake, v *verifier)
		want string
	}{
		"sign fails":        {func(f *fake, _ *verifier) { f.fail = "-Y sign" }, "ssh-keygen sign: exit status 1"},
		"check refuses":     {func(_ *fake, v *verifier) { v.err = errTool }, "the installer's check of "},
		"another commit":    {func(_ *fake, v *verifier) { v.got.Commit = other }, "found decoy at " + other},
		"another component": {func(_ *fake, v *verifier) { v.got.Component = "recorder" }, "found recorder at " + commit},
	} {
		f, v := good(t)
		c.edit(f, v)
		cfg, out := setup(t, f, v)
		err := cfg.FetchSign(t.Context(), runID, jobID, commit)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(out.String(), "SHODA") {
			t.Errorf("%s: err %v, out %q", label, err, out.String())
		}
		if label == "check refuses" && (!errors.Is(err, errTool) || !strings.Contains(err.Error(), "MANIFEST.sig stays")) {
			t.Errorf("%s: %v", label, err)
		}
		if label == "sign fails" && (!errors.Is(err, errTool) || v.dir != "") {
			t.Errorf("%s: %v, checked %q", label, err, v.dir)
		}
	}
}

// The signature covers the compared bytes even if the bundle is swapped after the comparison, and is never written
// through a link planted where it goes.
func TestFetchSignSignsTheComparedBytes(t *testing.T) {
	f, v := good(t)
	c, _ := setup(t, f, v)
	dest := filepath.Join(c.Home, "balistid-decoy-86dffc7")
	run := f.Run
	c.Run = func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
		if args[0] == "-Y" {
			if err := os.WriteFile(filepath.Join(dest, bundle), bundleOf(t, "swapped\n"), 0o600); err != nil {
				return err
			}
		}
		return run(ctx, env, stdin, stdout, stderr, name, args...)
	}
	if err := c.FetchSign(t.Context(), runID, jobID, commit); err != nil || string(f.signed) != manifest(commit) {
		t.Fatalf("signed %q, %v", f.signed, err)
	}
	g, w := good(t)
	c2, out := setup(t, g, w)
	run2 := g.Run
	target := filepath.Join(c2.Home, "elsewhere")
	c2.Run = func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
		if args[0] == "-Y" {
			if err := os.Symlink(target, filepath.Join(c2.Home, "balistid-decoy-86dffc7", "MANIFEST.sig")); err != nil {
				return err
			}
		}
		return run2(ctx, env, stdin, stdout, stderr, name, args...)
	}
	err := c2.FetchSign(t.Context(), runID, jobID, commit)
	if _, statErr := os.Lstat(target); err == nil || !strings.Contains(err.Error(), "write the signature") ||
		!errors.Is(err, os.ErrExist) || !errors.Is(statErr, os.ErrNotExist) || strings.Contains(out.String(), "SHODA") {
		t.Fatalf("err %v, target %v, out %q", err, statErr, out.String())
	}
}
