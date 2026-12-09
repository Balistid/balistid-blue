// Package fetchsign downloads the decoy bundle of a push CI run on main, checks the MANIFEST inside it against the one
// that run printed, and signs it with the maintainer's FIDO2 key (ADR 0053, 0058, 0100). The maintainer runs it as
// themself; it ships in the signed bundle and is installed root-owned, so no agent can change what it compares. The
// agent can change the maintainer's environment and gh's config, so neither reaches a tool: gh gets a fixed
// environment with a config directory that cannot exist, ssh-keygen only the C locale.
package fetchsign

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/Balistid/balistid-blue/internal/install"
	"github.com/Balistid/balistid-blue/internal/wholefile"
)

// Run executes name with args, stdin and env; stdout and stderr go where the caller says.
type Run func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error

// Verified is what the installer's own check found in a signed bundle.
type Verified struct{ Component, Commit, Signer string }

// Config is what a fetch and sign needs: the tools by absolute path, the home the bundle lands in, the signing key,
// the environment gh reads its stored token with, the installer's check of the signed directory, and where to print.
type Config struct {
	Repo, GH, SSHKeygen, Home, Key string
	Run                            Run
	TokenEnv                       []string
	Verify                         func(ctx context.Context, dir string) (Verified, error)
	Out, Err                       io.Writer
}

const (
	component = "decoy"
	artifact  = "balistid-decoy-bundle"
	bundle    = artifact + ".tar"
	workflow  = ".github/workflows/ci.yml"
	job       = "go-release"
	namespace = "install@balistid.dev"
	// noDir cannot exist and no user can create it: gh's config and home, so no file of the user's steers gh.
	noDir = "/proc/balistid-fetch-sign"
)

var (
	commitRE = regexp.MustCompile(`\A[0-9a-f]{40}\z`)
	idRE     = regexp.MustCompile(`\A[1-9][0-9]{0,19}\z`)
	tokenRE  = regexp.MustCompile(`\A[A-Za-z0-9_]{20,255}\z`)
	// stampRE is gh's prefix of a job log line: job, step, then the time (the first line has a BOM before it).
	stampRE = regexp.MustCompile(`^[^\t]*\t[^\t]*\t(\x{FEFF})?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z `)
	fileRE  = regexp.MustCompile(`\A[0-9a-f]{64}  [A-Za-z0-9._-]+\z`)
)

// FetchSign is the whole step. It writes nothing before the run, the job and the printed MANIFEST check out, and
// signs only the bundle's MANIFEST when it equals the printed one; the installer's check then verifies the result.
func (c Config) FetchSign(ctx context.Context, runID, jobID, commit string) error {
	if !idRE.MatchString(runID) || !idRE.MatchString(jobID) || !commitRE.MatchString(commit) {
		return errors.New("usage: balistid-fetch-sign <run id> <go-release job id> <commit (40 hex)>")
	}
	var tok, errb bytes.Buffer
	if err := c.Run(ctx, c.TokenEnv, nil, &tok, &errb, c.GH, "auth", "token", "-h", "github.com"); err != nil {
		return fmt.Errorf("gh auth token: %w: %s", err, strings.TrimSpace(errb.String()))
	}
	token := strings.TrimSpace(tok.String())
	if !tokenRE.MatchString(token) {
		return errors.New("gh auth token printed no token")
	}
	env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + noDir, "GH_CONFIG_DIR=" + noDir, "GH_HOST=github.com",
		"GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1"}
	env = append(env, "GH_TOKEN="+token)
	gh := func(args ...string) (string, error) {
		var out, errb bytes.Buffer
		if err := c.Run(ctx, env, nil, &out, &errb, c.GH, args...); err != nil {
			return "", fmt.Errorf("gh %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
		}
		return out.String(), nil
	}
	run, err := gh("api", "repos/"+c.Repo+"/actions/runs/"+runID,
		"--jq", `"\(.head_sha) \(.head_branch) \(.event) \(.conclusion) \(.path)"`)
	if err != nil {
		return err
	}
	if got := strings.Fields(run); !slices.Equal(got, []string{commit, "main", "push", "success", workflow}) {
		return fmt.Errorf("run %s is %q, not a green push of %s to main at %s", runID, strings.TrimSpace(run), workflow, commit)
	}
	// A tag named main would pass the branch name: the commit itself must be on main.
	on, err := gh("api", "repos/"+c.Repo+"/compare/"+commit+"...main", "--jq", ".status")
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(on); s != "identical" && s != "ahead" {
		return fmt.Errorf("%s is not on main (main is %q of it)", commit, s)
	}
	j, err := gh("api", "repos/"+c.Repo+"/actions/jobs/"+jobID, "--jq", `"\(.run_id) \(.name) \(.conclusion)"`)
	if err != nil {
		return err
	}
	if got := strings.Fields(j); !slices.Equal(got, []string{runID, job, "success"}) {
		return fmt.Errorf("job %s is %q, not run %s's green %s", jobID, strings.TrimSpace(j), runID, job)
	}
	log, err := gh("run", "view", runID, "-R", c.Repo, "--job", jobID, "--log")
	if err != nil {
		return err
	}
	printed, err := Printed([]byte(log), commit)
	if err != nil {
		return err
	}
	dest := filepath.Join(c.Home, "balistid-decoy-"+commit[:7])
	if err := os.Mkdir(dest, 0o700); err != nil {
		return fmt.Errorf("make the bundle's directory (it must not exist): %w", err)
	}
	if _, err := gh("run", "download", runID, "-R", c.Repo, "-n", artifact, "-D", dest); err != nil {
		return err
	}
	text, err := manifestIn(dest)
	if err != nil {
		return err
	}
	// Bytes, not lines: the signer gets exactly the canonical MANIFEST, its final newline included.
	if string(text) != strings.Join(printed, "\n")+"\n" {
		return fmt.Errorf("the bundle's MANIFEST differs from the one run %s printed; not signed. Printed:\n%s", runID,
			strings.Join(printed, "\n"))
	}
	sigPath := filepath.Join(dest, "MANIFEST.sig")
	if _, err := os.Lstat(sigPath); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is already there; not signed", sigPath)
	}
	fmt.Fprintln(c.Out, "the bundle's MANIFEST is the one CI printed for", commit, "- touch the key (and its PIN) to sign") //nolint:errcheck // the terminal
	// The compared bytes are signed from stdin, never read again: an agent of the same user could swap the file.
	var sig bytes.Buffer
	if err := c.Run(ctx, []string{"LC_ALL=C"}, bytes.NewReader(text), &sig, c.Err, c.SSHKeygen, "-Y", "sign", "-f", c.Key,
		"-n", namespace); err != nil {
		return fmt.Errorf("ssh-keygen sign: %w", err)
	}
	if err := writeNew(sigPath, sig.Bytes()); err != nil {
		return err
	}
	v, err := c.Verify(ctx, dest)
	if err != nil {
		return fmt.Errorf("the installer's check of %s refused it (%s stays): %w", dest, sigPath, err)
	}
	if v.Component != component || v.Commit != commit {
		return fmt.Errorf("the installer's check found %s at %s, not %s at %s", v.Component, v.Commit, component, commit)
	}
	fmt.Fprintf(c.Out, "SHODA: %s signed, verified as the installer will (signer %s)\n", dest, v.Signer) //nolint:errcheck // the terminal
	return nil
}

// manifestIn is the MANIFEST inside the downloaded bundle: the one the installer verifies the signature on.
func manifestIn(dir string) ([]byte, error) {
	in, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer in.Close() //nolint:errcheck // read only
	tarBytes, err := wholefile.ReadIn(in, bundle, install.MaxBundleBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", bundle, err)
	}
	files, err := install.ReadBundle(tarBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", bundle, err)
	}
	return files["MANIFEST"], nil // ReadBundle refuses a bundle without one
}

// writeNew writes a file that must not exist, through no link.
func writeNew(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644) //nolint:gosec // the installer reads it
	if err != nil {
		return fmt.Errorf("write the signature: %w", err)
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// Printed is the decoy MANIFEST a CI log printed for commit: the line after the single header, then the MANIFEST's
// own grammar (its three head lines, then a sha256 and a name per line), so what follows in the step ends it.
func Printed(log []byte, commit string) ([]string, error) {
	lines := strings.Split(string(log), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(stampRE.ReplaceAllString(lines[i], ""), "\r")
	}
	header := "MANIFEST of the " + component + " at " + commit + ":"
	var (
		at    int
		found bool
	)
	for i, l := range lines {
		if l == header {
			if found {
				return nil, errors.New("the CI log prints the decoy MANIFEST twice")
			}
			at, found = i, true
		}
	}
	if !found {
		return nil, fmt.Errorf("the CI log prints no decoy MANIFEST for %s", commit)
	}
	want := []string{"balistid-manifest 1", "component " + component, "commit " + commit}
	rest := lines[at+1:]
	if len(rest) < len(want) || !slices.Equal(rest[:len(want)], want) {
		return nil, errors.New("the CI log's decoy MANIFEST does not start with its head lines")
	}
	n := len(want)
	for n < len(rest) && fileRE.MatchString(rest[n]) {
		n++
	}
	if n == len(want) {
		return nil, errors.New("the CI log's decoy MANIFEST lists no file")
	}
	return rest[:n], nil
}
