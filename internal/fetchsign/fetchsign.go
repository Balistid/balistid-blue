// Package fetchsign downloads a component's bundle from a push CI run on main, checks its MANIFEST against the one
// that run printed, and signs it with the maintainer's FIDO2 key (ADR 0053, 0058, 0101). The maintainer runs it as
// themself; it ships in the signed bundle and is installed root-owned, so no agent can change what it compares.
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
)

// Run executes name with args, stdin and env; stdout and stderr go where the caller says.
type Run func(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error

// Config is what a fetch and sign needs: the tools by absolute path, the home the bundle lands in, the signing key,
// the root-owned allowed signers, and where to print.
type Config struct {
	Repo, GH, SSHKeygen, Home, Key, Signers string
	Run                                     Run
	Env                                     []string
	Out, Err                                io.Writer
}

const (
	component = "decoy"
	artifact  = "balistid-decoy-bundle"
	job       = "go-release"
	namespace = "install@balistid.dev"
	identity  = "maintainer@balistid.dev"
)

var (
	commitRE = regexp.MustCompile(`\A[0-9a-f]{40}\z`)
	idRE     = regexp.MustCompile(`\A[1-9][0-9]{0,19}\z`)
	stampRE  = regexp.MustCompile(`^.*?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z `)
	fileRE   = regexp.MustCompile(`\A[0-9a-f]{64}  [A-Za-z0-9._-]+\z`)
)

// FetchSign is the whole step. It changes nothing before the run, the job and the printed MANIFEST check out, and
// signs only a downloaded MANIFEST equal to the printed one.
func (c Config) FetchSign(ctx context.Context, runID, jobID, commit string) error {
	if !idRE.MatchString(runID) || !idRE.MatchString(jobID) || !commitRE.MatchString(commit) {
		return errors.New("usage: balistid-fetch-sign <run id> <go-release job id> <commit (40 hex)>")
	}
	dest := filepath.Join(c.Home, "balistid-decoy-"+commit[:7])
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s already exists; nothing downloaded", dest)
	}
	run, err := c.output(ctx, c.GH, "run", "view", runID, "-R", c.Repo, "--json", "headSha,headBranch,event,conclusion",
		"--jq", `"\(.headSha) \(.headBranch) \(.event) \(.conclusion)"`)
	if err != nil {
		return err
	}
	if got := strings.Fields(run); !slices.Equal(got, []string{commit, "main", "push", "success"}) {
		return fmt.Errorf("run %s is %q, not a green push to main at %s", runID, strings.TrimSpace(run), commit)
	}
	j, err := c.output(ctx, c.GH, "api", "repos/"+c.Repo+"/actions/jobs/"+jobID, "--jq", `"\(.run_id) \(.name) \(.conclusion)"`)
	if err != nil {
		return err
	}
	if got := strings.Fields(j); !slices.Equal(got, []string{runID, job, "success"}) {
		return fmt.Errorf("job %s is %q, not run %s's green %s", jobID, strings.TrimSpace(j), runID, job)
	}
	log, err := c.output(ctx, c.GH, "run", "view", runID, "-R", c.Repo, "--job", jobID, "--log")
	if err != nil {
		return err
	}
	printed, err := Printed([]byte(log), commit)
	if err != nil {
		return err
	}
	if _, err := c.output(ctx, c.GH, "run", "download", runID, "-R", c.Repo, "-n", artifact, "-D", dest); err != nil {
		return err
	}
	manifest := filepath.Join(dest, "MANIFEST")
	got, err := os.ReadFile(manifest) //nolint:gosec // the bundle this call downloaded
	if err != nil {
		return fmt.Errorf("read the downloaded MANIFEST: %w", err)
	}
	if !slices.Equal(strings.Split(strings.TrimSuffix(string(got), "\n"), "\n"), printed) {
		return fmt.Errorf("%s differs from the one run %s printed; not signed. Printed:\n%s", manifest, runID,
			strings.Join(printed, "\n"))
	}
	fmt.Fprintln(c.Out, "SHODA: MANIFEST is the one CI printed for", commit) //nolint:errcheck // the terminal
	fmt.Fprintln(c.Out, "touch the key (and its PIN) to sign")               //nolint:errcheck // the terminal
	env := slices.DeleteFunc(slices.Clone(c.Env), func(e string) bool { return strings.HasPrefix(e, "SSH_AUTH_SOCK=") })
	// The compared bytes are signed from stdin, never the file again: an agent of the same user could swap it after
	// the comparison. ssh-keygen asks for the token's PIN on the terminal and prints the signature.
	var sig bytes.Buffer
	if err := c.Run(ctx, env, bytes.NewReader(got), &sig, c.Err, c.SSHKeygen, "-Y", "sign", "-f", c.Key, "-n", namespace); err != nil {
		return fmt.Errorf("ssh-keygen sign: %w", err)
	}
	if err := writeNew(manifest+".sig", sig.Bytes()); err != nil {
		return err
	}
	var out bytes.Buffer
	if err := c.Run(ctx, env, bytes.NewReader(got), &out, c.Err, c.SSHKeygen, "-Y", "verify", "-f", c.Signers, "-I", identity,
		"-n", namespace, "-s", manifest+".sig"); err != nil {
		return fmt.Errorf("ssh-keygen verify against %s: %w", c.Signers, err)
	}
	fmt.Fprint(c.Out, out.String()) //nolint:errcheck // the terminal
	return nil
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

// output runs a tool and returns its stdout; its stderr comes back in the error.
func (c Config) output(ctx context.Context, name string, args ...string) (string, error) {
	var out, errb bytes.Buffer
	if err := c.Run(ctx, c.Env, nil, &out, &errb, name, args...); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", filepath.Base(name), args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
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
