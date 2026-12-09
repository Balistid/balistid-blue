// Command balistid-fetch-sign downloads the decoy bundle of a push CI run on main, checks its MANIFEST against the
// one that run printed, signs it with the maintainer's FIDO2 key and verifies it as the installer will (ADR 0100).
// The maintainer runs it as themself, from its root-owned install in /usr/local/lib/balistid; it refuses root.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Balistid/balistid-blue/internal/fetchsign"
	"github.com/Balistid/balistid-blue/internal/install"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "STOP:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if os.Geteuid() == 0 {
		return errors.New("run it as the maintainer, not as root")
	}
	if len(args) != 3 {
		return errors.New("usage: balistid-fetch-sign <run id> <go-release job id> <commit (40 hex)>")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("home: %w", err)
	}
	c := fetchsign.Config{
		Repo: "Balistid/balistid-blue", GH: "/usr/bin/gh", SSHKeygen: "/usr/bin/ssh-keygen", Home: home,
		Key: filepath.Join(home, ".ssh", "balistid_install_sk"), Run: execRun, TokenEnv: tokenEnv(os.Environ()),
		Verify: verify, Out: os.Stdout, Err: os.Stderr,
	}
	return c.FetchSign(context.Background(), args[0], args[1], args[2]) //nolint:wrapcheck // its errors name the step
}

// tokenEnv is what `gh auth token` needs to read the stored token, from the user's config or the keyring; it only
// prints the token, so nothing it reads can redirect a request.
func tokenEnv(env []string) []string {
	out := []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	for _, e := range env {
		for _, k := range []string{"HOME=", "XDG_CONFIG_HOME=", "GH_CONFIG_DIR=", "DBUS_SESSION_BUS_ADDRESS=", "XDG_RUNTIME_DIR="} {
			if strings.HasPrefix(e, k) {
				out = append(out, e)
			}
		}
	}
	return out
}

// verify is the installer's own check of the decoy bundle in dir against the installed allowed_signers.
func verify(ctx context.Context, dir string) (fetchsign.Verified, error) {
	r, err := install.Check(ctx, install.DefaultConfig(), "decoy", dir, "")
	if err != nil {
		return fetchsign.Verified{}, err //nolint:wrapcheck // the caller names the check
	}
	return fetchsign.Verified{Component: r.Manifest.Component, Commit: r.Manifest.Commit, Signer: r.Signer.Fingerprint()}, nil
}

// execRun runs a tool by its absolute path with a fixed argv and exactly env, never through a shell.
func execRun(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // absolute paths from run, argv from checked input
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, stdin, stdout, stderr
	return cmd.Run() //nolint:wrapcheck // the caller names the tool
}
