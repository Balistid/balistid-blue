// Command balistid-fetch-sign downloads the decoy bundle of a push CI run on main, checks its MANIFEST against the
// one that run printed and signs it with the maintainer's FIDO2 key (ADR 0100). The maintainer runs it as themself,
// from its root-owned install in /usr/local/lib/balistid; it refuses root.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/Balistid/balistid-blue/internal/fetchsign"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "STOP:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if os.Geteuid() == 0 {
		return fmt.Errorf("run it as the maintainer, not as root")
	}
	if len(args) != 3 {
		return fmt.Errorf("usage: balistid-fetch-sign <run id> <go-release job id> <commit (40 hex)>")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("home: %w", err)
	}
	c := fetchsign.Config{
		Repo: "Balistid/balistid-blue", GH: "/usr/bin/gh", SSHKeygen: "/usr/bin/ssh-keygen", Home: home,
		Key: filepath.Join(home, ".ssh", "balistid_install_sk"), Signers: "/etc/balistid/allowed_signers",
		Run: execRun, Env: os.Environ(), Out: os.Stdout, Err: os.Stderr,
	}
	return c.FetchSign(context.Background(), args[0], args[1], args[2]) //nolint:wrapcheck // its errors name the step
}

// execRun runs a tool by its absolute path with a fixed argv, never through a shell.
func execRun(ctx context.Context, env []string, stdin io.Reader, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // absolute paths from run, argv from checked input
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, stdin, stdout, stderr
	return cmd.Run() //nolint:wrapcheck // the caller names the tool
}
