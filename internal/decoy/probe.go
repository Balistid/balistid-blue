package decoy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
)

const maxTestRead = 4 << 10

// nonceGrammar is the daily test's number: 16 bytes from crypto/rand in lower-case hex.
var nonceGrammar = regexp.MustCompile(`^[0-9a-f]{32}$`)

// RunProbe runs the daily test's child: bin, an absolute path, with the fixed argv [bin probe nonce] and an empty
// environment, so its process title carries nonce into the test decoy's record.
func RunProbe(ctx context.Context, bin, nonce string) error {
	if !filepath.IsAbs(bin) || !nonceGrammar.MatchString(nonce) {
		return errors.New("decoy: probe: wants an absolute binary and a nonce")
	}
	cmd := exec.CommandContext(ctx, bin, "probe", nonce) //nolint:gosec // G204: the service's own absolute path, fixed argv
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("decoy: probe: %w", bare(err))
	}
	return nil
}

// Probe is the child's side: it reads the test decoy named in the state at statePath, of owner, then tries to open
// each decoy.
func Probe(ctx context.Context, statePath string, owner Owner, nonce string) error {
	if !nonceGrammar.MatchString(nonce) {
		return errors.New("decoy: probe: the nonce is not 32 lower-case hex digits")
	}
	st, err := LoadState(statePath, owner)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("decoy: probe: %w", err)
	}
	f, err := os.OpenFile(st.TestPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("decoy: probe: %w", bare(err))
	}
	defer f.Close() //nolint:errcheck // read-only
	if _, err := io.Copy(io.Discard, io.LimitReader(f, maxTestRead)); err != nil {
		return fmt.Errorf("decoy: probe: %w", bare(err))
	}
	// Each attempt's record proves that decoy's rule is loaded; the open itself is expected to fail, as the decoys
	// are the user's 0600, and one that does not reads nothing.
	for _, d := range st.Decoys {
		if g, err := os.OpenFile(d.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err == nil {
			_ = g.Close() // read-only, nothing read
		}
	}
	return nil
}
