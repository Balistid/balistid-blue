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
	"strconv"
	"strings"
	"syscall"
)

const (
	maxTestRead = 4 << 10
	maxReport   = 64
)

var (
	// nonceGrammar is the daily test's number: 16 bytes from crypto/rand in lower-case hex.
	nonceGrammar = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// reportGrammar is the child's one line: "probed", then the number of each decoy it could open.
	reportGrammar = regexp.MustCompile(`^probed((?: [1-5])*)\n$`)
)

// RunProbe runs the daily test's child: bin, an absolute path, with the fixed argv [bin probe nonce] and an empty
// environment, so its process title carries nonce into the test decoy's record. It returns the numbers of the decoys
// the child could open; a child without its report line failed.
func RunProbe(ctx context.Context, bin, nonce string) ([]int, error) {
	if !filepath.IsAbs(bin) || !nonceGrammar.MatchString(nonce) {
		return nil, errors.New("decoy: probe: wants an absolute binary and a nonce")
	}
	cmd := exec.CommandContext(ctx, bin, "probe", nonce) //nolint:gosec // G204: the service's own absolute path, fixed argv
	cmd.Env = []string{}
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("decoy: probe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("decoy: probe: %w", bare(err))
	}
	report, rerr := io.ReadAll(io.LimitReader(out, maxReport+1))
	if err := errors.Join(rerr, cmd.Wait()); err != nil {
		return nil, fmt.Errorf("decoy: probe: %w", bare(err))
	}
	m := reportGrammar.FindSubmatch(report)
	if m == nil {
		return nil, errors.New("decoy: probe: no report line")
	}
	var readable []int
	for _, f := range strings.Fields(string(m[1])) {
		n, _ := strconv.Atoi(f) // one digit, by the grammar
		readable = append(readable, n)
	}
	return readable, nil
}

// Probe is the child's side: it reads the test decoy named in the state at statePath, of owner, then tries to open
// each decoy and writes its report line to out: the numbers of those whose open was not refused.
func Probe(ctx context.Context, statePath string, owner Owner, nonce string, out io.Writer) error {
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
	// Each attempt's record proves that decoy's rule is loaded. The decoys are the user's 0600, so the open must fail
	// with EACCES; one that opens reads nothing and is reported. Another error is the parent's check of the file.
	report := "probed"
	for _, d := range st.Decoys {
		g, err := os.OpenFile(d.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = g.Close() // read-only, nothing read
			report += " " + strconv.Itoa(d.Number)
		}
	}
	if _, err := io.WriteString(out, report+"\n"); err != nil {
		return fmt.Errorf("decoy: probe: %w", err)
	}
	return nil
}
