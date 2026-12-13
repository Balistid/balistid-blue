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

	"golang.org/x/sys/unix"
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
	for _, t := range st.Persist {
		probePersist(t, nonce)
	}
	if _, err := io.WriteString(out, report+"\n"); err != nil {
		return fmt.Errorf("decoy: probe: %w", err)
	}
	return nil
}

// probePersist makes the failed attempt whose record proves t's rule attached (ADR 0097): a write-open of a file, a
// new file in a tree, a read of a key. The user's files refuse the service, so each fails with EACCES; a path that
// does not exist is skipped, as no attempt on it is recorded. One that succeeds leaves no proof, so the test fails; a
// file it made is its own and goes. A tree is first opened by O_PATH, which needs no read, and its device and inode
// compared with the state's: a tree swapped in after the service's own check proves nothing. It reports whether it
// made an attempt.
func probePersist(t PersistTarget, nonce string) bool {
	if _, err := os.Lstat(t.Path); err != nil {
		return false
	}
	const flags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	switch t.Kind {
	case "path":
		if f, err := os.OpenFile(t.Path, os.O_WRONLY|os.O_APPEND|flags, 0); err == nil {
			_ = f.Close() // nothing written
		}
	case "dir":
		if !installedTree(t) {
			return false
		}
		name := PersistProbeName(t.Path, nonce)
		if f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|flags, 0o600); err == nil { //nolint:gosec // G304: the installer's target
			_ = f.Close()
			_ = os.Remove(name)
		}
	case "open":
		if f, err := os.OpenFile(t.Path, os.O_RDONLY|flags, 0); err == nil {
			_ = f.Close() // nothing read
		}
	}
	return true
}

// installedTree reports whether the tree at t's path is the one the state names, or the state names none.
func installedTree(t PersistTarget) bool {
	same, err := sameTree(t)
	return err == nil && (t.Ino == 0 || same)
}

// sameTree is whether the directory at t's path has t's identity. It opens the path for its identity only, without
// following a link or reading, so a link, file or FIFO put there neither passes nor blocks.
func sameTree(t PersistTarget) (bool, error) {
	fd, err := unix.Open(t.Path, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Errorf("decoy: open: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // O_PATH, nothing to flush
	fs, ino, err := TreeID(fd)
	if err != nil {
		return false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, fmt.Errorf("decoy: fstat: %w", err)
	}
	return t.SameTree(fs, st.Dev, ino), nil
}

// TreeID is the identity of the directory open at fd (ADR 0097): its file system's id from statfs and its inode. btrfs
// makes the id from its UUID and the subvolume, so it holds across boots where st_dev, an allocator's number, need not
// (Codex MED 5 on 5b20ceb); a file system that gives none, as FUSE, has 0, which no recorded identity holds.
func TreeID(fd int) (fs, ino uint64, err error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, fmt.Errorf("decoy: fstat: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, 0, errors.New("decoy: not a directory")
	}
	fs, err = FSID(fd)
	return fs, st.Ino, err
}

// FSID is the statfs id of the file system holding the file open at fd: on btrfs made from its UUID and the subvolume.
func FSID(fd int) (uint64, error) {
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		return 0, fmt.Errorf("decoy: fstatfs: %w", err)
	}
	return uint64(uint32(sf.Fsid.Val[0]))<<32 | uint64(uint32(sf.Fsid.Val[1])), nil //nolint:gosec // the id's bits
}

// PersistProbeName is the file the daily test tries to make in a watched tree: the nonce makes it the test's alone.
func PersistProbeName(dir, nonce string) string { return filepath.Join(dir, ".balistid-probe-"+nonce) }
