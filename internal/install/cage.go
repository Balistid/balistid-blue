package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/wholefile"
)

const (
	// cageScript is where the cage's root script goes: the path its sudoers line names (ADR 0105).
	cageScript = "usr/local/bin/cage"
	// cageRecord lists, one sha256 a line, every cage script this installer wrote: only such a file is the
	// component's to replace or remove. A line is added before the script is written, so a stop between keeps it.
	cageRecord = "usr/local/lib/balistid/cage-installed"
	// cageState is the script's own state, made by cage setup: a remove runs cage remove only where it exists.
	cageState = "var/lib/balistid-cage"
	// cageMax is the largest script the install writes and the ownership check reads.
	cageMax = 1 << 20
)

// cageTable is the cage component (ADR 0105): its root script, the signers and the installer. The account, its
// sudoers line, polkit rule and deny lines are the script's own (cage setup, cage remove), never the installer's.
var cageTable = []target{
	{"cage", cageScript, 0o755},
	{signersName, path.Join(signersDir, signersName), 0o644},
	{"balistid-install", "usr/local/lib/balistid/balistid-install", 0o755},
}

var cageComponent = component{name: "cage", table: cageTable,
	trusted: []string{"usr/local/bin", "usr/local/lib", "etc"},
	created: []string{"usr/local/lib/balistid", signersDir}}

// Cage installs the cage component from dir (ADR 0105): the script, never run here, the signers and the installer.
// Every check, the signature first, runs before the first write; a refusal changes nothing. A script already at its
// path is replaced only when this installer wrote it, as the record says. Every outcome is logged.
func Cage(ctx context.Context, cfg Config, dir, fingerprint string) error {
	d := Decision{Outcome: "installed", Component: "cage", Version: buildinfo.Version}
	writing := false
	err := installCage(ctx, cfg, dir, fingerprint, &d, &writing)
	switch {
	case err != nil && writing:
		d.Outcome, d.Reason = "stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "refused", err.Error()
	}
	cfg.Log(ctx, d)
	return err
}

func installCage(ctx context.Context, cfg Config, dir, fingerprint string, d *Decision, writing *bool) error {
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every write is synced by WriteIn
	c := cageComponent
	r, err := c.released(ctx, cfg, host, dir, fingerprint, d)
	if err != nil {
		return err
	}
	absent, err := preflight(cfg, host, c, r)
	if err != nil {
		return err
	}
	if len(r.Files["cage"]) > cageMax {
		return fmt.Errorf("the release's cage is %d bytes, over %d", len(r.Files["cage"]), cageMax)
	}
	// cage setup runs only from a /usr/local/bin that is root's 0755 (deploy/cage/cage, setup).
	switch fi, err := host.Lstat("usr/local/bin"); {
	case err != nil:
		return fmt.Errorf("/usr/local/bin: %w", err)
	case fi.Mode() != fs.ModeDir|0o755:
		return fmt.Errorf("/usr/local/bin is %v, not the 0755 directory cage setup needs", fi.Mode())
	}
	written, err := cageWritten(cfg, host)
	if err != nil {
		return err
	}
	// The record keeps the script that is there and the one coming: a stop between the two writes leaves either
	// known, and the record never grows past two lines.
	var keep []string
	if !absent[cageScript] {
		own, err := cageOwn(cfg, host, written)
		if err != nil {
			return err
		}
		keep = append(keep, own)
	}
	sum := sha256.Sum256(r.Files["cage"])
	if line := hex.EncodeToString(sum[:]); !slices.Contains(keep, line) {
		keep = append(keep, line)
	}
	*writing = true
	if err := c.createDirs(host, absent); err != nil {
		return err
	}
	if !slices.Equal(keep, written) {
		if err := wholefile.WriteIn(host, cageRecord, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
			return fmt.Errorf("step write /%s: %w", cageRecord, err)
		}
	}
	if err := cageWriteFiles(c, host, r, absent); err != nil {
		return err
	}
	return c.writeInstaller(host, r)
}

// cageWriteFiles writes the script and the signers; a test stops it there to see the record already names the script.
var cageWriteFiles = func(c component, host *os.Root, r Release, absent map[string]bool) error {
	return c.writeFiles(host, r, absent, false)
}

// cageWritten reads cageRecord, root's 0644, each line a sha256 in hex; none when it is absent.
func cageWritten(cfg Config, host *os.Root) ([]string, error) {
	switch ok, err := present(host, cageRecord); {
	case err != nil:
		return nil, err
	case !ok:
		return nil, nil
	}
	b, err := rootFile(cfg, host, cageRecord, 0o644, maxConfBytes)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for _, l := range lines {
		if len(l) != 64 || strings.Trim(l, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("/%s: %q is no sha256 this installer writes", cageRecord, l)
		}
	}
	return lines, nil
}

// cageOwn is the sha256 of the script at cageScript and refuses unless it is one this installer wrote: root's 0755,
// its sha256 in the record. So a script of the host's own is never replaced, run or removed.
func cageOwn(cfg Config, host *os.Root, written []string) (string, error) {
	b, err := rootFile(cfg, host, cageScript, 0o755, cageMax)
	if err != nil {
		return "", fmt.Errorf("/%s: %w: move it away first", cageScript, err)
	}
	sum := sha256.Sum256(b)
	own := hex.EncodeToString(sum[:])
	if !slices.Contains(written, own) {
		return "", fmt.Errorf("/%s is there and no cage install wrote it: move it away first", cageScript)
	}
	return own, nil
}

// CageRemoval is what remove cage did or would do, a line each.
type CageRemoval struct {
	Lines   []string
	Nothing bool // no script, no record and no cage state: nothing of the component is installed
}

// RemoveCage takes the cage component back (ADR 0105): cage remove --yes where cage setup ran, which takes the
// account, its home and every rule setup wrote, then the script only if it is one this installer wrote, then the
// record. Without yes it says what it would do and changes nothing. The installer and the signers stay: other
// components use them. Every outcome is logged.
func RemoveCage(ctx context.Context, cfg Config, yes bool) (CageRemoval, error) {
	d := Decision{Outcome: "remove planned", Component: "cage", Version: buildinfo.Version}
	changing := false
	r, err := removeCage(ctx, cfg, yes, &changing)
	switch { // the decoy remove's words (RemoveDecoy)
	case err != nil && changing:
		d.Outcome, d.Reason = "remove stopped", err.Error()
	case err != nil:
		d.Outcome, d.Reason = "remove refused", err.Error()
	case r.Nothing:
		d.Outcome = "nothing to remove"
	case yes:
		d.Outcome = "removed"
	}
	cfg.Log(ctx, d)
	return r, err
}

func removeCage(ctx context.Context, cfg Config, yes bool, changing *bool) (CageRemoval, error) {
	var r CageRemoval
	host, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return r, fmt.Errorf("open the root: %w", err)
	}
	defer host.Close() //nolint:errcheck // every removal is synced by its directory
	written, err := cageWritten(cfg, host)
	if err != nil {
		return r, err
	}
	script, err := present(host, cageScript)
	if err != nil {
		return r, err
	}
	if script {
		if _, err := cageOwn(cfg, host, written); err != nil {
			return r, err
		}
	}
	state, err := present(host, cageState)
	if err != nil {
		return r, err
	}
	if state && !script {
		return r, fmt.Errorf("/%s is there without /%s: install the cage again, then remove it", cageState, cageScript)
	}
	if state {
		r.Lines = append(r.Lines, "run cage remove --yes: the cage's account, its home with every clone, its sudoers "+
			"line, polkit rule and its lines in cron.deny and at.deny")
	}
	if script {
		r.Lines = append(r.Lines, "remove /"+cageScript)
	}
	if written != nil {
		r.Lines = append(r.Lines, "remove /"+cageRecord)
	}
	if len(r.Lines) == 0 {
		r.Nothing = true
		r.Lines = append(r.Lines, "no cage is installed: nothing to remove")
		return r, nil
	}
	if !yes {
		return r, nil
	}
	*changing = true
	if state {
		if err := runAll(ctx, cfg, []string{"/" + cageScript, "remove", "--yes"}); err != nil {
			return r, err
		}
	}
	for _, f := range []string{cageScript, cageRecord} {
		if err := host.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return r, fmt.Errorf("step remove /%s: %w", f, err)
		}
		if err := syncDir(host, path.Dir(f)); err != nil {
			return r, fmt.Errorf("step remove /%s: %w", f, err)
		}
	}
	return r, nil
}

// syncDir makes a removal in dir durable before the remove reports it.
func syncDir(host *os.Root, dir string) error {
	d, err := host.Open(dir)
	if err != nil {
		return fmt.Errorf("open /%s: %w", dir, err)
	}
	return errors.Join(d.Sync(), d.Close())
}
