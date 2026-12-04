package rangevm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/rangejob"
	"github.com/Balistid/balistid-blue/internal/wholefile"
)

// Retention (R5): base images are about a GiB each; results are small.
const (
	keepImages   = 3
	keepResults  = 100
	maxManifest  = 8 << 20
	stampLayout  = "20060102T150405Z"
	resultSchema = 2
)

// sourceDateEpoch is the SourceDateEpoch of range/mkosi.conf, so the Laurel package, like the rest
// of the image, does not change with the build time.
const sourceDateEpoch = "1790899200"

// imageFiles are copied from the checked tree into the image: the guest units, and the floor-0 sensor
// and the collector exactly as balistid-install will place them on a host (ADR 0004, 0022), changed only
// by the range drop-in of the collector (ADR 0022, point 2).
// The CI gate checks these sources are code-owned (OWNED_PATHS, tools/ci/go_gate.py): change both.
var imageFiles = []struct {
	src, dst string
	mode     os.FileMode
}{
	{"range/balistid-range-guest.service", "usr/lib/systemd/system/balistid-range-guest.service", 0o644},
	{"range/balistid-range-store.service", "usr/lib/systemd/system/balistid-range-store.service", 0o644},
	{"range/balistid-range-rules.service", "usr/lib/systemd/system/balistid-range-rules.service", 0o644},
	{"range/audit-rules-range.conf", "usr/lib/systemd/system/audit-rules.service.d/range.conf", 0o644},
	{"range/balistid-collector-range.conf", "usr/lib/systemd/system/balistid-collector.service.d/range.conf", 0o644},
	{"range/balistid-job.conf", "usr/lib/sysusers.d/balistid-job.conf", 0o644},
	{"deploy/collector/balistid-collector.service", "usr/lib/systemd/system/balistid-collector.service", 0o644},
	{"deploy/collector/balistid-collector.socket", "usr/lib/systemd/system/balistid-collector.socket", 0o644},
	{"deploy/collector/sysusers.conf", "usr/lib/sysusers.d/balistid-collector.conf", 0o644},
	{"deploy/collector/tmpfiles.conf", "usr/lib/tmpfiles.d/balistid-collector.conf", 0o644},
	{"deploy/ledger/balistid-ledger.service", "usr/lib/systemd/system/balistid-ledger.service", 0o644},
	{"deploy/ledger/sysusers.conf", "usr/lib/sysusers.d/balistid-ledger.conf", 0o644},
	{"deploy/ledger/tmpfiles.conf", "usr/lib/tmpfiles.d/balistid-ledger.conf", 0o644},
	{"range/balistid-range-ledger-key.service", "usr/lib/systemd/system/balistid-range-ledger-key.service", 0o644},
	{"range/balistid-ledger-range.conf", "usr/lib/systemd/system/balistid-ledger.service.d/range.conf", 0o644},
	{"deploy/relay/balistid-relay.service", "usr/lib/systemd/system/balistid-relay.service", 0o644},
	{"deploy/relay/sysusers.conf", "usr/lib/sysusers.d/balistid-relay.conf", 0o644},
	{"deploy/auditstat/balistid-auditstat.service", "usr/lib/systemd/system/balistid-auditstat.service", 0o644},
	{"deploy/auditstat/sysusers.conf", "usr/lib/sysusers.d/balistid-auditstat.conf", 0o644},
	{"range/balistid-relay-range.conf", "usr/lib/systemd/system/balistid-relay.service.d/range.conf", 0o644},
	{"deploy/pi/balistid-pi.service", "usr/lib/systemd/system/balistid-pi.service", 0o644},
	{"deploy/pi/balistid-pi-failed.service", "usr/lib/systemd/system/balistid-pi-failed.service", 0o644},
	{"deploy/pi/sysusers.conf", "usr/lib/sysusers.d/balistid-pi.conf", 0o644},
	{"deploy/decoy/balistid-decoy.service", "usr/lib/systemd/system/balistid-decoy.service", 0o644},
	{"deploy/decoy/balistid-decoy-sleep.service", "usr/lib/systemd/system/balistid-decoy-sleep.service", 0o644},
	{"deploy/decoy/sysusers.conf", "usr/lib/sysusers.d/balistid-decoy.conf", 0o644},
	{"range/balistid-pi-range.conf", "usr/lib/systemd/system/balistid-pi.service.d/range.conf", 0o644},
	{"range/balistid-range-ntfy.service", "usr/lib/systemd/system/balistid-range-ntfy.service", 0o644},
	{"deploy/announce/balistid-announce.service", "usr/lib/systemd/system/balistid-announce.service", 0o644},
	{"deploy/announce/balistid-announce-suspend.service", "usr/lib/systemd/system/balistid-announce-suspend.service", 0o644},
	{"range/balistid-range-witness-key.service", "usr/lib/systemd/system/balistid-range-witness-key.service", 0o644},
	{"range/balistid-range-witness-agent.service", "usr/lib/systemd/system/balistid-range-witness-agent.service", 0o644},
	{"range/balistid-range-witness.service", "usr/lib/systemd/system/balistid-range-witness.service", 0o644},
	{"deploy/net/balistid-net.service", "usr/lib/systemd/system/balistid-net.service", 0o644},
	{"deploy/net/nftables.conf", "usr/local/lib/balistid/nftables.conf", 0o644},
	{"deploy/net/sysusers.conf", "usr/lib/sysusers.d/balistid-net.conf", 0o644},
	{"range/balistid-net-range.conf", "usr/lib/systemd/system/balistid-net.service.d/range.conf", 0o644},
	{"range/balistid-range-net-key.service", "usr/lib/systemd/system/balistid-range-net-key.service", 0o644},
	{"range/balistid-range-pi-net.service", "usr/lib/systemd/system/balistid-range-pi-net.service", 0o644},
	{"deploy/audit/balistid.rules", "etc/audit/rules.d/balistid.rules", 0o640},
	{"deploy/auditd/auditd.conf", "etc/audit/auditd.conf", 0o640},
	{"deploy/auditd/laurel-plugin.conf", "etc/audit/plugins.d/laurel.conf", 0o640},
	{"deploy/laurel/config.toml", "etc/laurel/config.toml", 0o644},
	{"deploy/sysctl/balistid.conf", "etc/sysctl.d/90-balistid.conf", 0o644},
}

// imageProgram is built from the export into the image, at the path its unit names. mod is the
// directory of its Go module in the export: the repository's own, or range/witness, which pins the
// witness the range runs (ADR 0026, point 5) outside the product's go.mod.
type imageProgram struct{ name, mod, pkg, dst string }

// guestPrograms are the repository's own programs in the image.
var guestPrograms = []imageProgram{
	{"guest program", ".", "./cmd/balistid-range-guest", "usr/lib/balistid-range/guest"},
	{"collector program", ".", "./cmd/balistid-collector", "usr/local/lib/balistid/balistid-collector"},
	{"ledger program", ".", "./cmd/balistid-ledger", "usr/local/lib/balistid/balistid-ledger"},
	{"relay program", ".", "./cmd/balistid-relay", "usr/local/lib/balistid/balistid-relay"},
	{"auditstat program", ".", "./cmd/balistid-auditstat", "usr/local/lib/balistid/balistid-auditstat"},
	{"Pi watcher program", ".", "./cmd/balistid-pi", "usr/local/lib/balistid/balistid-pi"},
	{"CLI program", ".", "./cmd/balistid", "usr/local/bin/balistid"},
}

// witnessPrograms are the pinned litewitness and its control tool, from range/witness.
var witnessPrograms = []imageProgram{
	{"witness program", "range/witness", "filippo.io/torchwood/cmd/litewitness", "usr/lib/balistid-range/litewitness"},
	{"witness control program", "range/witness", "filippo.io/torchwood/cmd/witnessctl", "usr/lib/balistid-range/witnessctl"},
}

// proxyEnv are the only variables makepkg and mkosi inherit besides their own paths: network
// settings, not build settings. go never gets them (newGoTool).
var proxyEnv = []string{"http_proxy", "https_proxy", "no_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}

// Result is what one run stores: the verdict and everything that identifies what ran.
type Result struct {
	SchemaVersion  int               `json:"schema_version"`
	ID             string            `json:"id"`
	RangeCommit    string            `json:"range_commit"`
	LauncherCommit string            `json:"launcher_commit"`
	Image          string            `json:"image"`
	ImageSHA256    string            `json:"image_sha256"`
	TargetKernel   string            `json:"target_kernel"`
	GuestKernel    string            `json:"guest_kernel"`
	Trial          string            `json:"trial,omitempty"`
	Label          string            `json:"label,omitempty"`
	Verdict        string            `json:"verdict"`
	Reason         string            `json:"reason"`
	Measures       map[string]uint64 `json:"measures,omitempty"`
	Manifest       json.RawMessage   `json:"manifest"`
}

// Build builds the image of the commit the launcher was built from, read from the object store of
// the repository at root, and stores it with its commit under cache/images. Building a commit runs
// its range/ and packaging/ on this host, so only build commits whose code you would run (T34). git
// never runs in root and nothing in its object store is trusted: the tools build from an export of
// the commit verified object by object (ADR 0010). Tool output goes to log.
func Build(ctx context.Context, root, cache string, log io.Writer) (image string, err error) {
	return buildCommit(ctx, root, cache, log, launcherCommit(), defaultBuild())
}

// moduleProxy is the only place the image build fetches Go modules from: the Go module mirror,
// without `direct`, so no version control tool runs for a module. Under -mod=readonly a module is
// used only if it matches the go.sum of the verified export; GOSUMDB stays sum.golang.org,
// GONOSUMDB, GOPRIVATE and GOINSECURE are never set, and a replace to a path, which go reads
// without go.sum, is refused before the build (refusePathReplace). So the proxy decides whether
// the build gets a module, never which bytes.
const moduleProxy = "https://proxy.golang.org"

// maxModuleCache bounds the disk the stage's module cache may take after the download (R5): go
// limits each module zip to 500 MiB but not their total. The collector's SQLite (modernc.org) is
// what the image needs today.
const maxModuleCache = 1 << 30

// buildConfig is what a build takes besides its inputs. Tests shorten the copy limit, serve
// modules from a local proxy or lower the module cache cap; Build and BuildCommit use defaultBuild.
type buildConfig struct {
	copyTimeout time.Duration
	proxy       string
	moduleCache int64              // bytes allocated on disk
	afterCap    func(stage string) // a test seam: runs after the cap, before go build
	afterTree   func(tree string)  // a test seam: runs once the tree mkosi copies into the image is complete
	programs    []imageProgram
}

func defaultBuild() buildConfig {
	return buildConfig{copyTimeout: fetchTimeout, proxy: moduleProxy, moduleCache: maxModuleCache,
		programs: slices.Concat(guestPrograms, witnessPrograms)}
}

// BuildCommit is Build for a commit named by the caller instead of the launcher's VCS stamp: the
// range runner, whose commit is set at build time (ADR 0011, point 2), builds its own image this
// way. root is laid out like a repository (root/.git/objects) and is read only as Build reads it.
// On a retention error the image is stored and its path returned with the error.
func BuildCommit(ctx context.Context, root, cache string, log io.Writer, commit string) (string, error) {
	if !buildinfo.IsCommitID(commit) {
		return "", errors.New("commit is not 40 lower-case hex digits")
	}
	return buildCommit(ctx, root, cache, log, commit, defaultBuild())
}

// buildCommit is Build for a given commit and configuration.
func buildCommit(ctx context.Context, root, cache string, log io.Writer, commit string, cfg buildConfig) (image string, err error) {
	held, err := Lock(cache)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, closeLock(held)) }()
	stage, err := os.MkdirTemp(cache, "stage-")
	if err != nil {
		return "", fmt.Errorf("staging directory: %w", err)
	}
	defer func() { err = errors.Join(err, removeDir(stage)) }()
	if err := prepareStage(stage); err != nil {
		return "", err
	}
	tool := newTool(ctx, stage, cfg.proxy, log)
	src := filepath.Join(stage, "src")
	if commit == "" {
		return "", errors.New("launcher is not a clean VCS build of a commit (go run, -buildvcs=false or uncommitted changes)")
	}
	// Reading root's object store and git's work on it are bounded in time; it takes well under a
	// second today.
	fetchCtx, cancel := context.WithTimeout(ctx, cfg.copyTimeout)
	defer cancel()
	if err := fetchAndExport(fetchCtx, newTool(fetchCtx, stage, cfg.proxy, log), root, stage, commit, defaultLimits()); err != nil {
		return "", err
	}

	// go build reads go.mod and go.sum from the export, never from root; the modules they name are
	// fetched from cfg.proxy into the stage's empty module cache and checked against that go.sum.
	goTool := newGoTool(ctx, stage, cfg.proxy, log)
	// Every module the image's programs need comes down in this step, one go list per Go module of
	// the export, so the cache is measured once, before go build. go list loads the packages as go
	// build does, under -mod=readonly: a module missing from that module's go.sum fails here. go mod
	// download would instead ask the checksum database.
	var mods []string
	for _, p := range cfg.programs {
		if !slices.Contains(mods, p.mod) {
			mods = append(mods, p.mod)
		}
	}
	for _, m := range mods {
		dir := filepath.Join(src, m)
		if err := requireExportModule(goTool, dir); err != nil {
			return "", err
		}
		if err := refusePathReplace(goTool, dir); err != nil {
			return "", err
		}
		list := []string{"list", "-deps"}
		for _, p := range cfg.programs {
			if p.mod == m {
				list = append(list, p.pkg)
			}
		}
		download := goTool(dir, "/usr/bin/go", list...)
		download.Stdout = io.Discard
		if err := download.Run(); err != nil {
			return "", fmt.Errorf("build guest program: download modules of %s: %w", m, err)
		}
	}
	if err := capModuleCache(moduleCache(stage), cfg.moduleCache); err != nil {
		return "", err
	}
	tree, pkgs := filepath.Join(stage, "tree"), filepath.Join(stage, "pkg")
	if cfg.afterCap != nil {
		cfg.afterCap(stage)
	}
	for _, p := range cfg.programs {
		goBuild := goTool(filepath.Join(src, p.mod), "/usr/bin/go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(tree, p.dst), p.pkg)
		goBuild.Env = append(goBuild.Env, "GOPROXY=off") // the last value wins: nothing past the cap is fetched
		if err := goBuild.Run(); err != nil {
			return "", fmt.Errorf("build %s: %w", p.name, err)
		}
	}
	for _, f := range imageFiles {
		if err := copyInto(filepath.Join(src, f.src), filepath.Join(tree, f.dst), f.mode); err != nil {
			return "", err
		}
	}
	if err := openTree(tree, cfg.programs); err != nil {
		return "", err
	}
	if cfg.afterTree != nil {
		cfg.afterTree(tree)
	}
	makepkg := tool(filepath.Join(src, "packaging", "laurel"), "/usr/bin/makepkg", "--noconfirm", "--nodeps")
	makepkg.Env = append(makepkg.Env, "PKGDEST="+pkgs, "SOURCE_DATE_EPOCH="+sourceDateEpoch, "SRCDEST="+filepath.Join(stage, "src-pkg"),
		"BUILDDIR="+filepath.Join(stage, "build"), "LOGDEST="+filepath.Join(stage, "log"))
	if err := makepkg.Run(); err != nil {
		return "", fmt.Errorf("makepkg laurel: %w", err)
	}

	built, err := buildImage(ctx, cache, stage, mkosiPauses, log, func(try, built string) error {
		mkosi := mkosiCommand(tool, stage, try, built)
		// mkosi inherits the lock, so it stays held while mkosi runs even if this process is killed
		// and the next invocation never sweeps a build directory mkosi still writes.
		mkosi.ExtraFiles = []*os.File{held}
		return mkosi.Run()
	})
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeDir(built))
		}
	}()
	if err := wholefile.Write(filepath.Join(built, "commit"), []byte(commit+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("image commit: %w", err)
	}
	sum, err := fileSHA256(ctx, filepath.Join(built, "image.raw"))
	if err != nil {
		return "", err
	}
	images := filepath.Join(cache, "images")
	if err := os.MkdirAll(images, 0o700); err != nil {
		return "", fmt.Errorf("image directory: %w", err)
	}
	dest := filepath.Join(images, time.Now().UTC().Format(stampLayout)+"-"+sum[:16])
	if err := os.Rename(built, dest); err != nil {
		return "", fmt.Errorf("store image: %w", err)
	}
	return filepath.Join(dest, "image.raw"), prune(images, keepImages)
}

// mkosiPauses come after each failed mkosi try but the last: their count+1 bounds the tries.
var mkosiPauses = []time.Duration{30 * time.Second, time.Minute}

// buildImage runs mkosi (run, with a try's directory and its output directory) until it succeeds, at most
// len(pauses)+1 times, pausing pauses[i] after failed try i+1, and returns the output directory of the try that
// built the image. archive.archlinux.org, where mkosi downloads the snapshot's packages, often stalls or times
// out. Each try gets a fresh output directory below cache and a fresh workspace and package cache in its own
// directory of the stage, and a failed try's are removed before the next starts, or the build ends: no try reads
// what another downloaded (ADR 0010). Only mkosi is tried again, never the export, the Go or Laurel build, a boot
// or a trial; log names each failure.
func buildImage(ctx context.Context, cache, stage string, pauses []time.Duration, log io.Writer, run func(try, built string) error) (string, error) {
	for n := 1; ; n++ {
		try := filepath.Join(stage, "mkosi-"+strconv.Itoa(n))
		if err := errors.Join(os.Mkdir(try, 0o700), os.Mkdir(filepath.Join(try, "workspace"), 0o700),
			os.Mkdir(filepath.Join(try, "pkgcache"), 0o700)); err != nil {
			return "", fmt.Errorf("mkosi directories: %w", err)
		}
		built, err := os.MkdirTemp(cache, "build-")
		if err != nil {
			return "", fmt.Errorf("build directory: %w", err)
		}
		runErr := run(try, built)
		if runErr == nil {
			return built, nil
		}
		err = fmt.Errorf("mkosi: %w", runErr)
		if rmErr := errors.Join(removeDir(built), removeDir(try)); rmErr != nil || n > len(pauses) || ctx.Err() != nil {
			return "", errors.Join(err, rmErr, ctx.Err())
		}
		_, _ = fmt.Fprintf(log, "balistid-range: mkosi try %d of %d failed, again in %s: %v\n", n, len(pauses)+1, pauses[n-1], err)
		t := time.NewTimer(pauses[n-1])
		select {
		case <-ctx.Done():
			t.Stop()
			return "", errors.Join(err, ctx.Err())
		case <-t.C:
		}
	}
}

// maxGoModJSON caps what `go mod edit -json` may print for the export's go.mod.
const maxGoModJSON = 1 << 20

// capModuleCache fails when the files and directories below dir take more than limit bytes on
// disk (st_blocks, so a sparse file counts as what it holds). Only directories and regular files
// pass: a link, which go would write through unmeasured, or a special file is refused. A hard link
// counts once per name, which can only overstate. A guest that needs no module leaves no cache.
func capModuleCache(dir string, limit int64) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("module cache: %w", err)
	case !fi.IsDir():
		return fmt.Errorf("module cache %s is not a directory", dir)
	}
	var total int64
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if t := d.Type(); t != 0 && !t.IsDir() { // a link go could write through, or a special file
			return fmt.Errorf("%s is not a file or directory", path)
		}
		info, err := d.Info()
		if err != nil {
			return err //nolint:wrapcheck // wrapped once below
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: no file status", path)
		}
		if total += st.Blocks * 512; total > limit {
			return fmt.Errorf("modules take more than %d bytes on disk", limit)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("module cache: %w", err)
	}
	return nil
}

// requireExportModule fails unless go in src uses src/go.mod. An export without one would make go
// look for a go.mod above the stage, in directories an agent at the same uid can write, and build
// the guest from host files.
func requireExportModule(goTool toolFunc, src string) error {
	var out bytes.Buffer
	cmd := goTool(src, "/usr/bin/go", "env", "GOMOD")
	cmd.Stdout = &cappedWriter{w: &out, left: maxGoModJSON}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	// go names the module file under the real path of its working directory (goEnv sets no PWD),
	// and the cache may be reached through a symbolic link, so the export's file is compared by its
	// real path too. A missing go.mod in the export fails here.
	got := strings.TrimSuffix(out.String(), "\n")
	want, err := filepath.EvalSymlinks(filepath.Join(src, "go.mod"))
	if err != nil {
		return fmt.Errorf("read go.mod: go in the export uses the module file %q, not the export's own: %w", got, err)
	}
	if got != want {
		return fmt.Errorf("read go.mod: go in the export uses the module file %q, not the export's own", got)
	}
	return nil
}

// refusePathReplace fails when the go.mod in src replaces a module with a directory (a replacement
// without a version): go builds that module from the file system, inside the export or anywhere on
// the host, and checks no go.sum line for it (ADR 0022 point 4). A replacement by a module version
// still comes from the proxy and must match go.sum, so it stays allowed.
func refusePathReplace(tool toolFunc, src string) error {
	var out bytes.Buffer
	cmd := tool(src, "/usr/bin/go", "mod", "edit", "-json")
	cmd.Stdout = &cappedWriter{w: &out, left: maxGoModJSON}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	var mod struct {
		Replace []struct {
			Old, New struct{ Path, Version string }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &mod); err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}
	for _, r := range mod.Replace {
		if r.New.Version == "" {
			return fmt.Errorf("go.mod replaces %s with the path %s, whose source go.sum does not check: a replace to a path is refused", r.Old.Path, r.New.Path)
		}
	}
	return nil
}

// stageDirs are created in every build's stage before any tool runs.
var stageDirs = []string{"home", "src", "src-pkg", "build", "log", "pkg", "tmp"}

// prepareStage creates stageDirs in stage and turns the go command's telemetry off in the stage's
// HOME. Left at its default, go starts a detached sidecar that outlives the build and writes below
// HOME while the stage is being removed.
func prepareStage(stage string) error {
	for _, d := range stageDirs {
		if err := os.Mkdir(filepath.Join(stage, d), 0o700); err != nil {
			return fmt.Errorf("staging directory: %w", err)
		}
	}
	telemetry := filepath.Join(stage, "home", ".config", "go", "telemetry")
	if err := os.MkdirAll(telemetry, 0o700); err != nil {
		return fmt.Errorf("staging directory: %w", err)
	}
	if err := os.WriteFile(filepath.Join(telemetry, "mode"), []byte("off\n"), 0o600); err != nil {
		return fmt.Errorf("staging directory: %w", err)
	}
	return nil
}

// mkosiCommand builds the image from the export in stage into built, with its workspace and package
// cache in try, the build try's own directory in the stage (buildImage). mkosi's defaults are
// /var/tmp for the workspace (shared on the host for the maintainer, T34) and, at a system uid,
// /var/cache for packages (read-only under the runner's ProtectSystem=strict).
func mkosiCommand(tool toolFunc, stage, try, built string) *exec.Cmd {
	src := filepath.Join(stage, "src")
	cmd := tool(src, "/usr/bin/mkosi", "--directory="+filepath.Join(src, "range"), "--extra-tree="+filepath.Join(stage, "tree"),
		"--package-directory="+filepath.Join(stage, "pkg"), "--output-directory="+built,
		"--workspace-directory="+filepath.Join(try, "workspace"),
		"--package-cache-directory="+filepath.Join(try, "pkgcache"), "build")
	// One uid mapped: no foreign or delegated uid ranges, and ForeignUIDRange=yes fails the build
	// instead of leaving output that the sweep and prune could never remove.
	cmd.Env = append(cmd.Env, "MKOSI_FORCE_USERNS_FALLBACK=1")
	return cmd
}

// limits bound an export (R5). Only the built commit's own objects are copied, no history; today
// that is about 110 KiB.
type limits struct {
	pack, listing, blob, export, store int64
	entries, objects, pathLen, depth   int
}

// fetchTimeout bounds copying and exporting the commit (§7).
const fetchTimeout = 2 * time.Minute

func defaultLimits() limits {
	return limits{pack: 64 << 20, listing: 8 << 20, blob: 32 << 20, export: 256 << 20, store: 1 << 30, entries: 20000, objects: 200000, pathLen: 512, depth: 32}
}

// fetchAndExport copies commit from the repository at root into a fresh repository in the stage
// and exports its files to stage/src. root's objects are never read as content: a loose object
// there can carry other bytes than its name says, and git serves them unchecked. They travel as a
// pack, index-pack names every object by its recomputed hash, and the export then reads only from
// the stage repository, where a forged object is simply missing.
func fetchAndExport(ctx context.Context, tool toolFunc, root, stage, commit string, lim limits) error {
	// commit reaches git argv; a name that is not 40 hex digits could be read as an option.
	if !buildinfo.IsCommitID(commit) {
		return fmt.Errorf("commit %q is not a full object name", commit)
	}
	// git never runs in root, nor reads a file there: its configuration, attributes, refs, work tree
	// and object store (alternates, commit-graph) are the agent's to write. The object files alone
	// are copied into a repository of ours, and their content stays untrusted until index-pack has
	// named it; git's messages about them reach the error only as printable text (printableTail).
	reader, gitDir := filepath.Join(stage, "reader"), filepath.Join(stage, "git")
	for _, dir := range []string{reader, gitDir} {
		if err := tool(stage, "/usr/bin/git", "init", "--quiet", "--bare", "--template=", dir).Run(); err != nil {
			return fmt.Errorf("git init: %w", err)
		}
	}
	if err := copyObjectStore(ctx, root, filepath.Join(reader, "objects"), lim); err != nil {
		return err
	}
	list := stageGit(tool, reader, "rev-list", "--objects", "--no-walk", commit)
	pack := stageGit(tool, reader, "-c", "core.bigFileThreshold=1m", "pack-objects", "--stdout")
	// index-pack streams blobs over 1 MiB instead of holding them in memory; --fsck-objects refuses
	// malformed trees (duplicate or full-path entries, bad order) that would export ambiguously.
	index := stageGit(tool, gitDir, "-c", "core.bigFileThreshold=1m", "index-pack", "--stdin", "--fsck-objects")
	var msgs printableTail
	list.Stderr, pack.Stderr, index.Stderr = &msgs, &msgs, &msgs
	if err := copyObjects(list, pack, index, lim.pack); err != nil {
		return fmt.Errorf("copy %s into a verified repository: %w (git: %s)", commit, err, msgs.String())
	}
	// Every object of the commit must have arrived under its own name.
	check := stageGit(tool, gitDir, "rev-list", "--objects", "--no-walk", commit)
	check.Stdout = io.Discard
	if err := check.Run(); err != nil {
		return fmt.Errorf("commit %s is incomplete or forged in its repository: %w", commit, err)
	}
	files, err := listTree(tool, gitDir, commit, lim)
	if err != nil {
		return err
	}
	return export(tool, gitDir, files, filepath.Join(stage, "src"), lim)
}

var (
	looseDirRE  = regexp.MustCompile(`^[0-9a-f]{2}$`)
	looseFileRE = regexp.MustCompile(`^[0-9a-f]{38}$`)
	packFileRE  = regexp.MustCompile(`^pack-[0-9a-f]{40}\.(pack|idx)$`)
)

// copyObjectStore copies root's object files into dst: loose objects and packs with their indexes,
// by name, as regular files inside the repository (links are followed only within it). Everything
// else (info/ with alternates and the commit-graph, multi-pack-index, temporary files) is left
// behind, so git reads nothing it could follow out of the store.
func copyObjectStore(ctx context.Context, root, dst string, lim limits) error {
	// Every path is opened through an os.Root, which refuses one that leaves root by a link in any
	// component (.git or objects/xx swapped for a link, even between listing and opening), so only
	// files inside the repository the maintainer builds can be copied.
	r, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("object store: %w", err)
	}
	defer r.Close() //nolint:errcheck // read-only
	store := filepath.Join(".git", "objects")
	var files []string
	seen := 0
	count := func() error {
		if seen++; seen > lim.objects {
			return fmt.Errorf("object store has over %d entries", lim.objects)
		}
		return ctx.Err()
	}
	keep := func(dir string, match *regexp.Regexp) error {
		return rootDirEntries(r, filepath.Join(store, dir), func(name string) error {
			if match.MatchString(name) {
				files = append(files, filepath.Join(dir, name))
			}
			return count()
		})
	}
	err = rootDirEntries(r, store, func(name string) error {
		if err := count(); err != nil {
			return err
		}
		switch {
		case looseDirRE.MatchString(name):
			return keep(name, looseFileRE)
		case name == "pack":
			return keep(name, packFileRE)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("object store: %w", err)
	}
	var total int64
	for _, rel := range files {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("object store: %w", err)
		}
		in, err := rootRegular(r, filepath.Join(store, rel))
		if err != nil {
			return fmt.Errorf("object store: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, rel)), 0o700); err != nil {
			return errors.Join(fmt.Errorf("object store: %w", err), in.Close())
		}
		out, err := os.OpenFile(filepath.Join(dst, rel), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // inside the fresh reader repository
		if err != nil {
			return errors.Join(fmt.Errorf("object store: %w", err), in.Close())
		}
		capped := &cappedWriter{w: out, left: lim.store - total}
		_, err = io.Copy(capped, ctxReader{ctx, in}) // the deadline also ends one slow, large file
		err = errors.Join(err, in.Close(), out.Close())
		if capped.over {
			return fmt.Errorf("object store is over %d bytes", lim.store)
		}
		if err != nil {
			return fmt.Errorf("object store %s: %w", rel, err)
		}
		total = lim.store - capped.left
	}
	return nil
}

// rootDirEntries calls each with the name of every entry of the directory dir in r, reading the
// listing in batches so a huge directory costs no memory.
func rootDirEntries(r *os.Root, dir string, each func(name string) error) error {
	f, err := r.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer f.Close() //nolint:errcheck // read-only directory
	if st, err := f.Stat(); err != nil || !st.IsDir() {
		return errors.Join(fmt.Errorf("%s is not a directory", dir), err)
	}
	for {
		names, err := f.Readdirnames(1024)
		for _, n := range names {
			if err := each(n); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("list %s: %w", dir, err)
		}
	}
}

// rootRegular opens name in r for reading if it is a regular file inside the repository (links are
// followed only within it), without blocking on a FIFO.
func rootRegular(r *os.Root, name string) (*os.File, error) {
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.Join(fmt.Errorf("%s is not a regular file", name), err, f.Close())
	}
	return f, nil
}

// copyObjects runs list | pack | index and refuses more than limit bytes into index. The children own
// the pipe between list and pack; the parent closes its ends as soon as they started, so either one
// exiting ends the other instead of leaving it blocked.
func copyObjects(list, pack, index *exec.Cmd, limit int64) error {
	objects, listOut, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	list.Stdout, pack.Stdin, pack.Stdout = listOut, objects, nil
	packOut, err := pack.StdoutPipe()
	if err != nil {
		return errors.Join(err, objects.Close(), listOut.Close())
	}
	capped := &cappedReader{r: packOut, left: limit}
	index.Stdin = capped
	listErr := list.Start()
	packErr := pack.Start()
	if err := errors.Join(objects.Close(), listOut.Close()); err != nil {
		return errors.Join(fmt.Errorf("pipe: %w", err), waitStarted(list, listErr), waitStarted(pack, packErr))
	}
	if listErr != nil || packErr != nil {
		return errors.Join(listErr, packErr, waitStarted(list, listErr), waitStarted(pack, packErr))
	}
	indexErr := index.Run()
	// Closing the pipe stops a pack-objects still writing after a refused or failed copy.
	err = errors.Join(indexErr, packOut.Close(), pack.Wait(), list.Wait())
	if capped.over {
		return fmt.Errorf("over %d bytes packed", limit)
	}
	return err
}

// waitStarted reaps cmd if it started.
func waitStarted(cmd *exec.Cmd, startErr error) error {
	if startErr != nil {
		return nil
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(cmd.Path), err)
	}
	return nil
}

// readCapped reads r to EOF but stops, with an error, as soon as it has more than limit bytes.
func readCapped(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("over %d bytes", limit)
	}
	return data, err
}

// entry is one file of a commit: its git mode and object name.
type entry struct{ mode, oid string }

// listTree returns every file of commit, refusing anything but regular files (a symlink would make
// a tool read outside the export, a submodule is content the commit does not hold) and paths that
// are not plain relative paths. Allowlist of modes, so a new kind of entry is refused too. With -z
// git prints each path raw after a tab.
func listTree(tool toolFunc, gitDir, commit string, lim limits) (map[string]entry, error) {
	ls := stageGit(tool, gitDir, "ls-tree", "-r", "-z", commit)
	ls.Stdout = nil
	out, err := ls.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("git ls-tree: %w", err)
	}
	if err := ls.Start(); err != nil {
		return nil, fmt.Errorf("git ls-tree: %w", err)
	}
	data, readErr := readCapped(out, lim.listing)
	if readErr != nil {
		return nil, errors.Join(fmt.Errorf("tree of %s: %w", commit, readErr), out.Close(), ls.Wait())
	}
	if err := ls.Wait(); err != nil {
		return nil, fmt.Errorf("git ls-tree %s: %w", commit, err)
	}
	files := map[string]entry{}
	for rec := range strings.SplitSeq(strings.TrimSuffix(string(data), "\x00"), "\x00") {
		meta, path, ok := strings.Cut(rec, "\t")
		fields := strings.Split(meta, " ")
		if !ok || len(fields) != 3 || !buildinfo.IsCommitID(fields[2]) {
			return nil, fmt.Errorf("git ls-tree %s: unexpected entry %q", commit, rec)
		}
		if fields[0] != "100644" && fields[0] != "100755" || fields[1] != "blob" {
			return nil, fmt.Errorf("%q in %s is not a regular file (mode %s)", path, commit, fields[0])
		}
		if err := plainPath(path, lim); err != nil {
			return nil, fmt.Errorf("%q in %s: %w", path, commit, err)
		}
		if len(files) == lim.entries {
			return nil, fmt.Errorf("tree of %s has over %d files", commit, lim.entries)
		}
		files[path] = entry{fields[0], fields[2]}
	}
	return files, nil
}

// plainPath accepts a clean relative path below the export directory that names no .git.
func plainPath(p string, lim limits) error {
	parts := strings.Split(p, "/")
	if len(p) > lim.pathLen || len(parts) > lim.depth {
		return errors.New("not a plain relative path")
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return errors.New("not a plain relative path")
		}
	}
	return nil
}

// export writes every file of the commit into dir, which must be empty. Every file is created
// (O_EXCL also refuses an existing link) and gets exactly mode 0644 or 0755.
func export(tool toolFunc, gitDir string, files map[string]entry, dir string, lim limits) error {
	var total int64
	for path, e := range files {
		dst := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return fmt.Errorf("export %s: %w", path, err)
		}
		perm := os.FileMode(0o644)
		if e.mode == "100755" {
			perm = 0o755
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm) //nolint:gosec // inside the fresh export directory
		if err != nil {
			return fmt.Errorf("export %s: %w", path, err)
		}
		cat := stageGit(tool, gitDir, "cat-file", "blob", e.oid)
		capped := &cappedWriter{w: f, left: lim.blob}
		cat.Stdout = capped
		err = errors.Join(cat.Run(), f.Chmod(perm), f.Close())
		if capped.over {
			return fmt.Errorf("export %s: over %d bytes", path, lim.blob)
		}
		if err != nil {
			return fmt.Errorf("export %s: %w", path, err)
		}
		if total += lim.blob - capped.left; total > lim.export {
			return fmt.Errorf("export is over %d bytes", lim.export)
		}
	}
	return nil
}

// printableTail keeps the first 2 KiB written to it with every byte outside printable ASCII
// replaced, so git's messages about agent-written objects can explain a failure without carrying
// terminal escapes into the log. Several copier goroutines write to it.
type printableTail struct {
	mu  sync.Mutex
	buf []byte
}

func (p *printableTail) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range b {
		if len(p.buf) == 2<<10 {
			break
		}
		if c < ' ' || c > '~' {
			c = '?'
		}
		p.buf = append(p.buf, c)
	}
	return len(b), nil
}

func (p *printableTail) String() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.buf)
}

// toolFunc builds the command for one program Build runs.
type toolFunc func(dir, path string, args ...string) *exec.Cmd

// stageGit runs git on a stage repository. Object headers are the agent's bytes and can claim any
// size, and git allocates by them, so it runs under a data-size limit and fails instead of eating
// the host's memory. Address space is not limited: git maps packs and reserves an arena per thread.
func stageGit(tool toolFunc, gitDir string, args ...string) *exec.Cmd {
	return tool(gitDir, "/usr/bin/prlimit", append([]string{"--data=" + strconv.Itoa(gitMemory), "--", "/usr/bin/git", "--git-dir=" + gitDir}, args...)...)
}

// gitMemory is the data-size limit of git on the stage repositories (bytes).
const gitMemory = 1 << 30

// cappedReader returns an error once more than left bytes were read, so a tool fed from it stops.
type cappedReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *cappedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		c.over = true
		return 0, errors.New("input over its limit")
	}
	return n, err //nolint:wrapcheck // io.EOF must stay unwrapped for io.Copy
}

// cappedWriter refuses writes past left bytes.
type cappedWriter struct {
	w    io.Writer
	left int64
	over bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		c.over = true
		return 0, errors.New("output over its limit")
	}
	c.left -= int64(len(p))
	return c.w.Write(p) //nolint:wrapcheck // a writer returns its destination's error as is
}

// newTool returns the constructor for every program Build runs. Each gets toolEnv, never the
// caller's environment: GOFLAGS=-toolexec, GOROOT, a go.env file, a git config or a build cache that
// an agent at the same uid can write would otherwise decide what is built (T34).
func newTool(ctx context.Context, stage, proxy string, log io.Writer) toolFunc {
	return toolWith(ctx, toolEnv(stage, proxy), log)
}

// newGoTool is newTool for the go command: goEnv, without the caller's proxy variables, so go
// connects to the module proxy directly and a proxy variable set by an agent cannot route its
// module traffic elsewhere. makepkg and mkosi keep them: they download from the internet.
func newGoTool(ctx context.Context, stage, proxy string, log io.Writer) toolFunc {
	return toolWith(ctx, goEnv(stage, proxy), log)
}

// toolWith returns the constructor of commands with exactly env as their environment.
func toolWith(ctx context.Context, env []string, log io.Writer) toolFunc {
	return func(dir, path string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // absolute binaries, fixed argv
		cmd.Dir = dir
		cmd.Env = slices.Clone(env)
		cmd.Stdout, cmd.Stderr = log, log
		return cmd
	}
}

// toolEnv is the whole environment of the tools Build runs other than go: goEnv plus the caller's
// proxy settings, which choose the network path and not what is built.
func toolEnv(stage, proxy string) []string {
	env := goEnv(stage, proxy)
	for _, k := range proxyEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// moduleCache is the stage's GOMODCACHE, the one directory capModuleCache measures.
func moduleCache(stage string) string { return filepath.Join(stage, "home", "gomod") }

// goEnv is the whole environment of go in Build: fixed values with caches and temporary files
// inside stage. Git looks for no repository above the stage, which sits inside the maintainer's
// home repository. Modules come only from proxy (moduleProxy outside tests), with no HTTP proxy in
// between, into an empty cache in the stage, and only as go.sum names them: -mod=readonly never
// adds a sum, GOSUMDB is never off and no GONOSUMDB, GOPRIVATE or GOINSECURE exempts a module. The
// other exemptions, a go.mod outside the export and a replace to a path, buildCommit refuses before
// go build (requireExportModule, refusePathReplace).
func goEnv(stage, proxy string) []string {
	home := filepath.Join(stage, "home")
	return []string{
		"PATH=/usr/bin",
		"HOME=" + home,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CEILING_DIRECTORIES=" + stage,
		"GOENV=off",
		"GOCACHE=" + filepath.Join(home, "gocache"),
		"GOMODCACHE=" + moduleCache(stage),
		"GOPROXY=" + proxy,
		"GOSUMDB=sum.golang.org",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"GOFLAGS=-mod=readonly -buildvcs=false",
		"CGO_ENABLED=0",
		"TMPDIR=" + filepath.Join(stage, "tmp"),
	}
}

// launcherCommit is the clean commit this binary was built from, or "" when the build carries no
// VCS stamp (go run) or had uncommitted changes.
func launcherCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return cleanRevision(info.Settings)
}

func cleanRevision(settings []debug.BuildSetting) string {
	rev, modified := "", true
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value != "false"
		}
	}
	if modified || !buildinfo.IsCommitID(rev) {
		return ""
	}
	return rev
}

// Check runs the self-test of image once and stores its Result and serial log under
// state/results/<id>; a run that ends in an error leaves no result directory behind. A launcher
// that is not a clean build of the image's commit judged the run with code nobody can name, so
// its verdict is UNKNOWN (R1).
func Check(ctx context.Context, image, cache, state string) (Result, error) {
	return check(ctx, image, cache, state, "", "", func(runs string, serial io.Writer) (Outcome, error) {
		return Run(ctx, image, runs, serial, nil)
	}, JudgeSelftest, nil)
}

// LabelBaseline marked a trial result read from Laurel's log, not the collector's store: it measured
// the sensor and never passed a metric (ADR 0018, point 4). Since the guest reads the store (ADR 0022)
// no run gets it; results and suites of older commits still carry it.
const LabelBaseline = "baseline"

// LabelControl marks a control's result: it must give its trial's Expect, and never counts for its
// metric.
const LabelControl = "control"

// TrialLabel is control for a control, else none: the run may decide its metric.
func TrialLabel(tr rangejob.Trial) string {
	if tr.Expect != "" {
		return LabelControl
	}
	return ""
}

// CheckTrial runs trial tr of image once and stores its Result, named after the trial and labelled
// by TrialLabel, and serial log as Check does.
func CheckTrial(ctx context.Context, image, cache, state string, tr rangejob.Trial) (Result, error) {
	return check(ctx, image, cache, state, tr.Name, TrialLabel(tr), func(runs string, serial io.Writer) (Outcome, error) {
		return RunTrial(ctx, image, runs, serial, TrialLimits(tr))
	}, func(o Outcome, launcher, image string) (string, string) { return JudgeTrial(tr, o, launcher, image) },
		func(o Outcome) map[string]uint64 { return Measures(tr, o) })
}

// check runs boot once under the cache lock and stores the verdict judge gives it, with what
// measure (nil for none) reads from the run, and the serial log.
func check(ctx context.Context, image, cache, state, trial, label string, boot func(runs string, serial io.Writer) (Outcome, error),
	judge func(o Outcome, launcher, image string) (verdict, reason string), measure func(Outcome) map[string]uint64) (res Result, err error) {
	held, err := Lock(cache)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, closeLock(held)) }()
	img, err := OpenImage(ctx, image)
	if err != nil {
		return Result{}, err
	}

	resultsDir := filepath.Join(state, "results")
	if err := os.MkdirAll(resultsDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("results directory: %w", err)
	}
	if err := prune(resultsDir, keepResults-1); err != nil {
		return Result{}, err
	}
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return Result{}, fmt.Errorf("run id: %w", err)
	}
	id := time.Now().UTC().Format(stampLayout) + "-" + hex.EncodeToString(token[:])
	out := filepath.Join(resultsDir, id)
	if err := os.Mkdir(out, 0o700); err != nil {
		return Result{}, fmt.Errorf("result directory: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, removeDir(out))
		}
	}()
	serial, err := os.OpenFile(filepath.Join(out, "serial.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // our own results directory
	if err != nil {
		return Result{}, fmt.Errorf("serial log: %w", err)
	}
	outcome, runErr := boot(filepath.Join(cache, "runs"), serial)
	if err := errors.Join(runErr, serial.Close()); err != nil {
		return Result{}, err
	}

	res = Result{
		SchemaVersion: resultSchema, ID: id, RangeCommit: img.Commit, LauncherCommit: launcherCommit(),
		Image: image, ImageSHA256: img.SHA256, TargetKernel: TargetKernel, Trial: trial, Label: label, Manifest: img.Manifest,
	}
	for _, f := range outcome.Facts {
		if f.Name == FactKernel {
			res.GuestKernel = f.Value
		}
	}
	res.Verdict, res.Reason = judge(outcome, res.LauncherCommit, img.Commit)
	if measure != nil {
		res.Measures = measure(outcome)
	}
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return Result{}, fmt.Errorf("encode result: %w", err)
	}
	if err := wholefile.Write(filepath.Join(out, "result.json"), data, 0o600); err != nil {
		return Result{}, fmt.Errorf("save result: %w", err)
	}
	return res, nil
}

// Image is a built base image and what identifies it: its sha256, the commit it was built from
// and mkosi's package manifest, all read from the files Build stores next to it.
type Image struct {
	SHA256   string
	Commit   string
	Manifest json.RawMessage
}

// OpenImage reads what identifies the image at path: a regular file that is not itself a symlink,
// beside a version-1 manifest and a full commit id.
func OpenImage(ctx context.Context, path string) (Image, error) {
	sum, err := fileSHA256(ctx, path)
	if err != nil {
		return Image{}, fmt.Errorf("image: %w", err)
	}
	dir := filepath.Dir(path)
	manifest, err := readManifest(filepath.Join(dir, "image.manifest"))
	if err != nil {
		return Image{}, err
	}
	commit, err := readCommit(filepath.Join(dir, "commit"))
	if err != nil {
		return Image{}, err
	}
	return Image{SHA256: sum, Commit: commit, Manifest: manifest}, nil
}

// JudgeSelftest is the verdict of a self-test run of an image built from commit image, judged by
// a launcher built from commit launcher ("" when that is unknown): Selftest, except that a PASS is
// UNKNOWN unless both are the same full commit id (R1), so "dev" builds never pass.
func JudgeSelftest(o Outcome, launcher, image string) (verdict, reason string) {
	if o.Invalid != "" {
		return Invalid, o.Invalid
	}
	verdict, reason = Selftest(o.Facts)
	if verdict == Pass && (launcher != image || !buildinfo.IsCommitID(launcher)) {
		return Unknown, fmt.Sprintf("launcher is not a clean build of the image commit %s (got %q)", image, launcher)
	}
	return verdict, reason
}

// Lock lets one holder at a time own the cache, then removes the staging, build and run
// directories a killed earlier holder left behind (R5). The lock lives as long as the open file:
// Build passes it to mkosi, and a run's QEMU dies with its caller (bwrap --die-with-parent), so a
// crash never leaves it held. Build, BuildCommit and Check take it themselves, so a caller holding
// it must not call them.
func Lock(cache string) (*os.File, error) {
	runs := filepath.Join(cache, "runs")
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return nil, fmt.Errorf("cache directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(cache, "lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // our own cache directory
	if err != nil {
		return nil, fmt.Errorf("cache lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("another balistid-range is running (%s): %w", f.Name(), err), f.Close())
	}
	errs := []error{sweep(cache, "stage-", "build-"), sweep(runs, "run-")}
	if err := errors.Join(errs...); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// sweep removes the entries of dir whose names start with one of prefixes. Names are compared
// literally; dir is never a pattern.
func sweep(dir string, prefixes ...string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("sweep %s: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(e.Name(), p) }) {
			errs = append(errs, removeDir(filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}

// maxImageFile caps one configuration file copied into the image (R5).
const maxImageFile = 1 << 20

// copyInto copies one file of the export into the image tree with the mode it has there.
func copyInto(src, dst string, mode os.FileMode) error {
	data, err := readSmall(src, maxImageFile)
	if err != nil {
		return fmt.Errorf("image file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // system directories in the image
		return fmt.Errorf("image file: %w", err)
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return fmt.Errorf("image file: %w", err)
	}
	// WriteFile applies the umask; the image must not depend on the builder's.
	if err := os.Chmod(dst, mode); err != nil {
		return fmt.Errorf("image file: %w", err)
	}
	return nil
}

// openTree makes every directory of the tree and the image's programs 0755: go build and MkdirAll
// apply the builder's umask, mkosi copies the modes into the image, and the collector's uid must
// reach and exec its binary. It works through an os.Root, so a link in the stage, which a process at
// the builder's uid can plant, never changes a file outside the tree (T34): the walk does not follow
// links, and a program that is a link out of the tree fails the build.
func openTree(tree string, programs []imageProgram) (err error) {
	r, err := os.OpenRoot(tree)
	if err != nil {
		return fmt.Errorf("image tree: %w", err)
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	err = fs.WalkDir(r.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return r.Chmod(path, 0o755)
	})
	for _, p := range programs {
		err = errors.Join(err, r.Chmod(p.dst, 0o755))
	}
	if err != nil {
		return fmt.Errorf("image tree: %w", err)
	}
	return nil
}

func closeLock(f *os.File) error {
	if err := f.Close(); err != nil {
		return fmt.Errorf("release cache lock: %w", err)
	}
	return nil
}

// openRegular opens path for reading without blocking on a FIFO or device and refuses anything
// that is not a regular file. It does not follow a symlink in the last component: the tree Build
// copies from and the cache next to an image are writable by an agent at the same uid, and a link
// there would read a host file the agent may not read into the image or the result (T34).
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) //nolint:gosec // the maintainer names the image; its files sit next to it
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	st, err := f.Stat()
	if err == nil && !st.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open %s: %w", path, err), f.Close())
	}
	return f, nil
}

func readSmall(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", path, limit)
	}
	return data, nil
}

// readManifest returns mkosi's package manifest if it is the version we read and lists packages,
// so a stored result names what the image contained (ADR 0009, point 8). The kernel is judged from
// what the guest runs, in Selftest.
func readManifest(path string) (json.RawMessage, error) {
	data, err := readSmall(path, maxManifest)
	if err != nil {
		return nil, fmt.Errorf("image manifest: %w", err)
	}
	var m struct {
		ManifestVersion int          `json:"manifest_version"`
		Packages        []pkgVersion `json:"packages"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("image manifest: %w", err)
	}
	if m.ManifestVersion != 1 || len(m.Packages) == 0 {
		return nil, fmt.Errorf("image manifest: version %d with %d packages, want version 1 with packages", m.ManifestVersion, len(m.Packages))
	}
	return data, nil
}

type pkgVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func readCommit(path string) (string, error) {
	data, err := readSmall(path, 64)
	if err != nil {
		return "", fmt.Errorf("image commit: %w", err)
	}
	commit := string(bytes.TrimSpace(data))
	if !buildinfo.IsCommitID(commit) {
		return "", fmt.Errorf("image commit %q is not a full commit id", commit)
	}
	return commit, nil
}

func fileSHA256(ctx context.Context, path string) (string, error) {
	f, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only file
	h := sha256.New()
	if _, err := io.Copy(h, ctxReader{ctx, f}); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ctxReader stops a long read when ctx ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, fmt.Errorf("read: %w", err)
	}
	n, err := c.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("read: %w", err)
	}
	return n, err //nolint:wrapcheck // io.EOF must stay unwrapped for io.Copy
}

// removeDir removes path and everything below it. A killed mkosi leaves directories without owner
// permissions (an overlay work directory is mode 000), which RemoveAll cannot enter.
func removeDir(path string) error {
	if err := errors.Join(openDirs(path), os.RemoveAll(path)); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// oPath is Linux's O_PATH (amd64, arm64), which syscall exports only on some architectures. Were it wrong, the mode 000
// directory of TestSweepRemovesDirectoriesWithoutPermissions could not be opened.
const oPath = 0x200000

// maxStageDepth bounds the walk (T36): every level holds a descriptor, its path and its listing, so a planted deep tree
// would cost memory quadratic in its depth. This host's /usr is 27 levels deep (2026-10-06).
const maxStageDepth = 256

// openDirs gives every directory below path mode 0700 where it lacks owner rwx. Each directory is
// opened from its parent's descriptor (O_PATH, O_NOFOLLOW, O_DIRECTORY) and changed through that
// descriptor, so a name swapped for a symlink or a hard link to a file is never changed. A path that
// is not a directory (a symlink in a sweep) is left to RemoveAll, which removes only its name.
func openDirs(path string) error {
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if notDir(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open directories %s: %w", path, err)
	}
	if err := openDirsAt(fd, path, 0); err != nil {
		return fmt.Errorf("open directories: %w", err)
	}
	return nil
}

func notDir(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR)
}

// openDirsAt fixes the directory fd, named name in errors, then every directory below it; it closes fd.
func openDirsAt(fd int, name string, depth int) (err error) {
	defer func() { err = errors.Join(err, syscall.Close(fd)) }()
	if depth > maxStageDepth {
		return fmt.Errorf("%s: more than %d directories deep", name, maxStageDepth)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	// An O_PATH descriptor cannot be fchmod'ed; its /proc link names exactly the directory opened.
	if st.Mode&0o700 != 0o700 {
		if err := os.Chmod("/proc/self/fd/"+strconv.Itoa(fd), 0o700); err != nil { //nolint:gosec // a directory, owner only
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	list, err := syscall.Openat(fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	dir := os.NewFile(uintptr(list), name)
	names, err := dir.Readdirnames(-1)
	if err := errors.Join(err, dir.Close()); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for _, n := range names {
		child, err := syscall.Openat(fd, n, oPath|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if notDir(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(name, n), err)
		}
		if err := openDirsAt(child, filepath.Join(name, n), depth+1); err != nil {
			return err
		}
	}
	return nil
}

// prune keeps the newest keep entries of dir; names start with a UTC stamp, so name order is age.
func prune(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("retention %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	var errs []error
	for len(names) > keep {
		errs = append(errs, removeDir(filepath.Join(dir, names[0])))
		names = names[1:]
	}
	return errors.Join(errs...)
}
