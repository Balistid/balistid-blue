package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/unixsock"
)

// The S5 escape question (draft, ADR 0095 point 4): a worker that starts a child through its user manager before it
// reads the decoy; does a freeze of the worker's unit hold the child too?
const (
	escapeUnit = "balistid-freeze-escape.service"
	escapeDir  = "/run/balistid-freeze-escape"
)

// escapeWorker starts a counting child as a unit of the user manager (retrying for 5 s while the manager's bus
// comes up), waits for its pid, reads the decoy once with tail and idles. Both count and wait with shell builtins only, so no exec record keeps the store's barrier busy.
const escapeWorker = `exec 9<>"$1/fifo" || exit 3; n=0
until systemd-run --user --quiet --unit=balistid-freeze-escape-child -- /usr/bin/bash "$1/child.sh" "$1"; do
n=$((n+1)); [ "$n" -lt 50 ] || exit 4; read -r -t 0.1 -u 9 _ || :; done
while [ ! -s "$1/child" ]; do read -r -t 0.05 -u 9 _ || :; done
tail -c 1 "$2" > /dev/null; while :; do read -r -t 1 -u 9 _ || :; done`

// escapeChild is the child's script, in a file: systemd-run turns "$$" on a command line into "$" (run 48374417385
// wrote "$" as the child's pid), and a file is never expanded.
const escapeChild = `exec 9<>"$1/childfifo" || exit 3; echo "$$" > "$1/child"; i=0
while :; do i=$((i+1)); echo "$i" >> "$1/childcount"; read -r -t 0.05 -u 9 _ || :; done
`

// escapeFact is the fact's value: whether the worker's unit froze, whether the child kept counting, and where its
// cgroup is.
func escapeFact(workerFrozen, childCounting, inUserManager bool) string {
	w, c, in := "running", "frozen", "unit"
	if workerFrozen {
		w = "frozen"
	}
	if childCounting {
		c = "running"
	}
	if inUserManager {
		in = "user-manager"
	}
	return fmt.Sprintf("worker=%s,child=%s,child_in=%s", w, c, in)
}

// freezeEscape runs the escape question once and returns the fact `freeze_escape`.
func freezeEscape(ctx context.Context) string {
	_, path, err := decoyRules()
	if err != nil {
		return "error: " + err.Error()
	}
	uid, err := unixsock.LookupUID("balistid-job")
	if err != nil {
		return "error: " + err.Error()
	}
	ino, err := inode(path)
	if err != nil {
		return "error: " + err.Error()
	}
	defer freezeCleanup(path)
	if err := escapeSetup(path, uid); err != nil {
		return "error: " + err.Error()
	}
	userUnit := "user@" + strconv.Itoa(uid) + ".service"
	if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "start", userUnit).Run(); err != nil { //nolint:gosec // fixed argv
		return "error: user manager: " + err.Error()
	}
	defer exec.CommandContext(context.WithoutCancel(ctx), "/usr/bin/systemctl", "stop", userUnit).Run() //nolint:errcheck,gosec // best effort
	lines, err := laurelLines(ctx, selfTestLines)
	if err != nil {
		return "error: store read: " + err.Error()
	}
	seen := freezeMatches(lines, ino, uid)
	start := time.Now()
	if err := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--unit="+escapeUnit, //nolint:gosec // fixed argv
		"-p", "User=balistid-job", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=600",
		"-p", "Environment=XDG_RUNTIME_DIR=/run/user/"+strconv.Itoa(uid),
		"--", "/usr/bin/bash", "-c", escapeWorker, "worker", escapeDir, path).Run(); err != nil {
		return "error: worker: " + err.Error()
	}
	defer exec.CommandContext(context.WithoutCancel(ctx), "/usr/bin/systemctl", "stop", escapeUnit).Run() //nolint:errcheck // best effort
	if _, err := freezeWaitRead(ctx, ino, uid, seen, start); err != nil {
		hostLine(os.Stdout, "freeze: escape: %v after %s", err, time.Since(start).Round(time.Millisecond))
		return "error: " + err.Error()
	}
	read := time.Now()
	if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "freeze", escapeUnit).Run(); err != nil {
		return "error: systemctl freeze: " + err.Error()
	}
	cg := filepath.Join("/sys/fs/cgroup", strings.TrimSpace(output(ctx, "/usr/bin/systemctl", "show", "-p", "ControlGroup", "--value", escapeUnit)))
	for !isFrozen(cg) && time.Since(read) < freezeWithin {
		time.Sleep(10 * time.Millisecond)
	}
	// Only kernel state counts (Codex on b983968, H1 and H3): the child's cgroup at the path systemd gives a user
	// unit, its processes, its CPU time and its freezer state; nothing the job writes.
	childCg := escapeChildCgroup(uid)
	procs := strings.Fields(readSmall(filepath.Join(childCg, "cgroup.procs")))
	before, err1 := cpuUsage(childCg)
	time.Sleep(time.Second)
	after, err2 := cpuUsage(childCg)
	if len(procs) == 0 || err1 != nil || err2 != nil {
		return fmt.Sprintf("error: no child in %s (%d processes, %v, %v)", strings.TrimPrefix(childCg, "/sys/fs/cgroup"), len(procs), err1, err2)
	}
	fact := escapeFact(isFrozen(cg), after > before && !isFrozen(childCg), true)
	hostLine(os.Stdout, "freeze: escape: store had the read after %s; worker cgroup %s; child cgroup %s, %d processes, cpu %d then %d us",
		read.Sub(start).Round(time.Millisecond), strings.TrimPrefix(cg, "/sys/fs/cgroup"),
		strings.TrimPrefix(childCg, "/sys/fs/cgroup"), len(procs), before, after)
	return fact
}

// escapeChildCgroup is where systemd puts the child's transient user unit: the user manager's app.slice.
func escapeChildCgroup(uid int) string {
	u := strconv.Itoa(uid)
	return "/sys/fs/cgroup/user.slice/user-" + u + ".slice/user@" + u + ".service/app.slice/balistid-freeze-escape-child.service"
}

// cpuUsage is a cgroup's CPU time in microseconds, from the kernel's cpu.stat.
func cpuUsage(cg string) (int64, error) {
	for _, l := range strings.Split(readSmall(filepath.Join(cg, "cpu.stat")), "\n") {
		if v, ok := strings.CutPrefix(l, "usage_usec "); ok {
			return strconv.ParseInt(v, 10, 64) //nolint:wrapcheck // the caller names the cgroup
		}
	}
	return 0, fmt.Errorf("no usage_usec in %s/cpu.stat", cg)
}

// escapeSetup makes the escape's directory for balistid-job and lets it read the decoy for the trial only.
func escapeSetup(path string, uid int) error {
	if err := os.Mkdir(escapeDir, 0o755); err != nil { //nolint:gosec // the worker and child write their files in it
		return fmt.Errorf("escape dir: %w", err)
	}
	for _, f := range []string{"child", "childcount", "fifo", "childfifo"} {
		name := filepath.Join(escapeDir, f)
		var err error
		if strings.HasSuffix(f, "fifo") {
			err = syscall.Mkfifo(name, 0o600)
		} else {
			err = os.WriteFile(name, nil, 0o600)
		}
		if err == nil {
			err = os.Chown(name, uid, -1)
		}
		if err != nil {
			return fmt.Errorf("escape %s: %w", f, err)
		}
	}
	if err := os.WriteFile(filepath.Join(escapeDir, "child.sh"), []byte(escapeChild), 0o644); err != nil { //nolint:gosec // the child runs it
		return fmt.Errorf("escape child script: %w", err)
	}
	if err := os.Chmod(decoyDir, 0o711); err != nil { //nolint:gosec // the worker traverses it, for the trial only
		return fmt.Errorf("decoy dir: %w", err)
	}
	return os.Chmod(path, 0o644) //nolint:wrapcheck,gosec // the trial's reader; restored by freezeCleanup
}

// readSmall is at most 64 KiB of a kernel file, or "" when it cannot be read.
func readSmall(name string) string {
	return string(readCapped(name, 64<<10))
}

// readCapped reads at most limit bytes of a file (Codex on b983968, M8: count files are the job's).
func readCapped(name string, limit int64) []byte {
	f, err := os.Open(name) //nolint:gosec // the trial's own files, /proc and cgroupfs
	if err != nil {
		return nil
	}
	defer f.Close() //nolint:errcheck // read only
	b, _ := io.ReadAll(io.LimitReader(f, limit))
	return b
}

// lastLine is the last number in a count file, 0 when there is none.
func lastLine(s string) int {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[len(f)-1])
	return n
}
