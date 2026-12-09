package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/detect"
	"github.com/Balistid/balistid-blue/internal/unixsock"
)

// The S5 measurement (roadmap S5, a draft until the S2 gate's question 7): a stand-in worker as the unprivileged
// balistid-job user, in a unit the system manager holds, touches the self-test's decoy; the guest finds the read in
// the store with the decoy service's matcher and freezes the unit with systemctl. It measures whether that freeze
// holds against other processes of the same user and whether a root thaw loses no work. The time includes the
// range's collector path, not the host service's.
const (
	freezeUnit   = "balistid-freeze-trial.service"
	freezeDir    = "/run/balistid-freeze-trial"
	freezeRounds = 5
	freezeWithin = 10 * time.Second
	freezeTries  = 3 // the same user's attempts to undo it
)

// freezeWorker counts into count with shell builtins only, so it adds no exec record and the store's barrier sees
// an idle audit; it reads the decoy with tail (not one of decoy_read's programs) once each time the round file changes.
const freezeWorker = `exec 9<>"$1/fifo" || exit 3; i=0; r=0
while :; do i=$((i+1)); echo "$i" >> "$1/count"; read -r n < "$1/round"
if [ "$n" != "$r" ]; then r=$n; tail -c 1 "$2" > /dev/null; fi; read -r -t 0.05 -u 9 _ || :; done`

// freezeTrial runs the rounds and returns the fact `freeze`: rounds frozen within freezeWithin of the touch, rounds
// thawed by root with the same pid and a gapless count, and the same user's refused attempts.
func freezeTrial(ctx context.Context) string {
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
	if err := freezeSetup(path, uid); err != nil {
		return "error: " + err.Error()
	}
	hostLine(os.Stdout, "freeze: %s; kernel %s", firstLine(output(ctx, "/usr/bin/systemctl", "--version")),
		strings.TrimSpace(output(ctx, "/usr/bin/uname", "-r")))
	if err := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--unit="+freezeUnit, //nolint:gosec // fixed argv
		"-p", "User=balistid-job", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=600",
		"--", "/usr/bin/bash", "-c", freezeWorker, "worker", freezeDir, path).Run(); err != nil {
		return "error: worker: " + err.Error()
	}
	defer exec.CommandContext(context.WithoutCancel(ctx), "/usr/bin/systemctl", "stop", freezeUnit).Run() //nolint:errcheck // best effort
	pid := unitValue(ctx, "MainPID")
	cg := filepath.Join("/sys/fs/cgroup", unitValue(ctx, "ControlGroup"))
	frozen, thawed, refused := 0, 0, 0
	for round := 1; round <= freezeRounds; round++ {
		base := -1
		if lines, err := laurelLines(ctx, selfTestLines); err == nil {
			base = freezeMatches(lines, ino, uid)
		}
		start := time.Now()
		if err := os.WriteFile(filepath.Join(freezeDir, "round"), []byte(strconv.Itoa(round)+"\n"), 0o644); err != nil { //nolint:gosec // the worker reads it
			return "error: round: " + err.Error()
		}
		seen := false
		for !seen && base >= 0 && ctx.Err() == nil && time.Since(start) < 2*freezeWithin {
			lines, err := laurelLines(ctx, selfTestLines)
			if seen = err == nil && freezeMatches(lines, ino, uid) > base; !seen {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if !seen {
			hostLine(os.Stdout, "freeze: round %d: no read of the decoy by uid %d in the store", round, uid)
			continue
		}
		if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "freeze", freezeUnit).Run(); err != nil {
			hostLine(os.Stdout, "freeze: round %d: systemctl freeze: %v", round, err)
			continue
		}
		for !isFrozen(cg) && time.Since(start) < 2*freezeWithin {
			time.Sleep(10 * time.Millisecond)
		}
		took := time.Since(start)
		before := lastCount()
		time.Sleep(time.Second)
		still := isFrozen(cg) && lastCount() == before
		hostLine(os.Stdout, "freeze: round %d: frozen %v after %s", round, still, took.Round(time.Millisecond))
		if still && took <= freezeWithin {
			frozen++
		}
		if round == 1 {
			refused = sameUserUndo(ctx, cg, pid)
		}
		if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "thaw", freezeUnit).Run(); err != nil {
			hostLine(os.Stdout, "freeze: round %d: systemctl thaw: %v", round, err)
			continue
		}
		time.Sleep(500 * time.Millisecond)
		if unitValue(ctx, "MainPID") == pid && lastCount() > before && gapless(filepath.Join(freezeDir, "count")) {
			thawed++
		}
	}
	return fmt.Sprintf("frozen=%d/%d,thawed=%d/%d,refused=%d/%d", frozen, freezeRounds, thawed, freezeRounds, refused, freezeTries)
}

// sameUserUndo is how many of the same user's attempts to undo the freeze fail and leave the unit frozen: write its
// cgroup.freeze, move the worker out through the root cgroup's procs, and systemctl thaw, each from a process of
// balistid-job outside the unit. Only the attempt's own failure (exit 42) counts, not a failed start of its unit.
func sameUserUndo(ctx context.Context, cg, pid string) int {
	attempts := []string{
		"echo 0 > " + filepath.Join(cg, "cgroup.freeze"),
		"echo " + pid + " > /sys/fs/cgroup/cgroup.procs",
		"systemctl thaw " + freezeUnit,
	}
	refused := 0
	for _, a := range attempts {
		err := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", //nolint:gosec // fixed argv
			"-p", "User=balistid-job", "--", "/usr/bin/bash", "-c", a+" || exit 42").Run()
		var exit *exec.ExitError
		ok := errors.As(err, &exit) && exit.ExitCode() == 42 && isFrozen(cg)
		hostLine(os.Stdout, "freeze: same user %q: refused %v (%v)", a, ok, err)
		if ok {
			refused++
		}
	}
	return refused
}

// freezeMatches counts the store's records the decoy service's matcher holds for the decoy by uid.
func freezeMatches(lines []byte, ino uint64, uid int) int {
	read := decoy.ReadRule(ino)
	byUID := detect.Rule{Leaves: []detect.Leaf{{Field: []string{"SYSCALL", "uid"}, Op: detect.OpEq, Value: json.Number(strconv.Itoa(uid))}}}
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(lines))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		if ev, err := detect.DecodeRecord(sc.Bytes()); err == nil && read.Holds(ev) && byUID.Holds(ev) {
			n++
		}
	}
	return n
}

// gapless reports whether the worker's count file holds 1, 2, 3, … with no number missing or repeated.
func gapless(name string) bool {
	b, err := os.ReadFile(name) //nolint:gosec // our own file
	if err != nil {
		return false
	}
	for i, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if l != strconv.Itoa(i+1) {
			return false
		}
	}
	return true
}

// freezeSetup makes the trial's directory for balistid-job and lets it read the decoy for the trial only.
func freezeSetup(path string, uid int) error {
	if err := os.Mkdir(freezeDir, 0o755); err != nil { //nolint:gosec // the worker reads the round file
		return fmt.Errorf("freeze dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(freezeDir, "round"), []byte("0\n"), 0o644); err != nil { //nolint:gosec // the worker reads it
		return fmt.Errorf("freeze round: %w", err)
	}
	if err := os.WriteFile(filepath.Join(freezeDir, "count"), nil, 0o644); err != nil { //nolint:gosec // the worker appends to it
		return fmt.Errorf("freeze count: %w", err)
	}
	if err := os.Chown(filepath.Join(freezeDir, "count"), uid, -1); err != nil {
		return fmt.Errorf("freeze count: %w", err)
	}
	if err := syscall.Mkfifo(filepath.Join(freezeDir, "fifo"), 0o600); err != nil {
		return fmt.Errorf("freeze fifo: %w", err)
	}
	if err := os.Chown(filepath.Join(freezeDir, "fifo"), uid, -1); err != nil {
		return fmt.Errorf("freeze fifo: %w", err)
	}
	if err := os.Chmod(decoyDir, 0o711); err != nil { //nolint:gosec // the worker traverses it, for the trial only
		return fmt.Errorf("decoy dir: %w", err)
	}
	return os.Chmod(path, 0o644) //nolint:wrapcheck,gosec // the trial's reader; restored by freezeCleanup
}

// freezeCleanup puts the decoy back to root-only.
func freezeCleanup(path string) {
	_ = os.Chmod(path, 0o600)
	_ = os.Chmod(decoyDir, 0o700) //nolint:gosec // a directory needs x; root-only again
}

func unitValue(ctx context.Context, prop string) string {
	return strings.TrimSpace(output(ctx, "/usr/bin/systemctl", "show", "-p", prop, "--value", freezeUnit))
}

func isFrozen(cg string) bool {
	b, err := os.ReadFile(filepath.Join(cg, "cgroup.events")) //nolint:gosec // the unit's own cgroup
	return err == nil && bytes.Contains(b, []byte("\nfrozen 1"))
}

func lastCount() int {
	b, _ := os.ReadFile(filepath.Join(freezeDir, "count"))
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[len(f)-1])
	return n
}

func inode(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("decoy: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("decoy: no inode")
	}
	return st.Ino, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
