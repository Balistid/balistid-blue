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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/detect"
	"github.com/Balistid/balistid-blue/internal/rangeguest"
	"github.com/Balistid/balistid-blue/internal/unixsock"
)

// The S5 measurement (roadmap S5, a draft until the S2 gate's question 7): a stand-in worker as the unprivileged
// balistid-job user, in a unit the system manager holds, reads the self-test's decoy; the guest finds the read in the
// store with the decoy service's matcher and freezes the unit with systemctl. It measures whether that freeze holds
// against other processes of the same user and whether a root thaw loses no work. The 10 s run from the read's arrival
// in the store; the store's own delay is the range's collector path, not the host service's, and is only logged.
const (
	freezeUnit   = "balistid-freeze-trial.service"
	freezeDir    = "/run/balistid-freeze-trial"
	freezeRounds = 5
	freezeWithin = 10 * time.Second
	freezeSeen   = 30 * time.Second // how long a round waits for the worker's read in the store
	// freezeBarrier is the part of a round's wait a store read keeps for its barrier: one begun with less is not begun,
	// as a barrier cut short reads as a lost one.
	freezeBarrier = 10 * time.Second
	// freezeBudget leaves the rest of the self-test its time: the VM has 10 minutes in all.
	freezeBudget = 4 * time.Minute
	// countMax bounds a read of the worker's count file, which the job writes: about 20 lines a second.
	countMax = 4 << 20
)

// freezeWorker counts into count with shell builtins only, so it adds no exec record and the store's barrier sees
// an idle audit; it reads the decoy with tail (not one of decoy_read's programs) once each time the round file changes.
const freezeWorker = `exec 9<>"$1/fifo" || exit 3; i=0; r=0
while :; do i=$((i+1)); echo "$i" >> "$1/count"; read -r n < "$1/round"
if [ "$n" != "$r" ]; then r=$n; tail -c 1 "$2" > /dev/null; fi; read -r -t 0.05 -u 9 _ || :; done`

// undo is one attempt by the same user, from a process outside the unit, to end the freeze, and the refusal that
// counts: the permission's own message, so a missing tool or file is no refusal.
type undo struct {
	shell   string
	refusal []string
}

// freezeUndos are the same user's attempts: write the unit's cgroup.freeze; move the worker into the attempt's own
// delegated cgroup, which only the common ancestor's cgroup.procs can refuse; and systemctl thaw.
func freezeUndos(cg, pid string) []undo {
	return []undo{
		{"echo 0 > " + filepath.Join(cg, "cgroup.freeze"), []string{"Permission denied"}},
		{`read -r l < /proc/self/cgroup; echo ` + pid + ` > "/sys/fs/cgroup${l#0::}/cgroup.procs"`, []string{"Permission denied"}},
		{"systemctl thaw " + freezeUnit, []string{"Access denied", "Interactive authentication required"}},
	}
}

// undoRefused reports whether an attempt failed with its permission refusal and left the worker frozen in the unit.
func undoRefused(u undo, stderr string, err error, frozen, inUnit bool) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && frozen && inUnit && slices.ContainsFunc(u.refusal, func(r string) bool {
		return strings.Contains(stderr, r)
	})
}

// freezeFact is the fact's value: rounds frozen within freezeWithin, rounds thawed out of those frozen, and the
// same user's refused attempts out of those tried, "untried" when no round froze.
func freezeFact(frozen, thawed, refusedN, tried int) string {
	r := "untried"
	if tried > 0 {
		r = fmt.Sprintf("%d/%d", refusedN, tried)
	}
	return fmt.Sprintf("frozen=%d/%d,thawed=%d/%d,refused=%s", frozen, freezeRounds, thawed, frozen, r)
}

// failed is a trial's fact for an error, and the error itself when the store lost its barrier: another store read on
// this boot would stop the collector again and lose what nobody read (T25).
func failed(err error) (string, error) {
	if barrierLost(err) {
		return "error: " + err.Error(), err
	}
	return "error: " + err.Error(), nil
}

// barrierLost reports whether a store read stopped the collector and did not see its barrier in what it read.
func barrierLost(err error) bool {
	return errors.Is(err, rangeguest.ErrBarrierMissing) || errors.Is(err, rangeguest.ErrBarrierUnverified)
}

// finalRead is the self-test's own read of the store, which a lost barrier forbids: lost is then its error.
func finalRead(lost error, read func() ([]byte, error)) ([]byte, error) {
	if lost != nil {
		return nil, lost
	}
	return read()
}

// s5Facts runs the two trials and returns their facts. Once one loses the store's barrier the other does not run, and
// the error says that the store is not to be read again on this boot.
func s5Facts(ctx context.Context, freeze, escape func(context.Context) (string, error)) (frozen, escaped string, lost error) {
	if frozen, lost = freeze(ctx); lost != nil {
		return frozen, "error: not run, the store lost its barrier", lost
	}
	escaped, lost = escape(ctx)
	return frozen, escaped, lost
}

// freezeTrial runs the rounds and returns the fact `freeze`.
func freezeTrial(ctx context.Context) (string, error) {
	_, path, err := decoyRules()
	if err != nil {
		return failed(err)
	}
	uid, err := unixsock.LookupUID("balistid-job")
	if err != nil {
		return failed(err)
	}
	ino, err := inode(path)
	if err != nil {
		return failed(err)
	}
	defer freezeCleanup(path)
	if err := freezeSetup(path, uid); err != nil {
		return failed(err)
	}
	began := time.Now()
	hostLine(os.Stdout, "freeze: %s; kernel %s", firstLine(output(ctx, "/usr/bin/systemctl", "--version")),
		strings.TrimSpace(output(ctx, "/usr/bin/uname", "-r")))
	if err := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--unit="+freezeUnit, //nolint:gosec // fixed argv
		"-p", "User=balistid-job", "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=600",
		"--", "/usr/bin/bash", "-c", freezeWorker, "worker", freezeDir, path).Run(); err != nil {
		return failed(fmt.Errorf("worker: %w", err))
	}
	defer exec.CommandContext(context.WithoutCancel(ctx), "/usr/bin/systemctl", "stop", freezeUnit).Run() //nolint:errcheck // best effort
	time.Sleep(500 * time.Millisecond)
	pid := unitValue(ctx, "MainPID")
	if pid == "" || pid == "0" || unitValue(ctx, "ActiveState") != "active" {
		return failed(errors.New("worker not running"))
	}
	cg := filepath.Join("/sys/fs/cgroup", unitValue(ctx, "ControlGroup"))
	frozen, thawed, refusedN, tried, seenN := 0, 0, 0, 0, 0
	err = eachRound(func(round int) error {
		start := time.Now()
		if time.Since(began) > freezeBudget-freezeSeen { // a round's wait ends within the budget, or it does not begin
			return fmt.Errorf("over the trial's budget of %s", freezeBudget)
		}
		if err := publishRound(round); err != nil {
			return fmt.Errorf("publish: %w", err)
		}
		if err := creditRead(ctx, storeWait, ino, uid, &seenN); err != nil {
			return fmt.Errorf("%w after %s", err, time.Since(start).Round(time.Millisecond))
		}
		seen := time.Now()
		if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "freeze", freezeUnit).Run(); err != nil {
			hostLine(os.Stdout, "freeze: round %d: systemctl freeze: %v", round, err)
			return nil
		}
		for !isFrozen(cg) && time.Since(seen) < freezeWithin {
			time.Sleep(10 * time.Millisecond)
		}
		took := time.Since(seen)
		before := lastCount()
		time.Sleep(time.Second)
		held := isFrozen(cg) && lastCount() == before
		hostLine(os.Stdout, "freeze: round %d: store had the read after %s, frozen %v %s later", round,
			seen.Sub(start).Round(time.Millisecond), held, took.Round(time.Millisecond))
		if !held || took > freezeWithin {
			_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "thaw", freezeUnit).Run()
			return nil
		}
		frozen++
		if tried == 0 {
			for _, u := range freezeUndos(cg, pid) {
				tried++
				if freezeUndo(ctx, u, cg, pid) {
					refusedN++
				}
			}
		}
		if err := exec.CommandContext(ctx, "/usr/bin/systemctl", "thaw", freezeUnit).Run(); err != nil {
			hostLine(os.Stdout, "freeze: round %d: systemctl thaw: %v", round, err)
			return nil
		}
		time.Sleep(500 * time.Millisecond)
		if unitValue(ctx, "MainPID") == pid && lastCount() > before && gapless(filepath.Join(freezeDir, "count"), countMax) {
			thawed++
		}
		return nil
	})
	hostLine(os.Stdout, "freeze: trial took %s", time.Since(began).Round(time.Second))
	if err != nil {
		hostLine(os.Stdout, "freeze: %v", err)
		return failed(err)
	}
	return freezeFact(frozen, thawed, refusedN, tried), nil
}

// eachRound runs the rounds in order and ends at the first error: a read that round did not see may come late, and
// the next round would take it for its own (Codex on fd9dd2c).
func eachRound(one func(round int) error) error {
	for round := 1; round <= freezeRounds; round++ {
		if err := one(round); err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
	}
	return nil
}

// publishRound replaces the round file whole, by rename: a worker that read it while it was written would see an
// empty round, take it for a new one and read the decoy twice (Codex on b983968, M6).
func publishRound(round int) error {
	tmp := filepath.Join(freezeDir, "round.tmp")
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(round)+"\n"), 0o644); err != nil { //nolint:gosec // the worker reads it
		return err //nolint:wrapcheck // the caller says round
	}
	return os.Rename(tmp, filepath.Join(freezeDir, "round")) //nolint:wrapcheck // the caller says round
}

// creditRead waits for the round's read and counts it in seen; without one seen stays and the round is an error.
func creditRead(ctx context.Context, w storeWaiter, ino uint64, uid int, seen *int) error {
	n, err := freezeWaitRead(ctx, w, ino, uid, *seen)
	if err != nil {
		return err
	}
	*seen = n
	return nil
}

// storeWaiter is a wait's store read and clock; tests replace them.
type storeWaiter struct {
	read  func(ctx context.Context, idle, wait time.Duration) ([]byte, error)
	now   func() time.Time
	sleep func(time.Duration)
}

var storeWait = storeWaiter{now: time.Now, sleep: time.Sleep, read: func(ctx context.Context, idle, wait time.Duration) ([]byte, error) {
	return laurelLinesWithin(ctx, selfTestLines, idle, wait)
}}

// freezeWaitRead waits up to freezeSeen for more than seen reads of the decoy by uid in the store. Each store read's
// waits end within that time, and one that ended past it is not accepted (Codex on b983968, M5). A missing barrier
// ends the wait: a second collector stop after one loses what Laurel sent and nobody read (T25).
func freezeWaitRead(ctx context.Context, w storeWaiter, ino uint64, uid, seen int) (int, error) {
	deadline := w.now().Add(freezeSeen)
	for {
		idle := deadline.Sub(w.now()) - freezeBarrier
		if idle <= 0 {
			return 0, fmt.Errorf("no read of the decoy by uid %d in the store", uid)
		}
		lines, err := w.read(ctx, idle, freezeBarrier)
		if barrierLost(err) {
			return 0, fmt.Errorf("store read: %w", err)
		}
		if n := freezeMatches(lines, ino, uid); err == nil && n > seen && w.now().Before(deadline) {
			return n, nil
		}
		w.sleep(100 * time.Millisecond)
	}
}

// freezeUndo runs one attempt as balistid-job in its own delegated unit and reports whether it was refused.
func freezeUndo(ctx context.Context, u undo, cg, pid string) bool {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", //nolint:gosec // fixed argv
		"-p", "User=balistid-job", "-p", "Delegate=yes", "--", "/usr/bin/bash", "-c", u.shell)
	cmd.Stderr = &stderr
	err := cmd.Run()
	procs, _ := os.ReadFile(filepath.Join(cg, "cgroup.procs")) //nolint:gosec // the unit's own cgroup
	ok := undoRefused(u, stderr.String(), err, isFrozen(cg), slices.Contains(strings.Fields(string(procs)), pid))
	hostLine(os.Stdout, "freeze: same user %q: refused %v (%v: %s)", u.shell, ok, err, strings.TrimSpace(stderr.String()))
	return ok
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
func gapless(name string, limit int64) bool {
	b := readCapped(name, limit)
	if b == nil || int64(len(b)) == limit { // cut, even when the cut ends a whole line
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
	for _, f := range []string{"count", "fifo"} {
		name := filepath.Join(freezeDir, f)
		var err error
		if f == "fifo" {
			err = syscall.Mkfifo(name, 0o600)
		} else {
			err = os.WriteFile(name, nil, 0o600)
		}
		if err == nil {
			err = os.Chown(name, uid, -1)
		}
		if err != nil {
			return fmt.Errorf("freeze %s: %w", f, err)
		}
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

// cgroupEvents is a cgroup's cgroup.events, empty when it cannot be read.
func cgroupEvents(cg string) map[string]string {
	events := map[string]string{}
	for l := range strings.Lines(readSmall(filepath.Join(cg, "cgroup.events"))) {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			events[k] = v
		}
	}
	return events
}

func isFrozen(cg string) bool { return cgroupEvents(cg)["frozen"] == "1" }

func lastCount() int {
	f := strings.Fields(string(readCapped(filepath.Join(freezeDir, "count"), countMax)))
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[len(f)-1])
	return n
}

// inode is the file's inode number.
func inode(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("decoy: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("decoy: no inode")
	}
	return st.Ino, nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
