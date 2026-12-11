package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/rangeguest"
)

// recUID is rec of the decoy key's open of ino by uid.
func recUID(ino uint64, uid int) string {
	return strings.Replace(rec("balistid-decoy", ino), `"syscall":257,`, `"syscall":257,"uid":`+strconv.Itoa(uid)+`,`, 1)
}

// The trial counts only the worker's reads of the decoy: the decoy service's matcher and the worker's uid.
func TestFreezeMatchesTheWorkersDecoyReads(t *testing.T) {
	lines := recUID(11, 7) + "\n" + recUID(11, 7) + "\n" + recUID(11, 0) + "\n" + recUID(12, 7) + "\n" +
		strings.Replace(recUID(11, 7), "balistid-decoy", "balistid-state", 1) + "\nnot json\n"
	if n := freezeMatches([]byte(lines), 11, 7); n != 2 {
		t.Fatalf("%d matches, want 2 (root's read, another inode and another key are not the worker's)", n)
	}
}

// An attempt counts as refused only with its permission's own message, a failed exit, the worker still frozen and
// still in the unit; a missing tool, a read-only file or an emptied cgroup is no refusal.
func TestFreezeUndoRefusedOnlyByPermission(t *testing.T) {
	exitErr := exec.CommandContext(t.Context(), "/bin/false").Run()
	write := freezeUndos("/sys/fs/cgroup/system.slice/x", "7")[0]
	thaw := freezeUndos("/sys/fs/cgroup/system.slice/x", "7")[2]
	for label, c := range map[string]struct {
		u              undo
		stderr         string
		err            error
		frozen, inUnit bool
		want           bool
	}{
		"permission denied":         {write, "bash: cgroup.freeze: Permission denied", exitErr, true, true, true},
		"polkit refused":            {thaw, "Failed to thaw unit: Access denied", exitErr, true, true, true},
		"read-only file system":     {write, "bash: cgroup.freeze: Read-only file system", exitErr, true, true, false},
		"command not found":         {thaw, "bash: systemctl: command not found", exitErr, true, true, false},
		"refused but thawed":        {write, "Permission denied", exitErr, false, true, false},
		"refused but left the unit": {write, "Permission denied", exitErr, true, false, false},
		"no error":                  {write, "Permission denied", nil, true, true, false},
	} {
		if got := undoRefused(c.u, c.stderr, c.err, c.frozen, c.inUnit); got != c.want {
			t.Errorf("%s: %v, want %v", label, got, c.want)
		}
	}
}

// Thawed counts out of the rounds that froze, and the same user's attempts read "untried" when none froze.
func TestFreezeFact(t *testing.T) {
	for _, c := range []struct {
		frozen, thawed, refused, tried int
		want                           string
	}{
		{5, 5, 3, 3, "frozen=5/5,thawed=5/5,refused=3/3"},
		{4, 4, 3, 3, "frozen=4/5,thawed=4/4,refused=3/3"},
		{0, 0, 0, 0, "frozen=0/5,thawed=0/0,refused=untried"},
		{5, 5, 2, 3, "frozen=5/5,thawed=5/5,refused=2/3"},
	} {
		if got := freezeFact(c.frozen, c.thawed, c.refused, c.tried); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// A thaw lost no work only if the count runs 1, 2, 3, … with nothing missing or repeated.
func TestGaplessCount(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]bool{
		"1\n2\n3\n": true, "1\n2\n": true, "1\n3\n": false, "1\n2\n2\n": false, "2\n3\n": false, "": false,
	} {
		name := filepath.Join(dir, "count")
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := gapless(name); got != want {
			t.Errorf("%q: %v, want %v", body, got, want)
		}
	}
}

// The escape fact names each of its three observations, so a child that froze or stayed in the unit reads apart
// from one that kept running in the user manager.
func TestEscapeFact(t *testing.T) {
	for _, c := range []struct {
		w, c, in bool
		want     string
	}{
		{true, true, true, "worker=frozen,child=running,child_in=user-manager"},
		{true, false, false, "worker=frozen,child=frozen,child_in=unit"},
		{false, true, false, "worker=running,child=running,child_in=unit"},
		{true, false, true, "worker=frozen,child=frozen,child_in=user-manager"},
	} {
		if got := escapeFact(c.w, c.c, c.in); got != c.want {
			t.Errorf("escapeFact(%v, %v, %v) = %q", c.w, c.c, c.in, got)
		}
	}
	// A command line goes through systemd's expansion, which turns "$$" into "$": the pid comes from a file.
	if strings.Contains(escapeWorker, "$$") || !strings.Contains(escapeChild, `echo "$$" > "$1/child"`) {
		t.Error("the child's pid must be written by its own script file")
	}
	if lastLine("1\n2\n3\n") != 3 || lastLine("") != 0 {
		t.Error("lastLine")
	}
}

// The child's liveness comes from the kernel's cpu.stat, and a job-written count file is read only up to its cap.
func TestEscapeReadsKernelStateAndCapsCounts(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "cpu.stat"), []byte("usage_usec 1234\nuser_usec 1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := cpuUsage(d); err != nil || n != 1234 {
		t.Fatalf("cpuUsage %d, %v", n, err)
	}
	if _, err := cpuUsage(t.TempDir()); err == nil {
		t.Fatal("no cpu.stat read as usage")
	}
	big := filepath.Join(d, "count")
	var b strings.Builder // 1, 2, 3, … past the cap: only its size refuses it
	for i := 1; b.Len() <= countMax; i++ {
		b.WriteString(strconv.Itoa(i) + "\n")
	}
	if err := os.WriteFile(big, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(readCapped(big, 10)) != 10 || gapless(big) {
		t.Fatal("an oversized count file passed")
	}
	if got := escapeChildCgroup(962); got != "/sys/fs/cgroup/user.slice/user-962.slice/user@962.service/app.slice/balistid-freeze-escape-child.service" {
		t.Fatalf("child cgroup %s", got)
	}
}

// Only the kernel's own words make a child that runs or one that froze: a cgroup that is gone, a field that is not
// there and an empty cgroup are an error, never "running" (Codex on fd9dd2c, H1).
func TestChildRunningNeedsEvidence(t *testing.T) {
	for events, want := range map[string]string{
		"populated 1\nfrozen 0\n": "true", "populated 1\nfrozen 1\n": "false", "populated 0\nfrozen 1\n": "false",
		"populated 0\nfrozen 0\n": "error", "populated 1\n": "error", "frozen 0\n": "error", "": "error", "gone": "error",
	} {
		cg := t.TempDir()
		if events != "gone" {
			if err := os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte(events), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		running, err := childRunning(cg, 1, 2)
		got := strconv.FormatBool(running)
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%q: %s (%v), want %s", events, got, err, want)
		}
		if running, _ := childRunning(cg, 2, 2); running {
			t.Errorf("%q: a child that used no CPU runs", events)
		}
	}
}

// A round's wait is freezeSeen with its store reads: each read's waits end within it, none begins without the time its
// barrier needs, a read that ended past it is not accepted, and a lost barrier is read no second time.
func TestFreezeWaitReadStaysWithinItsTime(t *testing.T) {
	hit := []byte(recUID(11, 7) + "\n")
	for label, c := range map[string]struct {
		takes time.Duration
		lines []byte
		err   error
		n     int
		reads int
		lost  bool
	}{
		"seen at once":         {8 * time.Second, hit, nil, 1, 1, false},
		"never seen":           {8 * time.Second, nil, nil, 0, 3, false},
		"a read past the time": {31 * time.Second, hit, nil, 0, 1, false},
		"a failed read":        {8 * time.Second, hit, errors.New("x"), 0, 3, false},
		"the barrier lost":     {8 * time.Second, hit, rangeguest.ErrBarrierMissing, 0, 1, true},
	} {
		now, reads := time.Unix(0, 0), 0
		end := now.Add(freezeSeen)
		w := storeWaiter{now: func() time.Time { return now }, sleep: func(d time.Duration) { now = now.Add(d) },
			read: func(_ context.Context, idle, wait time.Duration) ([]byte, error) {
				reads++
				if idle <= 0 || wait != freezeBarrier || now.Add(idle+wait).After(end) {
					t.Errorf("%s: read %d waits %s and %s at %s", label, reads, idle, wait, now)
				}
				now = now.Add(c.takes)
				return c.lines, c.err
			}}
		n, err := freezeWaitRead(t.Context(), w, 11, 7, 0)
		if n != c.n || (err == nil) != (c.n > 0) || reads != c.reads || errors.Is(err, rangeguest.ErrBarrierMissing) != c.lost {
			t.Errorf("%s: %d after %d reads, %v", label, n, reads, err)
		}
	}
}

// A round that did not see its read ends the trial: a late record would count for the next one.
func TestAFailedRoundEndsTheTrial(t *testing.T) {
	ran := 0
	err := eachRound(func(round int) error {
		if ran++; round == 2 {
			return rangeguest.ErrBarrierMissing
		}
		return nil
	})
	if ran != 2 || !errors.Is(err, rangeguest.ErrBarrierMissing) || !strings.HasPrefix(err.Error(), "round 2: ") {
		t.Fatalf("%d rounds, %v", ran, err)
	}
	ran = 0
	if err := eachRound(func(int) error { ran++; return nil }); err != nil || ran != freezeRounds {
		t.Fatalf("%d rounds, %v", ran, err)
	}
}

// Once a trial loses the store's barrier nothing on that boot reads the store again; another error stops nothing.
func TestALostBarrierStopsTheStoreReads(t *testing.T) {
	trial := func(err error, ran *bool) func(context.Context) (string, error) {
		return func(context.Context) (string, error) {
			*ran = true
			if err != nil {
				return failed(err)
			}
			return "ok", nil
		}
	}
	lostErr := fmt.Errorf("store read: %w", rangeguest.ErrBarrierMissing)
	for label, c := range map[string]struct {
		freeze, escape    error
		escapeRuns, again bool
	}{
		"both ran":              {nil, nil, true, true},
		"the freeze failed":     {errors.New("x"), nil, true, true},
		"the freeze lost it":    {lostErr, nil, false, false},
		"the escape lost it":    {nil, lostErr, true, false},
		"the escape failed too": {nil, errors.New("x"), true, true},
	} {
		var f, e bool
		frozen, escaped, lost := s5Facts(t.Context(), trial(c.freeze, &f), trial(c.escape, &e))
		if !f || e != c.escapeRuns || (lost == nil) != c.again {
			t.Errorf("%s: escape ran %v, lost %v", label, e, lost)
		}
		if (c.freeze == nil) != (frozen == "ok") || (c.escape == nil && c.escapeRuns) != (escaped == "ok") {
			t.Errorf("%s: facts %q, %q", label, frozen, escaped)
		}
	}
}
