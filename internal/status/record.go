package status

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"time"
)

// RecordFile is Laurel's file on the host (ADR 0083): its directory's mode shows the file's time to every user.
const RecordFile = "/var/log/laurel/audit.log"

// RecordPart names the record's freshness among the parts of `balistid status record`.
const RecordPart = "record"

// RecordMaxAge is how old the file may be and still count without a probe: a host that runs anything writes
// to it every few seconds, and the status light has judged it by this limit since ADR 0083.
const RecordMaxAge = 120 * time.Second

const (
	probeBinary  = "/usr/bin/true"
	probeTimeout = 2 * time.Second
	probePoll    = 250 * time.Millisecond
	probePolls   = 20 // 5 s for the probe's own record to reach the file
)

// RecordSources are where CheckRecord reads the record; RecordHost reads this host's.
type RecordSources struct {
	Units func(ctx context.Context, names []string) ([]UnitState, error)
	Stat  func() (fs.FileInfo, error)
	Now   func() time.Time
	Probe func(ctx context.Context) error
	Sleep func(ctx context.Context, d time.Duration) error
}

// RecordHost reads auditd's unit, the time of RecordFile and runs the probe on this host.
func RecordHost() RecordSources {
	return RecordSources{
		Units: ShowUnits,
		Stat:  func() (fs.FileInfo, error) { return os.Lstat(RecordFile) },
		Now:   time.Now,
		Probe: func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			return probeCommand(ctx).Run()
		},
		Sleep: sleep,
	}
}

// probeCommand is one exec the audit rules record: a fixed binary with no argument and no environment.
func probeCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, probeBinary)
	cmd.Env = []string{}
	return cmd
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // the caller's context
	case <-t.C:
		return nil
	}
}

// CheckRecord answers whether the host is recording now: auditd runs and Laurel's file was written within
// RecordMaxAge, or is written within 5 s of an exec of its own. Anything it cannot read is UNKNOWN, never OK.
func CheckRecord(ctx context.Context, src RecordSources) Result {
	u := units[slices.IndexFunc(units, func(u Unit) bool { return u.Name == "auditd.service" })]
	unit := Part{Name: u.Name, State: Unknown, Detail: "systemd did not answer", Hint: "systemctl status " + u.Name}
	if states, err := src.Units(ctx, []string{u.Name}); err == nil && len(states) == 1 {
		unit = unitPart(u, states[0])
	}
	parts := []Part{unit, recordPart(ctx, src)}
	return Result{SchemaVersion: SchemaVersion, OK: parts[0].State == OK && parts[1].State == OK, Parts: parts}
}

func recordPart(ctx context.Context, src RecordSources) Part {
	const hint = "auditd or Laurel stopped writing; systemctl status auditd.service; journalctl -u auditd.service"
	unknown := func(detail string) Part { return Part{Name: RecordPart, State: Unknown, Detail: detail, Hint: hint} }
	first, age, err := recordTime(src)
	if err == nil && fresh(age) {
		return Part{Name: RecordPart, State: OK, Detail: fmt.Sprintf("written %d s ago", int(age.Seconds()))}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return unknown(err.Error())
	}
	if perr := src.Probe(ctx); perr != nil {
		return unknown("the probe did not run: " + perr.Error())
	}
	for range probePolls {
		if serr := src.Sleep(ctx, probePoll); serr != nil {
			return unknown("stopped while waiting for the probe")
		}
		var mtime time.Time
		mtime, age, err = recordTime(src)
		switch {
		// Unchanged, the file only looks fresh because the clock stepped back during the wait (T22).
		case err == nil && fresh(age) && !mtime.Equal(first):
			return Part{Name: RecordPart, State: OK, Detail: "written after a probe"}
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return unknown(err.Error())
		}
	}
	p := Part{Name: RecordPart, State: Fail, Hint: hint}
	switch {
	case err != nil:
		p.Detail = "missing, even after a probe: " + RecordFile
	case age < 0:
		p.Detail = fmt.Sprintf("dated %s in the future, not changed by a probe", (-age).Round(time.Second))
	default:
		p.Detail = fmt.Sprintf("silent for %d min, even after a probe", int(age.Minutes()))
	}
	return p
}

// recordTime is when the file was written and how long ago by the wall clock; a file that is not a regular one is
// refused.
func recordTime(src RecordSources) (time.Time, time.Duration, error) {
	fi, err := src.Stat()
	if err != nil {
		return time.Time{}, 0, err
	}
	if !fi.Mode().IsRegular() {
		return time.Time{}, 0, fmt.Errorf("%s is not a regular file", RecordFile)
	}
	return fi.ModTime(), src.Now().Sub(fi.ModTime()), nil
}

// fresh is a time within RecordMaxAge; one in the future, a clock stepped back, proves nothing (T22).
func fresh(age time.Duration) bool { return age >= 0 && age <= RecordMaxAge }
