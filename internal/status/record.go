package status

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"time"
)

// RecordFile is Laurel's file on the host (ADR 0083): its directory's mode shows the file's time to every user.
const RecordFile = "/var/log/laurel/audit.log"

// RecordPart names the record's freshness among the parts of `balistid status record`.
const RecordPart = "record"

// RecordMaxAge bounds the time of a write that counts: the status light has judged the file by this limit since
// ADR 0083, and a write the probe caused is seconds old.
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
func RecordHost() RecordSources { return recordHost(RecordFile) }

// recordHost reads path without following a link: a symlink there is refused, not read through.
func recordHost(path string) RecordSources {
	return RecordSources{
		Units: ShowUnits,
		Stat:  func() (fs.FileInfo, error) { return os.Lstat(path) },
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

// CheckRecord answers whether the host is recording now: auditd runs and Laurel's file changes within 5 s of an
// exec of its own, to a time within RecordMaxAge. Anything it cannot read is UNKNOWN, never OK.
func CheckRecord(ctx context.Context, src RecordSources) Result {
	unit := Part{Name: auditdUnit.Name, State: Unknown, Detail: "systemd did not answer",
		Hint: "systemctl status " + auditdUnit.Name}
	if states, err := src.Units(ctx, []string{auditdUnit.Name}); err == nil && len(states) == 1 {
		unit = unitPart(auditdUnit, states[0])
	}
	parts := []Part{unit, recordPart(ctx, src)}
	return Result{SchemaVersion: SchemaVersion, OK: parts[0].State == OK && parts[1].State == OK, Parts: parts}
}

// recordPart asks for a write rather than trusting the file's time, so the wall clock never decides alone (T22):
// a clock stepped back can make an old time look recent, not make it change.
func recordPart(ctx context.Context, src RecordSources) Part {
	const hint = "auditd or Laurel stopped writing; systemctl status auditd.service; journalctl -u auditd.service"
	unknown := func(detail string) Part { return Part{Name: RecordPart, State: Unknown, Detail: detail, Hint: hint} }
	first, age, err := recordTime(src)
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
		case err == nil && !mtime.Equal(first) && age >= 0 && age <= RecordMaxAge:
			return Part{Name: RecordPart, State: OK, Detail: "written within 5 s of a probe"}
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return unknown(err.Error())
		}
	}
	p := Part{Name: RecordPart, State: Fail, Hint: hint}
	switch {
	case err != nil:
		p.Detail = "missing, even after a probe: " + RecordFile
	case age < 0:
		p.Detail = fmt.Sprintf("not written within 5 s of a probe; dated %s ahead", (-age).Round(time.Second))
	default:
		p.Detail = fmt.Sprintf("not written within 5 s of a probe; last written %s ago", age.Round(time.Second))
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
