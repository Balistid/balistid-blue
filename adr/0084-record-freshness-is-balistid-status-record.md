# 0084 — Record freshness is `balistid status record`; the status light calls it

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-11-30
- Decided-by: jvc0n (2026-11-30: the plan of step 8a in session, approved; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0083 point 5 (where the record's freshness is checked).

## Context

ADR 0083 point 5 put the check whether the host still records into the maintainer's status light, outside this
repository: Laurel's file missing, or older than 120 s and not changed by an exec of the light's own, is red. That
check has no test in CI and nobody but the maintainer can install it, yet it is the only signal that the record
went silent, the first act in the shape of sabotage Blue can see (T25). On 2026-11-30 the host wrote the file
several times a second and 30 of 30 probes reached it (ADR 0083).

## Decision

1. `balistid status record [--json]` answers, without privilege, whether the host records now: auditd's unit as
   `balistid status` reads it, and Laurel's file `/var/log/laurel/audit.log` by its time only (the directory's mode
   shows it to everyone; T6 holds). The command runs one exec of `/usr/bin/true` (absolute path, no argument,
   empty environment) and waits up to 5 s for the file's time to change to one 0 to 120 s ago; a time alone never
   counts, so the wall clock does not decide alone (T22). Missing, silent or dated ahead after that is FAIL, with
   how long; what it cannot read (a refused stat, not a regular file, a probe that did not run) is UNKNOWN, never
   OK (R6). Exit codes as `balistid status`: 0 OK, 1 not OK, 2 usage.
2. `balistid status` (floor 0) does not change; on the host it stays FAIL by design (ADR 0083, Consequences).
3. The status light calls `/usr/local/bin/balistid status record --json` by that root-owned path, never through
   PATH, allows it at least 15 s (systemctl 5 s, probe 2 s, wait 5 s) and is red when the answer is not OK, or the
   command is missing, fails or times out. That change lives with the light, outside this repository, and the
   maintainer installs it.

## Alternatives considered

- `balistid status` choosing floor 0 or the recorder by which units are enabled: a broken floor 0 with a disabled
  collector would read as the recorder and be judged by the file alone, a check firing less often unseen.
- A mode marker written by the install: new root code in the installer for one bit.
- The file's time only, the probe left to the light: after a resume from suspend the file is old on a working
  host; the probe is what tells a silent recorder from a stale time.
- Leaving it in the light until a second user exists: the host's only truth signal would stay without a test.

## Consequences

- OK means Laurel writes, not that nothing is lost: an auditd queue overflow or kernel drops with Laurel alive stay
  OK (T4); auditd's own counters need root (`acceptance/3.toml`, `plugin_queue_overflow`).
- It shows that something writes the file, not what: only root and `_laurel` write it (ADR 0083), so a writer that
  is not Laurel, or Laurel without the rules' events, means root is already lost (ADR 0076 point 5).
- The light's state still lies where the maintainer's agents can write (ADR 0083, Consequences): an agent can
  freeze or fake the light, not this command's answer. Closing that directory to the sandbox is the next wall step.
- The probe adds one exec to the record on every call; the light calls it every 3 minutes.
- Revert: a pull request removing `internal/status/record.go`, its test and the command, and the light's call
  back to its own check.
