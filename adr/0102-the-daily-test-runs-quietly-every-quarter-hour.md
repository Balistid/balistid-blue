# 0102 — The daily test's checks run quietly every quarter hour

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-13
- Decided-by: jvc0n (this change by approving it; the lead's task of 2026-12-13 from Product's note on silence)
- Agent: claude/opus-5.5
- Amends ADR 0085 point 3 and ADR 0087 point 4: the daily test and its message stay; a quiet check runs between them.

## Context

The daily test proves the whole path, kernel to auditd to Laurel to the service, and each decoy's and persistence
target's rule, once a day at 11:00 UTC. Between two tests a stopped auditd, a Laurel that no longer writes, a removed
rule or a swapped tree is found only at the next 11:00, up to a day later. `SilenceLimit` (60 s) catches a Laurel file
that gets no byte at all, which holds on a host that records every exec, and only there. Product's note (stage B,
"TICHO.md", variant c) asked for the test's checks on a shorter interval that sends nothing while they pass.

## Decision

1. A drawn 10 to 20 minutes (`BeatEvery` 15, `Jitter` from crypto/rand, anew at each start) on the monotonic clock
   after the last test's or check's start, the service runs the daily test's checks: the same probe, nonce, proofs and
   causes, so a process that swaps a tree between checks cannot know when to put it back (defence in depth; the attack
   is out of T43's model, 2026-12-14). The daily test keeps 11:00 UTC: a drawn time skipped a day's report. A suspend counts no time towards the next
   check (Go's monotonic clock is CLOCK_MONOTONIC): it comes at most a beat of awake time after resume. The daily test
   keeps its hour and goes first; a check running at 11:00 puts it off until the check ends (at most the 60 s wait).
2. A check that passes sends nothing and writes one journal line at Info, its result. Its start and proofs are Debug,
   so 96 checks a day do not bury the rest. A check that fails sends "test failed <nonce> <causes>", the daily test's event, titled "Watch check
   FAILED", once per set of causes the phone got: the same set at the next check sends nothing, another set does, and
   after a passing check or any daily test, or a send that failed, the same set is sent again; a failure the phone
   accepts only after one of those leaves no memory. One still waiting at a stop is owed to the next daily test.
3. A check names only its own causes. The gaps, the unsent messages and the restart stay for the daily test, which a
   quiet pass would otherwise use up; acceptance/4's daily "test passed" with that day's number is unchanged.
4. Records the probe makes are its proofs, never alerts: a check adds no persistence write to acceptance/5's count.

## Alternatives considered

- Existing tool: auditd's own `-e` and `auditctl -s` report that the kernel audits, not that a rule fires or that
  Laurel and the service read it; systemd's watchdog restarts a hung service, not a blind one.
- A message for each pass: the phone would sound 96 times a day.
- A heartbeat file the service writes under its own rule: proves the record path, not the decoys' rules, and makes the
  service a writer the judge must pass.
- Turning `SilenceLimit` off on a host without exec rules (variant c's other half): no such install exists in Blue;
  it lands with the first one.

## Consequences

- A blind service is found within 20 minutes and 60 s instead of up to a day; an outage shorter than the beat that
  ends before the next check, and a blindness the probe's own reads do not share, still pass.
- Per check about 25 audit events (one probe exec, the test decoy, each decoy, each persistence target present; an
  estimate, not measured), about 2 400 a day, and one probe process. To measure in Lab.
- A failure that lasts sends once; the daily test still names it every day. A gap that delays the probe's records is
  its own message and may also fail the check: one fault can sound twice.
- The probe runs inside the service's tick, as the daily test's did, for at most its 10 s timeout, under the 60 s silence.
  A probe or stat that hangs on a hard mount holds the loop, and the check cannot say so (no watchdog on the unit).
- T42 and acceptance do not yet carry the 15 min bound or a count of false "Watch check FAILED": the maintainer's call.
