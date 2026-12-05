# 0093 — Retire the host runner

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (by approving this change; the leader decided on 2026-12-04 that the runner goes now, and only the
  rest of the range and the recorder wait for S2 gate decision E)
- Agent: claude/opus-5.5
- Supersedes ADR 0011 (the runner itself; internal/rangejob and the range stay). Amends ADR 0058: the component
  `runner` is gone.

## Context

The host runner (internal/rangerun, cmd/balistid-runner, deploy/runner, ADR 0011 and 0058) ran agents' jobs and
evidence runs in the range from a timer every 15 minutes. The range is frozen until S2; the runner installed at
2c09799 reads nothing, and its last agent result is from 2026-11-23. Decoy trials are to run in range-kvm's self-test
on every pull request (gate question 7), so nothing needs a runner on the maintainer's machine. It is about 5 500 lines
of code that runs as its own users under root's units, with the widest unit of the host (no NoExecPaths, it runs
bwrap and QEMU).

## Decision

1. The runner's code goes: internal/rangerun, cmd/balistid-runner, deploy/runner, the component `runner` of
   balistid-install and tools/ci/release.py, its CI build and bundle, and its CODEOWNERS and owned-gate roots.
2. The installer keeps every check the runner's tests guarded that other components share (units, signatures,
   redirected or writable paths, tmpfiles lines and directories, the state directory, rename-only replacement): those
   tests now run on the decoy and the recorder. The maintainer-owned directories, which only the runner had, go
   from the shared checks. Measured on the branch: the installer's tests went 88, then 101 with the ported tests,
   then 85 (one added for a mutant only the runner's tests had killed); its statement coverage 89.4 % before and
   89.5 % after.
3. The recorder's audit rules no longer leave the runner's binary out of the trees, and the guest's quiet check
   follows them: a runner still on the host is then recorded, not silent.
4. Kept, as they still read what the installed runner left: tools/ci/status.py's runner row, cmd/balistid-lab and
   internal/detect (the pilot's results, ADR 0078 and 0079), and docs_budget's entries for the removed paths, which
   `--range` reads against older trees until this merges (as with the judge, ADR 0089).

## Alternatives considered

- Keep the runner frozen and installed: it costs nothing while it reads nothing, but it is the widest unit on the
  host and its code still asks for review with every installer change.
- Remove only the host install and keep the code: the code then rots unbuilt, and the component would install a
  release nobody tests.

## Consequences

- On the host, the maintainer runs the removal (never rm, everything moved to an archive outside the audited state
  tree, /var/lib/balistid). The tick timer is off since 2026-12-04 17:42 (the maintainer's
  `systemctl disable --now balistid-runner-tick.timer`; the journal shows no tick since). After the merge the binary,
  the three units, /etc/tmpfiles.d/balistid-runner.conf (it recreates /var/lib/balistid/results at every boot),
  /etc/sysusers.d/balistid-runner.conf, /var/lib/balistid-runner, /var/lib/balistid/results and the maintainer-owned
  /var/lib/balistid/inbox and /objects, which no installer check reads any more; then the user balistid-runner, the
  group balistid-agents and the maintainer's membership in it. With `-e 2`, the rules without the runner's never
  rule load at the boot after the recorder's next reinstall.
- Follow-ups (docs_budget's runner entries left on 2026-12-05): tools/ci/seccomp_exec.py with
  BALISTID_REQUIRE_SECCOMP_TEST (they served only rangerun's tripwire test); status.py's runner row once the host is
  archived; whether cmd/balistid-lab stays; internal/rangejob's request parser and the range code only the runner
  called (removed after the S2 gate's range decision); the runner exemptions left in internal/collector/cpu_test.go
  and the empty EXECUTING skip in the noexec checks; THREAT_MODEL rows T31 and T35-T37 and acceptance/0.toml's runner
  memory metrics, which still describe the runner as live.
- No range evidence is recorded until a later decision names how (range-kvm stays advisory, ADR 0028).
