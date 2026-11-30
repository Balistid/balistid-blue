# 0083 — On the host Laurel writes one rotated file that carries the session's id

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-11-29
- Decided-by: jvc0n (2026-11-29: the plan of step 1 of S2 in session, approved; this change by approving it)
- Agent: claude/fable-5.2
- Amends ADR 0076 point 1 (the host's recorder changes) and carries out ADR 0082 point 8.

## Context

ADR 0082's judge read the store on 2026-11-28: the host's recorder has stored no sensor record since 2026-11-24,
auditd's queue to Laurel overflowed on 2026-11-25, and the maintainer's status light stayed green, because it skips
a check whose file is missing. The process tree built afterwards assigned about an eighth of the runs to an agent.
Every command Claude Code starts carries `CLAUDE_CODE_SESSION_ID`. Laurel v0.8.2 writes a rotated file with read
groups itself (`[auditlog]` `file`, `size`, `generations`, `read-groups`) and logs chosen variables of a process
that still lives when its event is handled (`execve-env`). A trial in an emulated VM on 2026-11-29, the product's
rules and configuration with only the changes below, at 60 execs a second: 30 of 30 probes in the file in both
runs, 18 and 21 with the id in their own record, the rest through their parent's record; nothing lost.

## Decision

1. On the host Laurel writes `/var/log/laurel/audit.log`, rotated at 512 MiB with 40 generations (about 20 GiB,
   29 hours at the 16.7 GiB a day of the hour after the reboot, an upper bound), readable by the group
   `balistid-read`, which has no member (as auditd's log group, ADR 0038: a later reader's unit takes it), and logs
   `CLAUDE_CODE_SESSION_ID` beside the two it logged, set by `deploy/laurel/host.toml` in the recorder's bundle.
2. The range keeps `deploy/laurel/config.toml` and the collector's socket: the lab does not change.
3. The collector, the ledger and auditstat, whose only reader was the collector, leave the events' path on the
   host: the recorder's install still writes their files (ADR 0076 point 2) and enables only auditd; nothing under
   `/var/lib/balistid` is removed.
4. The maintainer runs two things by hand, named here against R8 as ADR 0082 point 7 names the judge's start:
   before the install, which refuses while a unit of the recorder runs, `systemctl disable --now` on its four
   units; and, before the reboot, the install of the freshness check below. The probes of `acceptance/3.toml` are
   counted, within 12 hours of their run, by a command the maintainer runs as root that prints counts only.
5. Freshness is checked by the status light the maintainer already runs, outside this repository: a file that is
   missing or older than the check's limit, and stays so after an exec of the check's own, means red, with how
   long the record has been silent. No new unit, timer or daemon (R9): auditd, Laurel and that light carry it.
6. `acceptance/3.toml` holds the numbers; below 29 on the host the assignment goes back to a decision.

## Alternatives considered

- Repairing the collector's path: it is frozen (ADR 0076), and the canary that should have said so died with it.
- Process labels (`label-exe`, `propagate-labels`) alone: they say "under an agent", not which session.
- A new unit that watches the file: one more thing that can stop silently; the light already runs every 3 minutes.
- An uninstall in the installer for the collector and ledger: new root code for two commands run once.
- Adding the maintainer's user to the read group: every agent of that user would then read all users' command
  lines for as long as the file keeps them (T6).

## Consequences

- The raw stream stays closed to A1 (T6): the file's group has no member, and the light reads only the file's time,
  which the directory's mode shows to everyone. A reader of the records needs its own unit and decision.
- A record without the id and without a recorded parent that has it is not assigned; one under another session's
  id is a miss. A parent started before Laurel has no record, and Laurel reads the id from `/proc/<pid>/environ`
  only as it handles the exec: on the host 28 of 30 probes had exited by then and matched through their parent.
  A process can also rewrite or drop that variable: the id is a label, not proof.
- `balistid status` on the host reports the stopped collector; the light is the host's truth about the record,
  against a silent failure only: its state lies where the maintainer's agents can write, so one that holds its
  lock or rewrites its file freezes or fakes it. Closing that directory to the sandbox is the next wall step.
- Revert: a pull request restoring the bundle's mapping and enable list and removing this file, `host.toml` and
  `acceptance/3.toml`; on the host the previous bundle and a reboot. `THREAT_MODEL.md` may hold 127 lines (R10).
