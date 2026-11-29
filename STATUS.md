# Status

Updated: 2026-11-29 by claude/fable-5.2 (step 1 of S2: the host's record as one rotated Laurel file, ADR 0083)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). The host judge ran once on 2026-11-28 (ADR 0082): the host's
recorder has stored no sensor record since 2026-11-24, its store sits at the cap, and the maintainer's status
light stayed green; the probes of `acceptance/2.toml` missed. Floor 1's pilot is valid as a test of the instrument
(gate B2); it compares no models. `python3 tools/ci/status.py` shows this file. Its parts:
| Part | Does | State |
|---|---|---|
| Sensor (ADR 0004, 0083) | auditd + Laurel record kernel events | on the host in version A, blind; this branch has Laurel write one rotated file with the session's id, not installed |
| Range, runner (0009-0011, 0018-0021, 0028) | VM where agents run jobs; the runner exports each job's records | installed at 2c09799; `range-kvm` self-tests every pull request; keeps the collector's socket |
| Detection judge (0009 point 7, 0076, 0077) | verdicts from a job's records, rules as data | on `main`, code-owned; gates B1 and B2 met; nothing is added to it before the roadmap |
| Collector, store, shard (0005, 0007, 0013, 0016, 0017, 0029) | Laurel's records into sealed SQLite shards | on `main`, frozen (ADR 0076); leaves the events' path on the host with ADR 0083, stays in the range image |
| Ledger, relay, Pi witness (0006, 0026, 0027, 0030-0032) | signed log, cosigned off the host | on `main`; frozen (ADR 0076 point 5) |
| Installer, CLI (0048, 0053, 0058, 0068) | signed install of a component; `balistid status` | on `main`; recorder installed 2026-11-14, judge 2026-11-28 |
| Host judge (0074, 0082) | the recorder's state and the users' execs from the sealed store | on `main` (#322), ran once on the host |

## Done in the last sessions
- This pull request, step 1 of S2 (ADR 0083, `acceptance/3.toml`): `deploy/laurel/host.toml`, which the recorder's
  bundle now carries; the read group `balistid-read` with no member (T6 holds). A trial in an emulated VM on
  2026-11-29 found 30 of 30 probes in the file in both runs, 18 and 21 with the id in their own record.
- #322, step S1 (ADR 0082): `balistid-judge` and its `view`; installed and run on the host on 2026-11-28.
- e141cb8, gate B2: the pilot's report, `lab/results/2026-11-27-pilot.json`.

## Next step
1. The maintainer approves and merges this, disables the recorder's four units by hand (ADR 0083 point 4),
   installs `recorder` from a signed bundle and the freshness check into the status light, and reboots.
2. An agent reads the light before and after, tries to open Laurel's file, and runs the 30 probes of
   `acceptance/3.toml` from a real session; the maintainer's command counts them within 12 hours.
3. Then the wall: the light's state closed to the sandbox (ADR 0083, Consequences), then which blocking tool,
   measured on the escape list in a local VM (roadmap, track S).

## Open decisions (maintainer)
- Approve this pull request (owned paths: `deploy/`, `acceptance/`, `tools/ci/`, `internal/install/`).
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6); at most 7 runner jobs before.
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
