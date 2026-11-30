# Status

Updated: 2026-11-30 by claude/opus-5.5 (step 1 of S2 measured on the host; the light's metric kept missed)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29 and was
measured after the reboot on 2026-11-30: Laurel writes one rotated file that no user can read, and 30 of 30 probes
found their session. Floor 1's pilot is valid as a test of the instrument (gate B2); it compares no models.
`python3 tools/ci/status.py` shows this file. Its parts:
| Part | Does | State |
|---|---|---|
| Sensor (ADR 0004, 0083) | auditd + Laurel record kernel events | on the host since 2026-11-29: one rotated Laurel file with the session's id, readable by a group with no member |
| Range, runner (0009-0011, 0018-0021, 0028) | VM where agents run jobs; the runner exports each job's records | installed at 2c09799; `range-kvm` self-tests every pull request; keeps the collector's socket |
| Detection judge (0009 point 7, 0076, 0077) | verdicts from a job's records, rules as data | on `main`, code-owned; gates B1 and B2 met; nothing is added to it before the roadmap |
| Collector, store, shard (0005, 0007, 0013, 0016, 0017, 0029) | Laurel's records into sealed SQLite shards | on `main`, frozen (ADR 0076); off the host's events path since 2026-11-29, stays in the range image |
| Ledger, relay, Pi witness (0006, 0026, 0027, 0030-0032) | signed log, cosigned off the host | on `main`; frozen (ADR 0076 point 5) |
| Installer, CLI (0048, 0053, 0058, 0068) | signed install of a component; `balistid status` | on `main`; recorder reinstalled 2026-11-29 with ADR 0083's bundle, judge 2026-11-28 |
| Host judge (0074, 0082) | the recorder's state and the users' execs from the sealed store | on `main` (#322), ran once on the host |

## Done in the last sessions
- #326, `acceptance/3.toml` on the host after the reboot: probes 30 of 30, met (2 with the id in
  their own record, 28 through their parent; the id is a label, ADR 0083 Consequences); raw stream opened by the
  user 0 of 18 generations, no group member, met; the light following the record 1 of 2, missed (Laurel wrote
  from the install on, so the file was never missing; kept). Volume as root: 16.7 GiB a day over the first 0.93 hours,
  an upper bound; 20 GiB holds about 29 hours. Exec records 58 %, the service manager's mounts 26 %.
- #325: fixed keys for the content_key test, whose random ones gitleaks missed now and then.
- #323, step 1 of S2: merged and installed on the host on 2026-11-29.

## Next step
1. `plugin_queue_overflow`: auditd's state read as root after 2026-12-07 18:44 and before a planned restart (#327).
2. The record's freshness as `balistid status record` (one ADR, one release, one root install).
3. Then the wall: the light's state closed to the sandbox, then which blocking tool (roadmap, track S). Cutting
   the volume's top sources is a rules change of its own, after seven days of numbers.

## Open decisions (maintainer)
- Approve #327 (owned path: `acceptance/`) and this pull request, which keeps `host_light_follows_record` missed
  with no ADR rewrite; its stale case gets a test later (Laurel stopped in a VM, the light must leave green).
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6); at most 7 runner jobs before.
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
