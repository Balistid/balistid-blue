# Status

Updated: 2026-12-02 by claude/opus-5.5 (the decoy service's OOM was Go reading a 13 MB /etc/hosts; unit fix not yet installed)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29: Laurel
writes one rotated file that no user can read, and 30 of 30 probes found their session. S2's decoys (ADR 0085, 0087,
`acceptance/4.toml`): installed from c7b36f8 and 780253f on 2026-12-02, 11 rules loaded after the reboot; the service was
OOM-killed at its first lookup and is stopped by hand until this pull request is installed.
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
| Decoys (0085, 0087) | a read of a decoy key file to the phone over ntfy, a daily test, in shadow | installed 2026-12-02 from c7b36f8, then 780253f (#336), stopped: OOM; fix in this pull request, unverified until installed |

## Done in the last sessions
- This pull request: Go's own resolver read the host's 13 MB `/etc/hosts` blocklist at the first lookup, 93 MiB of
  heap against MemoryMax 64M (sandbox reproduction); the unit makes it unreadable, so DNS answers (1 MiB). #336 (780253f), installed
  and not the cause: the service decodes only Laurel's decoy key field, at most 256 KiB.
- Install day 2026-12-02: judge and decoy from c7b36f8, RC 0; after the reboot `s2-decoy-check` RC 3: rules 11 of 11,
  audit locked, ACL set, the service in an OOM loop.
- #334: `balistid-install decoy`, the daily proof of each decoy's rule, the decoy bundle; root no longer touches the
  home's ACL. #333: `balistid-decoy`, ADR 0087. #332: the pilot's data moved to the lab repository (ADR 0086).

## Next step
1. Install this decoy bundle (sign, then `balistid-install decoy`; the reinstall keeps the rules, no reboot), start
   the service by hand, check it holds and that "shadow: started" reaches the phone; then seven days of shadow.
2. `plugin_queue_overflow`: auditd's state read as root after 2026-12-07 18:44 (#327).
3. After the shadow week: the installer's untested mutants (a fault seam, `run()` taking a config).

## Open decisions (maintainer)
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6).
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
