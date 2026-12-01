# Status

Updated: 2026-12-01 by claude/opus-5.5 (S2's decoys: the service merged, its install built, nothing on the host yet)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29: Laurel
writes one rotated file that no user can read, and 30 of 30 probes found their session. S2's decoys (ADR 0085, 0087,
`acceptance/4.toml`): the service is on `main` (#333), its install is in this pull request; nothing runs on the host.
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
| Decoys (0085, 0087) | a read of a decoy key file to the phone over ntfy, a daily test, in shadow | service on `main` (#333); `balistid-install decoy` in this pull request; not installed |

## Done in the last sessions
- This pull request: `balistid-install decoy <dir> <user>` draws the decoys and the topic, writes the state and the
  rules and enables the unit; a reinstall keeps them. It prints the maintainer's own `setfacl` for the home. The
  daily test now proves each decoy's rule. CI bundles the decoy component; `internal/decoy` and `cmd/balistid-decoy` become code-owned.
- #333: `balistid-decoy`, its unit and user, ADR 0087. #332: the pilot's data moved to the lab repository (ADR 0086).
- #331: ADR 0085, `acceptance/4.toml` and T42. #329: `balistid status record` (not installed yet).

## Next step
1. After the merge: `balistid-install verify decoy <dir>`, one signed install as root, its printed `setfacl` as the
   maintainer, `getfacl -p ~` shows `user:balistid-decoy:--x`, a reboot, `auditctl -l` holds three rules per decoy and
   two for the test decoy (the open rule with `-S` and `path=` is not loaded anywhere yet), "test passed" on the
   phone; then seven days of shadow.
2. `plugin_queue_overflow`: auditd's state read as root after 2026-12-07 18:44 (#327).

## Open decisions (maintainer)
- Approve this pull request (owned: CODEOWNERS, the installer, the decoy service, `deploy/decoy`, gates, T42) and
  ADR 0087 point 2, changed here: open and write rules instead of `perm=rwa`, so `ls -l` of the home is no record.
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6).
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
