# Status

Updated: 2026-12-05 evening by claude/opus-5.5 (runner gone; range decoy check #354 drafted; #355, #356 merged)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29: Laurel
writes one rotated file that no user can read, and 30 of 30 probes found their session. S2's decoys (ADR 0085, 0087,
`acceptance/4.toml`): in shadow since 2026-12-02 22:32:59, reinstalled 2026-12-04 17:38 from 8c99544 (#340), 11 rules, "shadow: started" on the
phone; the shadow week ends about 2026-12-09. S3 (unmentioned activity) was measured and is not built (architect).
`python3 tools/ci/status.py` shows this file. Its parts:
| Part | Does | State |
|---|---|---|
| Sensor (ADR 0004, 0083) | auditd + Laurel record kernel events | on the host since 2026-11-29: one rotated Laurel file with the session's id, readable by a group with no member |
| Range (0009, 0010, 0018-0021, 0028) | VM that boots the image and self-tests every pull request | runner retired (ADR 0093, #350; still installed at 2c09799, its host files wait for the root cleanup) and its dead range code removed (#355); draft #354 (ADR 0095) makes the self-test read a random decoy, green, merges only if gate E keeps the range |
| Detection judge (0009 point 7, 0076, 0077) | verdicts from a job's records, rules as data | on `main`, code-owned; gates B1 and B2 met; nothing is added to it before the roadmap |
| Collector, store, shard (0005, 0007, 0013, 0016, 0017, 0029) | Laurel's records into sealed SQLite shards | on `main`, frozen (ADR 0076); off the host's events path since 2026-11-29, stays in the range image |
| Ledger, relay, Pi witness (0006, 0026, 0027, 0030-0032) | signed log, cosigned off the host | on `main`; frozen (ADR 0076 point 5) |
| Installer, CLI (0048, 0053, 0058, 0068) | signed install of a component; `balistid status` | on `main`; recorder reinstalled 2026-11-29 with ADR 0083's bundle; the judge component is gone (0089) |
| Host judge (0074, 0082, 0089) | the recorder's state and the users' execs from the sealed store | retired (ADR 0089): ran once on 2026-11-28, the probes missed; the installed copy (not enabled) leaves in the root cleanup after the S2 gate |
| Decoys (0085, 0087) | a read of a decoy key file to the phone over ntfy, a daily test, in shadow | in shadow since 2026-12-02 22:32:59; 8c99544 since 2026-12-04 17:38: a read while the service was stopped arrived after its start |

## Done in the last sessions
- 2026-12-05 evening: #355 removed the range code only the runner called (deadcode 23 to 10); #356 makes
  docs_budget refuse invisible characters raw in source files (it found two in our tests). Gate pages prepared.
- 2026-12-05: the daily test passed, all three rules seen; reads by relative name and via /proc/self/fd alarm.
- 2026-12-04 17:38: decoys reinstalled from 8c99544, #340's cursor criterion met. #346: a file dialog's read is
  labelled (ADR 0090). #344: the host judge retired (ADR 0089). #342: the R9 gate (ADR 0088).

## Next step
1. The shadow week to about 2026-12-09. Until the decoys run live only what leads there is built.
2. `plugin_queue_overflow`: auditd's state read as root after 2026-12-07 18:44 (#327).
3. At the S2 gate: rg touched all three decoys (attribution or placement); the recorder's sensor config moving to
   the decoy component (decision E); the range keeps a decoy check in its self-test (recommended).

## Open decisions (maintainer)
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6).
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
