# Status

Updated: 2026-12-09 by claude/opus-5.5 (#373 and #374 on the host, S4 in the range, S5 measured as a draft; fetch and sign in the bundle)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29: Laurel
writes one rotated file that no user can read, and 30 of 30 probes found their session. S2's decoys (ADR 0085, 0087,
`acceptance/4.toml`): live since the 2026-12-08 22:42 boot (c008394, ADR 0094), 11 rules, "started" on the phone.
Persistence (ADR 0097) is in shadow from the same boot, its 8 startup-file locks hold. S3 is measured, not built.
`python3 tools/ci/status.py` shows this file. Its parts:
| Part | Does | State |
|---|---|---|
| Sensor (ADR 0004, 0083) | auditd + Laurel record kernel events | on the host since 2026-11-29: one rotated Laurel file with the session's id, readable by a group with no member |
| Range (0009, 0010, 0018-0021, 0028) | VM that boots the image and self-tests every pull request | runner retired (ADR 0093, #350; still installed at 2c09799, its host files wait for the root cleanup); the self-test reads a random decoy with four verdicts, caught, caught, quiet, quiet (ADR 0095, #370, #375); draft #376 measures a freeze in the VM until the S2 gate |
| Detection judge (0009 point 7, 0076, 0077) | verdicts from a job's records, rules as data | on `main`, code-owned; gates B1 and B2 met; nothing is added to it before the roadmap |
| Collector, store, shard (0005, 0007, 0013, 0016, 0017, 0029) | Laurel's records into sealed SQLite shards | on `main`, frozen (ADR 0076); off the host's events path since 2026-11-29, stays in the range image |
| Ledger, relay, Pi witness (0006, 0026, 0027, 0030-0032) | signed log, cosigned off the host | on `main`; frozen (ADR 0076 point 5) |
| Installer, CLI (0048, 0053, 0058, 0068) | signed install of a component; `balistid status` | on `main`; recorder reinstalled 2026-11-29 with ADR 0083's bundle; the judge component is gone (0089); this branch ships the maintainer's fetch and sign step in the decoy bundle (ADR 0100) |
| Host judge (0074, 0082, 0089) | the recorder's state and the users' execs from the sealed store | retired (ADR 0089): ran once on 2026-11-28, the probes missed; the installed copy (not enabled) leaves in the root cleanup after the S2 gate |
| Decoys (0085, 0087, 0094) | a read of a decoy key file to the phone over ntfy, a daily test | live since 2026-12-08 22:42 (c008394); a labelled reader's reads share one window (ADR 0090) |
| Persistence (0097, 0099) | writes to startup files, user units, autostart, authorized_keys and key reads to the phone, in shadow; startup files locked | shadow since 2026-12-08 22:42; a create that found the file is logged only (#373, reinstall 2026-12-09 11:25); another program and parent inside a window are named, up to 3 (#374, 86dffc7, reinstall 12:27) |

## Done in the last sessions
- 2026-12-09: #373 (644f90a) installed 11:25 without a reboot: 21 EEXIST records logged only, 0 bwrap messages.
  #374 (86dffc7) installed 12:27: the lock test's tee and bash got their own named messages. #375 merged (2d22a2d):
  the range's decoy shows caught, caught, quiet, quiet. Draft #376: a freeze in the VM held 5/5 and the same user's
  three undos failed (v1 from the touch 3/5, over 10 s with the range's store wait); the host's latency is unmeasured.
- 2026-12-08: one install of c008394 (#361 persistence, #368 locks, #370, #371 live): two installer passes, RC=0,
  15 persistence targets, 8 locks; after the boot 16 persistence and 11 decoy rules, "started" without shadow.
  auditd's state read (2026-12-08 17:29): plugin queue overflow detected = yes, 10 "queue to plugins is full".

## Next step
1. This branch: the maintainer approves, then a decoy reinstall; from the next one on, balistid-fetch-sign is one command.
2. 2026-12-15 S2 gate: auditd's queue (q_depth) read before any reboot; #366 decided; #376 merges or closes (question 7).
3. The persistence shadow week counts from #373's reinstall, 2026-12-09 11:25 (own alarms over 2 a day = redesign).

## Open decisions (maintainer)
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6).
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
