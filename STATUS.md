# Status

Updated: 2026-12-15 by claude/opus-5.5 (the decoys' new names, so that GNOME opens none when it lists the home; the cage merged)

## Where we are

Floor 0 (recorder) is frozen unmet (ADR 0076). Step 1 of S2 (ADR 0083) runs on the host since 2026-11-29: Laurel
writes one rotated file that no user can read, and 30 of 30 probes found their session. S2's decoys (ADR 0085, 0087,
`acceptance/4.toml`): live since the 2026-12-08 22:42 boot (c008394, ADR 0094), 11 rules, "started" on the phone.
Persistence (ADR 0097) is in shadow from the same boot, its 8 startup-file locks hold. S3 is measured, not built.
`python3 tools/ci/status.py` shows this file. Its parts:
| Part | Does | State |
|---|---|---|
| Sensor (ADR 0004, 0083) | auditd + Laurel record kernel events | on the host since 2026-11-29: one rotated Laurel file with the session's id, readable by a group with no member |
| Range (0009, 0010, 0018-0021, 0028) | VM that boots the image and self-tests every pull request | runner retired (ADR 0093, #350; still installed at 2c09799, its host files wait for the root cleanup); the self-test reads a random decoy (ADR 0095, #370) |
| Detection judge (0009 point 7, 0076, 0077) | verdicts from a job's records, rules as data | on `main`, code-owned; gates B1 and B2 met; nothing is added to it before the roadmap |
| Collector, store, shard (0005, 0007, 0013, 0016, 0017, 0029) | Laurel's records into sealed SQLite shards | on `main`, frozen (ADR 0076); off the host's events path since 2026-11-29, stays in the range image |
| Ledger, relay, Pi witness (0006, 0026, 0027, 0030-0032) | signed log, cosigned off the host | on `main`; frozen (ADR 0076 point 5) |
| Installer, CLI (0048, 0053, 0058, 0068) | signed install of a component; `balistid status` | on `main`; recorder reinstalled 2026-11-29 with ADR 0083's bundle; the judge component is gone (0089) |
| Host judge (0074, 0082, 0089) | the recorder's state and the users' execs from the sealed store | retired (ADR 0089): ran once on 2026-11-28, the probes missed; the installed copy (not enabled) leaves in the root cleanup after the S2 gate |
| Decoys (0085, 0087, 0094) | a read of a decoy key file to the phone over ntfy, a daily test | live since 2026-12-08 22:42 (c008394); the host runs 5b1a55f; #393 draws names GNOME does not open (ADR 0090 point 4) and reaches a host by `remove decoy` and an install |
| Persistence (0097, 0099) | writes to startup files, user units, autostart, authorized_keys and key reads to the phone, in shadow; startup files locked | shadow since 2026-12-08 22:42; a create that found the file is logged only (#373, 644f90a, reinstall 2026-12-09); another program inside a window is named (#374, 86dffc7) |
| Cage (0105) | an agent as a separate account the maintainer freezes, kills and cleans; root script, installed only on request | on `main` (#391, 82f984c) with a passing VM proof; parked, on no host: the maintainer works with agents outside it; its network layer (#392) is not built |

## Done in the last sessions
- 2026-12-11: #378 fixes the locks and the pairs, #379 takes the send off the reader (ADR 0100).
- 2026-12-15: #391 merged (the cage, then parked). On the host a file dialog rang 3 times in two days; #393 takes the
  cause away. From a change of a watched file to the service's line took 0.45 to 0.98 s there (3 events).

## Next step
0. #393: the maintainer approves; then a signed bundle, Product's VM gate on the host's own sequence (old installer,
   `remove decoy`, install, one reboot), and that sequence on the host. No reboot before it: the host's state has no fsid.
1. #390 (the sensor for a stranger): onto the new `main`, after Product's run of its remove.
2. The persistence shadow week counts from #373's reinstall (own alarms over 2 a day = redesign). GNOME Clocks rewriting
   its own autostart entry made 16 of 43 messages from 13 to 15 December: settle it before the shadow ends.
3. 2026-12-15: auditd's queue (q_depth) read before any reboot; #366 (where an alarm's process connected) decided.

## Open decisions (maintainer)
- Run `verify` from a clean checkout and sign the results tag (ADR 0077 point 6).
- #202 (default caps) and #240 (other rules files) wait with the frozen recorder (ADR 0076).
