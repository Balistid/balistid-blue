# 0104 — A stranger gets decoys only, over a sensor component beside the frozen recorder

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-14
- Decided-by: jvc0n (this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0056 point 1 (nobody else installs floor 0), ADR 0068 point 1 (the bootstrap runs `recorder`) and
  ADR 0076 point 6 (K1 and K2 do not run); fulfils ADR 0056 point 3. This is not K1 of ADR 0040: the commercial
  line stays ended, and its floor-0 bar (point 4) does not bind `sensor`; point 7 below is its bar.

## Context

Product's stage A (2026-12-13, two runs on a clean Arch cloud image): no stranger reaches the decoys from the signed
bundles. The bootstrap installs only the frozen recorder (ADR 0076); the one path ran through the retired judge (ADR
0089), 11 steps and 2 reboots, and `balistid status` then says NOT OK. The decoy service reads Laurel's file, which
only the recorder configured. The sensor is only auditd's and Laurel's configuration (ADR 0004): no new daemon (R9).

## Decision

1. **Direction.** Blue goes to people as a tripwire: fake key files that tell the phone which program read one, with
   a quiet check of its own path every 15 minutes (ADR 0102). It is not built into a watcher of the watchers.
2. **Decoys only.** Arch Linux, amd64. No startup-file locks (ADR 0099), no persistence watch (ADR 0097), no recorder,
   no switch: the decoy component reads the rules file under it. Over `sensor` it opens, stats, lists and locks
   nothing in the home but the decoys it draws, and writes no persistence rules and no lock; over the recorder it
   does what it did. Only root-owned files a finished install wrote decide; a host with both, or neither, is refused.
3. **A `sensor` component beside the frozen recorder** (ADR 0076 holds): auditd's control rules, Laurel's plugin and
   config, `allowed_signers` and the installer; no daemon, user, CLI or `auditd.conf` of Blue's. It refuses the
   recorder, a Laurel config it did not write, an `audit.rules` augenrules did not write, any `.prev`, and rules in `rules.d` no install wrote.
   Then `/usr/local/lib/balistid/balistid-install decoy`, one reboot. io_uring stays on, with no `-e 2` and no
   `audit=1` (3 of 3 VM boots without it recorded a decoy read within 60 s); the rules set the backlog themselves.
4. **Silence.** Over `sensor`, which records no exec, `SilenceLimit` is off and the state carries the mode; ADR 0102's
   check every 15 minutes proves the path.
5. **io_uring is measured before any release** (the Lab, n >= 3): decoy rules only; plus an io_uring openat rule per
   decoy; io_uring off. If the second records the read, the installer writes that rule; else the limit is said first.
6. **Removal:** `balistid-install remove decoy` (ADR 0103), after an installed cage's own remove (ADR 0105), also takes the
   sensor's files, `balistid-read` and what `made` lists; auditd stays enabled, the plan says; a moved decoy fails it.
7. **The bar**, on a clean Arch image from the published files and text only: every step in the text; at most 7 steps
   and 1 reboot; `cat` of a decoy logs "decoy: touched" with the program within 60 s; 60 idle minutes give 0 "record
   silent" and 0 "check failed"; no persistence rules, lock or immutable file; remove and reboot leave no difference
   beyond the image's noise; at most 1 causeless ring a day over 7 days. No stranger release is signed before a
   cross-review GO over `internal/install` and `internal/decoy` with 0 open HIGH and Codex MED 5, 7, 9, 10 closed.
8. **Order and stop.** The question to the people goes out on the maintainer's word. Remove merged, sensor in review,
   sensor merged only after at least 1 named yes, a stranger release signed under point 7, installs when the people
   are ready, the check 7 days after the install (2 named people, the service active and not removed, at most 1
   causeless ring a day). Stop: 0 yes of at least 10 asked by 2026-12-27; a failed check, until one decision ADR.
9. **Status and texts:** no `balistid` CLI (it checks the recorder): `systemctl is-active balistid-decoy`. README.md and
   SECURITY.md change with the release to say what a stranger gets and its limits.

## Consequences

- Limits, first in the install text: only reads of the fake files are seen; a read through io_uring may not be
  (point 5); without `-e 2` a rule removed and put back between two checks is never seen; a reader's parent is named
  only while it runs; blind up to 15 minutes and 60 s after an outage; the user's own backup, search or file dialog
  rings; the ntfy server reads the messages; no update command; no outside audit.
- A stranger's machine gets auditd's rules, Laurel as its plugin, decoys in the home and one service under its own
  user; the kernel command line and `auditd.conf` stay. The phone gets a program and its parent, never a path or a
  file's content (ADR 0101). The bootstrap refuses once an installer exists, so the maintainer's host is not
  affected and an update path for strangers is still open.
- The maintainer's hand work: this approval, about 5 more, 2 FIDO signatures per release, the messages to 2 people,
  the day-7 check. Nobody saying yes by 2026-12-27 stops the stranger build, and that is acceptable.
