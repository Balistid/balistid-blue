# 0085 — Decoys on the host report a read to the phone, in shadow first

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-01
- Decided-by: jvc0n (2026-12-01: the roadmap's step S2 in session, the plan approved; this change by approving it)
- Agent: claude/opus-5.5
- The host's first detection (R9, R10): step S2 of the roadmap the maintainer approved on 2026-11-27. Point 3 amended by
  ADR 0102 (the test's checks also run quietly every quarter hour).

## Context

The host records every exec with the session's id in one rotated Laurel file (ADR 0083), and nothing on the host
tells anyone when something reads what it should not. An agent or an intruder that searches a home for keys reads
files no legitimate process opens on purpose. A decoy key turns that read into a fact the record already carries.
auditd and Laurel record the read; no existing tool on the host turns it into a message: `lab-notify` posts to a
public ntfy topic written in a script every process of the maintainer's user can read, so an agent could read or
forge its messages.

## Decision

1. The install draws the names of three to five decoy key files in the maintainer's home and the place of one test
   decoy under a directory only root and the service reach. The list of names stays with root: it is in the generated
   audit rules (`-a always,exit -F path=<decoy> -F perm=r -k balistid-decoy`, root-only, locked by `-e 2`, so a change
   needs a reboot) and in the service's state, nowhere the maintainer's user reads.
2. A service, `balistid-decoy`, under its own system user in the group `balistid-read` (ADR 0083: a reader's unit takes
   it), reads Laurel's file and matches it with the lab's matching code in `internal/detect`, made shared for this.
   A match is "the rule hit an event", not a lab verdict. The service sends the message itself over HTTPS, never through
   a subprocess, so the channel's secret is in no exec record and no `/proc` entry. A message carries the decoy's number
   and the word "shadow", no path and no content.
3. Once a day the service reads the test decoy through a short child whose arguments carry a unique number, and sends
   "test passed" only when that number is in the record, in the match and in the message; otherwise "test failed".
   Each real decoy is checked, without following links, to be the same file of the same owner; a changed one fails
   the test. Silence is not "fine": a missing daily message is noticed by the maintainer only; a watcher off the host
   comes later (ADR 0034).
4. Shadow until the gate after seven days: every message says "shadow", and the numbers are `acceptance/4.toml`.
   The status light gets no line (the maintainer: the light comes last).
5. The phone channel, chosen by the maintainer on 2026-12-01: a long random ntfy.sh topic drawn at install and known
   only to the service (free; holds while the topic does not leak); a reserved topic (paid) or an own server were not.

## Alternatives considered

- `lab-notify` as the channel: readable and forgeable by every process of the user.
- `-w` watches: deprecated by `man auditctl`; `-F path= -F perm=r` is the current form.
- Decoys named in the repository or a config the user reads: an agent would learn which files to avoid.
- Waiting for an off-host witness before any message: the first useful alert would wait for the Pi.
- Existing tool: Canarytokens https://canarytokens.org: it fires on a network callback when a stolen key is used, not on the read on this machine, and its alert passes Thinkst's server; a Canarytoken can still be a decoy's content.

## Consequences

- The main source of empty alerts is the legitimate reader of a home (backup, indexing, `rg` across it, an agent
  searching it), which is also the class worth catching; the first version cannot tell them apart, hence shadow and
  a table of who touched which decoy.
- Who read a decoy is only as good as the process tree: a process without an exec is known by its start time, so the
  chain to a session breaks there (ADR 0083), and the session's id is a label, not proof.
- An agent with root, or one that never reads the decoys, is not seen; one that deletes or swaps a decoy fails the test.
- Revert: a pull request removing the service, its unit, the generated rules and this file; on the host the previous
  bundle and a reboot.
