# 0100 — Alerts leave beside the reader, loudest first, in the maintainer's words

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-11
- Decided-by: jvc0n (2026-12-09: alerts simple and good, or he will ignore them; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 and 0094 (the messages), 0090 (the readers' window), 0097 (texts; a key read by SSH's own programs).
  Amended by ADR 0101 (English, a fixed title).

## Context

The decoy service sent each message from the loop that reads Laurel's file. ntfy takes 1 to 9 s a message, so a read of
a decoy behind a burst of persistence messages reached the phone after 63 to 72 s, over the 60 s of `acceptance/5.toml`
(Codex on #374 and #378). Every message sounded the same and spoke the rules' words ("shadow: persistence rc"), so the
maintainer read them last. A labelled reader's one window over all decoys hid the first read of another (Codex on #371).

## Decision

1. The reader queues messages; one send at a time runs beside it. The loudest leaves first, the oldest of its loudness;
   a louder one stops a quieter send under way, which waits again (the phone may show it twice). All windows, counts and
   the cursor stay the reader's. 64 messages wait at most; past that the quietest, newest is given up, logged, and
   fails the next daily test. While one poll reads a long stretch a message may leave once a second.
2. ntfy's priority says how a message sounds, never whether it is sent: high (rings) a program at a decoy or at the SSH
   key; default (a sound) a labelled reader at a decoy, SSH's own programs at the key, a gap, a failed daily test; low
   (no sound) a write to a watched place, on trial until its gate, every count, the start and a passed test.
3. SSH's own programs are `/usr/bin/ssh`, `ssh-add`, `ssh-agent`, `ssh-keygen` and `/usr/lib/gcr-ssh-agent`, by the
   record's `exe` (the kernel's " (deleted)" after an upgrade aside), never the name a process gives itself. Their reads
   have a window of their own, so they use up none of the names another program's read of the key needs.
4. A labelled reader has a window per decoy. Reads of several decoys by one process that still wait are one message. A
   count opens no window, so the first occurrence after it has its own message.
5. The text is short plain Czech: what, who, where, and what to do if it was not the maintainer. A persistence message
   says "Zkouška" in place of shadow. A path, a program and its name are the process's own: they show as letters,
   digits and `._/~+@-`, cut at 60, 40 and 16 bytes with a "…" at the cut. The size change and the command of ADR 0097
   point 3 leave the message. `acceptance/4.toml` lists what a message may carry. The daily test shows its nonce's first
   8 digits.
6. A stop sends what waits for 5 s more. What is left goes into the cursor: an alert as its window's label and count, as
   loud, without its program, which no cursor carries (`acceptance/5.toml`); a daily test's result only as a message
   not sent, which fails the next test.
7. The journal keeps the rules' words as `event`, a program in it as recorded, at most 80 bytes, with `priority` and
   `waited_ms`; a decoy's touch names its exe, comm, parent, ids, its reader's class and whether it was counted. The
   gates' numbers are counted from these.

## Alternatives considered

- Existing tool: ntfy https://docs.ntfy.sh/publish/: its priorities are used; its queue is on the server, past the slow post.
- Several sends at once: order and the cursor's account of what is owed become guesses.
- SSH's own programs without a sound (this ADR's first draft): a path a process can forge would silence it (Codex, #379).
- Ringing for them too: every push of the maintainer's rings, and he stops listening.

## Consequences

- A program's path is no proof of it: one bind-mounted over an SSH program's or a reader's path in a user namespace, or
  a library loaded into the real ssh, gets a sound in place of the ring, never silence. The
  maintainer accepts this with the pull request (2026-12-11): the key's reads sound as before it.
- Equally loud messages leave one after the other: eight at 9 s a send take 72 s, over `acceptance/5.toml`'s 60 s, as
  before this change. The first loud one is out within one send.
- While ntfy does not answer, a message is tried for up to 42 s and then again at its window's end, ten minutes later.
- The cap of four names in ten minutes counts a name when it is queued. After an outage the names of two windows may leave
  together, five within seconds, as before this change.
