# 0101 — Phone messages are English, with a fixed title and two lines

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-13
- Decided-by: jvc0n (2026-12-13: "ať je balistid v EN … je přece pro všechny"; the texts "co nejlepší, krátké, stručné,
  informativní a užitečné"; the wording left to the lead, this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0100 point 5 (the text). Nothing else of ADR 0100 changes: queue, priorities, windows, the journal's words.

## Context

ADR 0100 made each message one short Czech sentence, as the agent read the maintainer's wish for simple alerts; the
wish was about simple words, not the language. Balistid is for anyone, and its code, installer and journal are English.
A message had no title: the phone showed the topic's name above a long sentence, and the advice "tell Claude" fits one
user only.

## Decision

1. Every message is English. ntfy's `Title` header says what happened in at most 40 printable ASCII characters, what a
   locked phone shows whole. A title is words fixed in the code and numbers (a decoy's, a count's), never a program, a
   file or anything a record carries, so no process writes into a header. A longer list of decoys falls back to words.
2. The body has at most two lines: who and where ("~/.zshrc by tee (from bash)."), then the one thing to do. A program,
   its own name and a file are shown as ADR 0100 point 5 shows them, cut at 24, 16 and 28 bytes (a file at its front, so its name stays), its parent at 16; the
   journal's `event` keeps them as recorded, up to 80 bytes.
3. The text never says a program is an agent: a process chooses its path and its parent's (ADR 0090). A read of a decoy
   or of the SSH key says "Not you? Stop your agent (Ctrl+C).", the likeliest actor and the quickest move; a change to a
   startup place says what to do with that file.
4. Counts, gaps and the daily test keep their title and say the rest in the body; a failed test names its parts and
   the command that shows the causes. What is still in shadow (a persistence write, a read of the SSH key, a removed
   watch) starts its body with "Trial alert.", in place of "Zkouška", as `acceptance/5.toml` asks; its title does not.

## Alternatives considered

- Existing tool: ntfy https://docs.ntfy.sh/publish/: its `Title` header is used; markdown and tags are not, as a
  process's words would need escaping in more places.
- A language switch: no user asked for another language (YAGNI).
- The program's name in the title: shorter to read, but a process would choose part of a header.

## Consequences

- A title says what kind of thing happened, never which program: two different programs at one decoy show the same
  title, and the body tells them apart.
- Names on the phone are shorter than before: a long path ends in "…" sooner; the journal has it whole.
- The daily test's parts and the gap's causes are fixed English words; the journal's causes stay as they were.
