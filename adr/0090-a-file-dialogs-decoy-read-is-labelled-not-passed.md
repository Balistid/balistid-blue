# 0090 — A file dialog's read of a decoy is labelled, not passed

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (by approving this change)
- Agent: claude/opus-5.5
- Amends ADR 0085 (the decoy's message). Amended by ADR 0100: a window per decoy, the texts.

## Context

On 2026-12-03 at 15:00:04 to 15:00:12, decoys 1 and 2 were read three times each by
`/usr/lib/xdg-desktop-portal-gtk`, the desktop's file dialog, while the maintainer uploaded photos; Laurel's SYSCALL
record named the executable, pid and uid. Live, every file dialog that opens a folder holding a decoy raises an
alarm the maintainer cannot tell from a theft at a glance.

## Decision

1. A decoy read whose SYSCALL `exe` is exactly `/usr/lib/xdg-desktop-portal-gtk`, `-gnome` or `-kde` (or that path
   with the kernel's " (deleted)" after an upgrade) alarms as "file dialog read decoy N (did you just open a file?)";
   `/usr/bin/nautilus` (2026-12-04 23:15) as "file manager read decoy N (did you just browse your files?)". The
   lists are fixed in the code.
2. A labelled reader lists a folder and touches each decoy in it, so its reads of every decoy share one ten-minute
   window of its own (amended 2026-12-08): the first goes out at once, the rest are counted into the window's end
   ("file dialog read 2 more times"). It never mutes or delays the first message, and carries no path.
3. Searches (rg, grep, find, an indexer) get no label: a search of the home is what a thief does first.
4. (Added 2026-12-15.) An install draws only names that end in `.bak` or `.old`. GNOME opens a file it lists when the
   name does not settle its type: measured through GIO with the stock MIME database, it opened 9 of the 12 endings
   drawn before and none of these, and its indexer's extractor, which reads plain text, opened none either. A MIME
   package that claims `*.bak` as another type too brings the opens back: alarms, not silence. A dialog raised 3
   alarms on the maintainer's desktop from 13 to 15 December. No reader passes: what opens a decoy still alarms. A
   reinstall keeps the old names. `remove decoy` takes both, from a state that records each decoy's identity (ADR
   0103); an install then draws the new, with a new topic for the phone, the service's traverse to give and a reboot.

## Alternatives considered

- Existing tool: Laurel's SYSCALL record https://github.com/threathunters-io/laurel: it already carries `exe`; the label reads it, no new sensor.
- A pass for the portal: any process of the user can open a file dialog over D-Bus (the FileChooser portal), and the
  portal then reads the decoys itself; a pass would make that a silent path, at the moment the maintainer clicks
  "Open" in a dialog someone else opened.
- No label: every file dialog then reads as a possible theft.

## Consequences

- The label is a question, not proof. A thief gets it by driving the portal over D-Bus (a dialog appears on the
  screen), or invisibly by forging `exe`: a process in its own user and mount namespace can bind-mount any binary at
  the portal's path, and audit records that path. Nothing in the record tells them apart: the parent and the title
  are the process's own too. The label misleads only when the maintainer did just open a file at that moment.
- A thief who picks files by an exact ending (`*.pem`, `*.key`, `*_rsa`, `*.json`) no longer opens a decoy, where 9 of
  the 12 endings drawn before met such a pattern. One who looks for `*key*` or `*token*`, or reads the whole home, does.
- Distributions that put the portal under /usr/libexec get no label.
- A new portal executable (another desktop) alarms without the label until it is added here.
- A read by a forged portal or file manager inside a real one's window is counted, not sent at once, and so is a
  file manager a thief starts on the home (`nautilus ~`): the first read alarms at once, labelled; the count at the
  window's end names no decoy, only the journal's `decoy: touched` lines do.
