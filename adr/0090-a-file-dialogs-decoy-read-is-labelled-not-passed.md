# 0090 — A file dialog's read of a decoy is labelled, not passed

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (by approving this change)
- Agent: claude/opus-5.5
- Amends ADR 0085 (the decoy's message).

## Context

On 2026-12-03 at 15:00:04 to 15:00:12, decoys 1 and 2 were read three times each by
`/usr/lib/xdg-desktop-portal-gtk`, the desktop's file dialog, while the maintainer uploaded photos; Laurel's SYSCALL
record named the executable, pid and uid. Live, every file dialog that opens a folder holding a decoy raises an
alarm the maintainer cannot tell from a theft at a glance.

## Decision

1. A decoy read whose SYSCALL `exe` is exactly `/usr/lib/xdg-desktop-portal-gtk`, `-gnome` or `-kde` (or that path
   with the kernel's " (deleted)" after an upgrade) alarms as before, and its message adds "(file dialog: did you
   just open a file?)". The list is fixed in the code.
2. Only a message that reports that read alone carries the label; a window's count of held reads may mix readers and
   carries none, so a dialog's read that ends a window no tick sent is counted without it. The label never mutes or
   delays a message, and it carries no path.
   Amended 2026-12-05 (false alarms, gate S2): `/usr/bin/nautilus` (the file manager, which read decoys 1 and 2 on
   2026-12-04 23:15) is labelled the same way, "(file manager: did you just browse your files?)". A labelled read of
   another decoy by the same process (pid, exe and uid) inside the window its labelled read opened joins that window
   and is named in its end message ("also decoy 2"), so one episode is 2 messages, not 4. Every other read, a
   thief's sweep by one process included, sends at once as before. The joined decoys are kept in the cursor. Cost:
   a labelled reader's later decoys arrive up to 10 minutes late in one line whose count mixes decoys; a window
   opens only on a message that went out; Laurel's process event id, when present, keeps a recycled pid out.
3. Searches (rg, grep, find, an indexer) get no label: a search of the home is what a thief does first.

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
- Distributions that put the portal under /usr/libexec get no label.
- A new portal executable (another desktop) alarms without the label until it is added here.
