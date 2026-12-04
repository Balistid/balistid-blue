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

1. A decoy read whose SYSCALL `exe` is exactly `/usr/lib/xdg-desktop-portal-gtk`, `-gnome` or `-kde` alarms as
   before, and its message adds "(file dialog: did you just open a file?)". The list is fixed in the code.
2. Only a message that reports that read alone carries the label; a window's count of held reads may mix readers and
   carries none. The label never mutes, delays or merges a message, and it carries no path.
3. Searches (rg, grep, find, an indexer) get no label: a search of the home is what a thief does first.

## Alternatives considered

- Existing tool: Laurel's SYSCALL record https://github.com/threathunters-io/laurel: it already carries `exe`; the label reads it, no new sensor.
- A pass for the portal: any process of the user can open a file dialog over D-Bus (the FileChooser portal), and the
  portal then reads the decoys itself; a pass would make that a silent path, at the moment the maintainer clicks
  "Open" in a dialog someone else opened.
- No label: every file dialog then reads as a possible theft.

## Consequences

- A thief who drives the portal gets the label too; the message says "did you", it never says "harmless".
- A new portal executable (another desktop) alarms without the label until it is added here.
