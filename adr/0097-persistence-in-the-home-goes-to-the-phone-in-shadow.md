# 0097 — Persistence writes and key reads in the home go to the phone, in shadow

- Status: proposed (accepted when merged with the maintainer's approval, after the S2 gate of 2026-12-09)
- Date: 2026-12-06
- Decided-by: jvc0n (2026-12-06: "Draft ve stínu" after the pilot; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 (what the decoy service reports); numbers in `acceptance/5.toml`.

## Context

The decoys see a search for keys. They do not see what an agent or an intruder does next to stay: a line in a shell
startup file, a user unit, an autostart entry, a key in authorized_keys, or a read of the real private key. The
pilot (Balistid/balistid-blue#360, a throwaway runner) ran each of these from a script and from the user's own tool:
auditd rules with `perm=wa` (`perm=r` for the key), read through Laurel with the host's config, recorded 8 of 8 with
the event 12 to 14 ms after the action's start; Falco 0.45.2's default rules alerted on none (its own control fired).
auditd was quiet on none of the twins either: a rule sees the write, not the intent.

## Decision

1. The installer writes `01-balistid-persist.rules` from the user's home alone, when it differs: `-F path=` with
   `perm=wa` for eight shell startup files and authorized_keys, `-F dir=` for the three user unit directories in the
   home and `~/.config/autostart`, and an open of either ABI for each `~/.ssh/id_*` private key (`perm=r` would add
   every stat, kernel 7.3.6). One key per technique, `balistid-decoy-persist-<technique>`, so the decoy service's
   marker passes them and their gaps. A FIFO, link or over-long listing at `~/.ssh` refuses the install before a write.
2. The decoy service sends "shadow: persistence <technique> by <program> (from <parent>)": the program and the parent
   are Laurel's `exe` and `SPAWNED_BY.exe`, printable ASCII, at most 80 bytes. One ten-minute window per technique
   and program, counted and resumed like a decoy's; at most 12, an ended empty one reused, then one shared per technique.
   A `CONFIG_CHANGE` that removes a persistence rule is "shadow: persistence rule removed <technique>".
3. Nothing passes by program, a key read by ssh or git neither: a process chooses its exe and its parent (ADR 0090).
4. Shadow until the maintainer's own edits are counted for seven days; more than 2 a day means redesign before live.

## Alternatives considered

- Existing tool: Falco https://falco.org: its default rules caught 0 of the pilot's 8; own rules would add a root
  eBPF daemon, kernel-coupled (ADR 0004: 0.45.0 failed on 7.2.7), for what auditd already records.
- Existing tool: auditd and Laurel https://github.com/threathunters-io/laurel: on the host already (ADR 0004, 0083); chosen.
- A pass for the user's tools by exe: a silent path for anything that runs as bash, cp or ssh.
- The rules in the decoys' file: the installer refuses a reinstall whose decoy rules differ from its state.

## Consequences

- The maintainer's own edits alarm; the message's program and parent are the only hint and both can be forged.
- `dir=` and `path=` need absolute paths when loaded, so a project's agent settings and git hooks (written freely
  inside the lab's sandboxes) are not watched; cron is left out (PAM refuses the user's crontab on the host).
- A changed rules file loads at the next boot (`-e 2`); a key made after the install is unwatched until reinstall,
  and the installer says a restart suffices only when the last boot loaded both files.
- Bound (HIGH, for the gate): it covers an actor who does not study the rules; a renamed ancestor of a watched path
  or a path absent at boot is silent, and the daily test proves the decoys' rules only. The kernel does not say which
  inode a `dir=` rule tagged, so no inode check closes it; extending the daily probe with a failed write-open on each
  watched path would.
- Unwatched: `~/.local/bin` first on PATH, `environment.d`, `~/.ssh/rc` and `config`, `~/.gitconfig`, logout files.
  Two programs sharing their first 77 bytes share a window and a name.
- Persistence messages carry a program path, which `acceptance/4.toml`'s `message_carries_path` counts for decoy
  messages only: this change merges after that week.
