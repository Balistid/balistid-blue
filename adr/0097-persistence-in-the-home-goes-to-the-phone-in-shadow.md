# 0097 — Persistence writes and key reads in the home go to the phone, in shadow

- Status: proposed (accepted when merged with the maintainer's approval, after the S2 gate of 2026-12-09)
- Date: 2026-12-06
- Decided-by: jvc0n (2026-12-06: "Draft ve stínu" after the pilot; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 (what the decoy service reports); numbers in `acceptance/5.toml`. Amended by ADR 0100 (the texts, SSH's own programs).

## Context

The decoys see a search for keys. They do not see what an agent or an intruder does next to stay: a line in a shell
startup file, a user unit, an autostart entry, a key in authorized_keys, or a read of the real private key. The
pilot (Balistid/balistid-blue#360, a throwaway runner) ran each of these from a script and from the user's own tool:
auditd rules with `perm=wa` (`perm=r` for the key), read through Laurel with the host's config, recorded 8 of 8 with
the event 12 to 14 ms after the action's start; Falco 0.45.2's default rules alerted on none (its own control fired).
auditd was quiet on none of the twins either: a rule sees the write, not the intent.

## Decision

1. The installer writes `01-balistid-persist.rules` from the user's home alone, when it differs: `-F path=` with `perm=wa`
   for eight shell startup files and authorized_keys, `-F dir=` for `~/.config/{systemd,environment.d,autostart}` and
   `~/.local/share/{systemd/user,dbus-1}`, and an open of either ABI for each `~/.ssh/id_*` private key (`perm=r` would add
   every stat, kernel 7.3.6). One key per technique, `balistid-decoy-persist-<technique>`, so the decoy service's marker
   passes them and their gaps. Refused before a write: a FIFO, link or over-long listing at `~/.ssh`, a key no rule can
   name, a watched directory missing (no rule loads for it) or it or one above it without `o+x` (no test proves it).
2. The decoy service sends "shadow: persistence <technique> by <program> (from <parent>)": Laurel's `exe` and
   `SPAWNED_BY.exe`, printable ASCII without `:`, at most 80 bytes. One fixed ten-minute window per technique, counted
   and resumed like a decoy's; its first message names the program, and each other program and parent inside it get
   their own, up to three a window, then are counted (maintainer, gate 2026-12-09), kept in memory, not the cursor.
   A `CONFIG_CHANGE` removing a persistence rule is "shadow: persistence rule removed <technique>", a fixed window per
   technique of its own (Laurel writes it as a list, and the kernel's text glues `op=` into `ses`, pilot run 6).
3. Nothing passes by program, a key read by ssh or git neither: a process chooses its exe and its parent (ADR 0090).
   A message explains without content (the channel is a third party's server, startup files hold tokens): it names the
   watched file. The size change and the command it first carried are gone (ADR 0100 point 5).
4. Shadow until the maintainer's own edits are counted for seven days; more than 2 a day means redesign before live.
5. The daily test proves each present target attached: the probe's refused write-open, new file or read under the
   target's key, with its nonce, or "test failed: persistence <technique> <n> rule not seen". The state names the
   targets, a tree with its file system's statfs id and inode, read through one `O_PATH` open: another fails as "replaced", none as "identity unknown"
   until a reinstall (2026-12-13; statfs id the same day, Codex on 5b20ceb). The printed `setfacl` gives traverse on `~/.ssh` too. A gone tree fails as "gone" every day until it is back; a file once there and gone, until it is back or root removes the stopped service's `cursor.json`.

## Alternatives considered

- Existing tool: Falco https://falco.org: stable rules 0 of the pilot's 8; the incubating set (Modify Shell Configuration
  File, Adding ssh keys to authorized_keys) was not run; deciding reason stays ADR 0004 (root eBPF daemon, kernel-coupled).
- Existing tool: auditd and Laurel https://github.com/threathunters-io/laurel: on the host already (ADR 0004, 0083); chosen.
- A pass for the user's tools by exe: a silent path for anything that runs as bash, cp or ssh.
- The rules in the decoys' file: the installer refuses a reinstall whose decoy rules differ from its state.

## Consequences

- Own edits alarm; program and parent, the only hint, can be forged. EEXIST of a call that makes a name (sandbox placeholder) is only logged, local fs.
- Rules need absolute paths (project agent settings, git hooks unwatched; cron out, PAM refuses it); a changed rules
  file loads at the next boot (`-e 2`); a new key waits for a reinstall, and so does a watched directory made anew; a restart suffices only for trees the state recorded and locks set before the boot (Codex HIGH 2, 3).
- Closed for one swap (was HIGH): a `dir=` tree swapped, itself or by an ancestor, then a reboot that moves its rule to the
  new tree, fails the test as "replaced" (point 5); the probe makes its attempt only in the tree it found to be the
  installed one (an `O_PATH` open, then the path: two calls apart; an `openat` on that open with the target's number in the probe's name would close it, once Lab measures the record it makes), and a reinstall stops at a swapped tree until root clears its identity. The statfs id and inode count: btrfs repeats inodes across subvolumes and may number a device anew at boot; decoys too. Out of model (2026-12-14): the user's uid swapping a tree between two
  checks and back; only an agent under its own uid closes it (S5). Residual, reasoned, not measured: swap, plant, reboot, put the original back and reboot again, all before the test, passes, as a moved
  ancestor leaves no record; a FUSE mount on a subdirectory of a tree, for one boot. `path=` rules on ancestors would see the move at once but every save in `~/.local/share` too (to measure). A test never shows a write made while no rule was attached. Traverse on `~/.ssh` lets the service open its world-readable files
  (`*.pub`, `known_hosts`, `config`); a `~/.ssh` made after the install fails the test until `setfacl` again.
- Unwatched: `~/.local/bin` first on PATH, `~/.ssh/rc` and `config`, `~/.gitconfig`, logout files, an `id_*` key, startup file or authorized_keys that is a link (the install says so; it is not locked either), and a tree an ACL shuts the service out of despite `o+x`, until the daily test fails it as unseen (point 5, 24 h). Messages carry paths, which `acceptance/4.toml`'s `message_carries_path` counts for decoys only.
