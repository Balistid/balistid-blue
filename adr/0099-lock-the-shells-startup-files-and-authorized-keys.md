# 0099 — The installer locks the shell's startup files and authorized_keys; a lock gone goes to the phone

- Status: proposed (accepted when merged with the maintainer's approval, after the S2 gate of 2026-12-09)
- Date: 2026-12-06
- Decided-by: jvc0n (2026-12-06: plan addendum 7; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 (the decoy rules file and state); pilot #364.

## Context

Detection tells the maintainer after an intruder or an agent wrote a startup file or a key into authorized_keys.
Pilot #364 measured the immutable attribute as prevention: with it set, every write by the user to the file failed
(EPERM), only root removes it, and auditd records that removal (FS_IOC_SETFLAGS, root success=yes, the user's attempt
success=no). A locked directory was bypassed: renaming its parent and making it anew worked, and systemd read the new
one. The ioctl record names no file (items=0), so it cannot say which lock went.

## Decision

1. The installer sets the immutable attribute on each of `.zshrc .zshenv .zprofile .zlogin .bashrc .bash_profile
   .bash_login .profile .ssh/authorized_keys` that exists in the home as a regular file of the user, opened without
   following a link. A link is skipped (it cannot be locked); a directory or another owner stops the install. No
   directory is locked. Locking only `.zshrc` would move the write one file over: zsh reads the others too.
2. The state names each locked file and its inode. The service checks them every tick with statx, which needs only
   the traverse it has: a cleared attribute, another inode or a missing file is a lock gone.
3. The decoy rules file gains `-S ioctl -F a1=0x40086602` (b64) and `a1=0x40046602` (b32) under `balistid-decoy-lock`,
   only when files are locked, so an install without them keeps its rules byte for byte. A gone lock waits 10 s for
   that record: `shadow: lock removed on ~/.zshrc by /usr/bin/chattr (uid 0)`, or "by an unrecorded process" with
   no successful record in the last minute. A refused attempt is logged only. A lock set again is held again.
4. The maintainer's own edits: `chattr -i` as root on the file, edit, `chattr +i` (a root cmdcheck, later the
   Keycard); the unlock alarms by design. There is no uninstall in the installer yet: the unlock is the removal.

## Consequences

- With the locks on, an rc installer's appended line (rustup, nvm), an editor's save by rename (`sed -i`, most
  editors) and ssh-copy-id fail, and `systemctl --user enable` is unaffected (its directory is not locked).
- Open: moving `~/.ssh` aside and writing a new authorized_keys, or `authorized_keys2` where sshd reads it, gets past
  the lock (the move leaves ADR 0097's remove_rule record); a startup file absent at install is not locked; a symlinked
  one neither. An intruder with root removes the lock, and the message says so.
- `shown` exists here and in ADR 0097's change; one goes when both merge.
