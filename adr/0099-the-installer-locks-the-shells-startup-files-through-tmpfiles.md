# 0099 — The installer has systemd-tmpfiles lock the shell's startup files and authorized_keys

- Status: proposed (accepted when merged with the maintainer's approval, after #361 runs live)
- Date: 2026-12-08
- Decided-by: jvc0n (2026-12-08: morning plan; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 (the decoy component's files and state); pilot #364; replaces the draft #365.

## Context

Detection (ADR 0097) tells the maintainer after a startup file or authorized_keys was written. Pilot #364 measured
the immutable attribute as prevention: every write by the user fails (EPERM) and only root removes it; a locked
directory is bypassed by renaming its parent. The draft #365 set the attribute through its own ioctl and named who
removed a lock from an ioctl record that carries no file; the R9 audits of 7 and 8.12. cut both.

## Decision

1. The installer writes `/etc/tmpfiles.d/balistid-lock.conf`, one `h <file> - - - - +i` line for each of `.zshrc
   .zshenv .zprofile .zlogin .bashrc .bash_profile .bash_login .profile .ssh/authorized_keys` that exists in the home
   as a regular file of the user with one link, and runs `systemd-tmpfiles --create` on it; tmpfiles applies it again
   at every boot. A link is skipped; a directory, another owner's file or a second name stops the install before its
   first write. No directory is locked.
2. tmpfiles drops a failed attribute change with exit code 0, so the installer checks each lock with statx after it
   and stops on one not held; the state lists the locked files, and the daily test fails "lock <n> not held" (or
   "unreachable (acl)") for each that is not immutable. A held lock is a regular file with one link (a directory or
   second link at the path never is, 2026-12-09 review); the daily test rereads the list. No audit rule, no reboot.
3. The maintainer's own edit: `chattr -i` as root, edit; the next boot or install locks it again.

## Alternatives considered

- Existing tool: systemd-tmpfiles `h` lines https://www.freedesktop.org/software/systemd/man/latest/tmpfiles.d.html: taken; it does not follow links and refuses unsafe path transitions.
- Existing tool: chattr(1): the same ioctl by hand; tmpfiles also relocks at boot.
- Our own ioctl with "who removed it" from an ioctl rule (#365): the record names no file, so the actor was guessed.

## Consequences

- With the locks on, an rc installer's appended line, an editor's save by rename and ssh-copy-id fail.
- Open: a process that opened a file for writing before the lock keeps writing (chattr(1)) until a reboot, which the
  installer asks for when it locks a file the last install did not; moving `~/.ssh` aside
  and writing a new authorized_keys gets past the lock (ADR 0097's remove_rule record sees the move); a file absent
  at install is not locked; root removes any lock, and only the next daily test says so. The relock at boot trusts the
  path: a startup file the user replaced by a second name of another of their files locks that file at the next boot.
- A reinstall stops when a file the last install locked is no longer one it would lock (a ~/.ssh moved aside, a
  file the maintainer removed): restore it, or remove it from the state as root (2026-12-08). A home on a filesystem without the attribute (NFS, sshfs) stops
  every install after the service is enabled, and the daily test fails each day.
- The state's new `locks` field is refused by a decoy binary older than this change; the installer writes the binary
  before the state. The installer has no rollback: the root batch saves the state before an install.
