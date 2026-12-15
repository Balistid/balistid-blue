# 0103 — `balistid-install remove decoy` takes only what the install made

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-14
- Decided-by: jvc0n (this change by approving it; the plan approved 2026-12-13 and again 2026-12-14)
- Agent: claude/opus-5.5

## Context

No command removes the decoy component. In Product's dry run 3 a hand-written script removed the user's `.bashrc`,
because `state.json` also names the user's watched files (persistence targets, locks). In dry run 4 the removal
took eight groups of root commands. ADR 0040 counts `uninstall_leftovers` but no ADR said what a removal does.

## Decision

1. `balistid-install remove decoy <user>` checks everything and prints what it would remove and keep, the decoys by
   count only; with `--yes` it removes. Root only. Every check runs before the first change: a refusal changes nothing.
2. It removes the component's files by fixed name (the install's table), and from the home only the decoys the state
   records, in this user's home, by a name the install draws, each the very file recorded (`recorded`, ADR 0087). A
   startup file, a lock or another file the state names is never removed. The service must be stopped by root first:
   the checks open each decoy, and its rule would alert on that.
3. systemd-tmpfiles carries every change by a fixed path, from two short files in root's `/run` it removes after the
   run. `h <lock> - - - - -i` takes the locks off (no link followed, ADR 0099), and `r` and `R` remove the rules, the
   unit, both confs, the binary, `/var/lib/balistid-decoy` and `/var/lib/balistid-decoy-follow`. tmpfiles drops a
   failed change with exit code 0, so the remove checks each lock is off and each path gone, and stops otherwise.
4. Order, each step checked before the next; a run stopped at any step goes on when run again:
   - `systemctl disable --now`, then the lock list with the locks, so no boot sets them again;
   - the decoys, each checked again just before its unlink; the files, then `daemon-reload` on every run that changes;
   - `userdel balistid-decoy`, and `groupdel balistid-decoy` should userdel leave it;
   - last the installer and the signers, so a stopped run still has the installer to run again.
5. It keeps:
   - the group `balistid-read`, which Laurel and the recorder read with;
   - the installer and the signers while a recorder program or unit is installed (the audit package owns auditd.conf), or
     the cage, by its record or state (ADR 0105);
   - the directories the install made, which the sensor shares.
6. It prints, for the home's owner, the `setfacl -x` that takes back the service's traverse (ADR 0087 point 1: root
   never changes the home), that the phone may unsubscribe, and `reboot now:`. Each run is a Decision.

## Alternatives considered

- A pacman package and its hooks: Blue is not installed as a package, and pacman does not know the decoys in the home.
- `systemd-tmpfiles --purge` of the decoy conf: needs the conf the remove also deletes; `R` names the directory itself.
- An inventory taken before the install and compared after: kept as the VM measurement, never as a list to delete.
- An ioctl of our own for the locks: tmpfiles' `h` already does it, the way the install set them.

## Consequences

- Residual, reasoned: between the check and the unlink a process of the user's uid can swap a decoy's name. Root then
  removes a file the user put there, which the user could remove anyway: the home is theirs.
- Residual: the kernel keeps the rules it loaded until the reboot (`-e 2`). No one reads their records, since the
  service has stopped.
- Residual: the group `balistid-read` and empty directories stay until the sensor's own remove.
- Residual: a chmod or chown of a decoy changes its ctime, so the remove refuses until the owner moves it away.
- Residual: userdel fails while a process of the service's uid runs; the remove stops naming that step.
- Residual (lead, 2026-12-14): a lock goes by its path, as tmpfiles set it; a path that holds no +i is named with how
  to find the locked file (`lsattr -aR ~`), not counted. Also: `R` takes what root added to the two directories,
  userdel/groupdel and `systemctl disable` act by name, and a run resumed after userdel no longer knows the uid.
- The measurement in the VM is a clean Arch with the install, the remove, a reboot and a second inventory: no file
  the decoy component writes differs but the noise of dry run 4 and the group kept.
