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
2. It removes the component's files by fixed name, and from the home only the decoys the state records. A decoy goes
   only when its name is one the install draws and its file is the very file recorded (`recorded`, ADR 0087). A file
   the state names and the home's owner made, a startup file or a lock, is never removed.
3. systemd-tmpfiles carries every change by a fixed path, from two short files in root's `/run` it removes after the
   run. `h <lock> - - - - -i` takes the locks off (no link followed, ADR 0099), and `r` and `R` remove the rules, the
   unit, both confs, the binary, `/var/lib/balistid-decoy` and `/var/lib/balistid-decoy-follow`. tmpfiles drops a
   failed change with exit code 0, so the remove checks each lock is off and each path gone, and stops otherwise.
4. Order:
   - the service stops first, as each later step would alert;
   - the lock list goes with the locks, so no boot sets them again;
   - the decoys go, each checked again just before its unlink;
   - the files go, then `daemon-reload`;
   - `userdel balistid-decoy`, and `groupdel balistid-decoy` should userdel leave it.
   A run stopped at any step goes on when run again.
5. It keeps:
   - the group `balistid-read`, which Laurel and the recorder read with;
   - the installer and the signers while a recorder file is installed;
   - the directories the install made, which the sensor shares.
6. It prints, for the home's owner, the `setfacl -x` that takes back the service's traverse (ADR 0087 point 1: root
   never changes the home), that the phone may unsubscribe, and `reboot now:`. Each run is a Decision: planned,
   removed, remove refused or remove stopped.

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
- Residual: a re-run after a stop that took the unit but not the user stops no process of the service's uid; userdel
  then fails, and the remove stops naming that step.
- The measurement in the VM is a clean Arch with the install, the remove, a reboot and a second inventory: no file
  the decoy component writes differs but the noise of dry run 4 and the group kept.
