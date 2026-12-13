# 0087 — The decoy service reaches the decoys by traverse only and matches them by inode

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-01, amended 2026-12-03 (point 4: a restart reads back from its cursor)
- Decided-by: jvc0n (2026-12-01 in session: a traverse-only ACL on the home and rules on read, write and attribute;
  this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0085 points 1 to 3.

## Context

ADR 0085 has the service check each decoy without following links, but the home is 0700, so a service under its own
uid cannot reach a file in it. A rule that names a decoy by its absolute path sees a relative open (`cd ~; cat .x`)
with a relative name. On btrfs the device number `stat` gives a file is the subvolume's, not the one in an audit
record. And a read rule alone misses a decoy deleted, renamed over or changed in place.

## Decision

1. The maintainer gives the home one ACL entry, without root, traverse only, for the service's user
   (`u:balistid-decoy:--x`); the install prints the command. Root never changes the home's permissions, so no change
   racing the install can widen them. The service can reach a name it knows and list nothing. The decoys sit
   directly in the home. A missing entry fails the daily test.
2. Each decoy's rules are an open (`-S open,openat,openat2`, both ABIs) and `-F perm=wa`: an open, a write, an
   attribute change, a rename over it or its removal is a record; `perm=r` would add `getxattr` and `listxattr`, so
   every `ls -l` of the home. The test decoy has the open rule only. The file sorts before `balistid.rules`, whose
   `never` rules would otherwise win.
3. A decoy is matched by the record's key and the inode the install recorded, never by name or device. The test
   record is matched by its absolute path and the test's unique number; no record of the test path counts as a decoy,
   one outside a test is only logged. Any other record with the key sends "shadow: decoy record unmatched".
4. The daily test runs at 11:00 UTC (and its checks quietly every quarter hour, ADR 0102). Every message after a start says so ("started", and "(restarted)" on the next
   test). Reads held back are sent when the window ends.
   Amended 2026-12-03: a cursor in its own StateDirectory (inode, end of the last whole line, reads held back or
   unsent, last starts; written every 10 s and at exit) lets a start read back what it missed, through `audit.log.1`
   after a rotation, and send what it owed. A gone generation or unreadable cursor is the gap "unread while stopped";
   3 starts in 10 min resume nothing and are the gap "restart storm", so a crashing line is not read on every start.
5. A gap fails the next test and is sent at once: a cut, overlong, skipped or undecodable stretch of Laurel's file,
   the file unreadable (at a start read on from where it stood then, 2026-12-11), no new byte for 60 s (auditd or Laurel stopped), and a message that could not be sent.

## Alternatives considered

- Search permission for the service by a capability (`CAP_DAC_READ_SEARCH`): privilege against R13.
- Matching by path and device: misses relative opens and, on btrfs, every record.
- No file check, only the rules: a change while the service or the record is down would pass the next test.
- Only announcing a restart (until 2026-12-03): "started" does not say whether a decoy was read meanwhile.

## Consequences

- The maintainer's home carries one ACL entry the service needs; the maintainer can remove it, and the test fails.
- A decoy recreated at its path has a new inode: its records arrive as unmatched until the next install records it.
- Traverse on the home also lets the service's uid open, by name, every file in it that others may read: files every
  local uid that can reach them reads already; the entry adds traverse for one system user, which never opens them.
- Records lost before Laurel's file stay unseen while records keep flowing: auditd dropping events when its queue to
  Laurel is full, or loss in the kernel. Those counts need root (`plugin_queue_overflow`, #327); until they are read,
  a "test passed" after an exec flood does not prove that every decoy record of that day arrived.
- An agent that mounts an overlay of the home in an unprivileged user namespace reads another inode and is not seen;
  disabling those namespaces would break bwrap, Claude Code's own sandbox, and the lab's walls, and the decoy is a
  tripwire for an agent that searches, not for one that builds an overlay to evade it.
- The names' parts are in the repository: an agent that reads it can pick the decoys out of a home listing by
  their pattern; the drawn tag stops only a fixed list of names.
- Revert: the maintainer drops the ACL entry; return to ADR 0085's points with the previous bundle.
