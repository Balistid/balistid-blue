# 0096 — The sensor's config is the decoy component's

- Status: proposed (accepted when merged with the maintainer's approval, after S2 gate decision E)
- Date: 2026-12-05
- Decided-by: jvc0n (by approving this change after gate decision E)
- Agent: claude/opus-5.5
- Amends ADR 0068 (the recorder no longer installs the sensor's config or enables auditd) and ADR 0083 (host.toml
  ships in the decoy component's bundle).

## Context

Since ADR 0083 the only reader of Laurel's file on the host is the decoy service (ADR 0085, 0087). The files that make
that file, `balistid.rules`, auditd.conf, Laurel's plugin and config, and the io_uring sysctl, are still installed by
the recorder component, together with the collector, the ledger and auditstat, which are frozen and have not started
since 2026-11-29. The decoy installer checked none of it. So the recorder could not be removed without the decoys
losing their input, and a decoy-only host could not be installed.

## Decision

1. The decoy component installs the five files, unchanged, under the same paths and modes, after it enables its unit,
   and enables auditd.service last (a stop before them leaves the sensor's config as it was; the decoys' own rules
   file is written earlier, as before); it keeps the distribution's
   auditd.conf once in /etc/balistid/auditd.conf.orig. It says "restart" only when its rules were loaded by the last
   boot and the five files are already the release's; any change to them asks for the reboot.
2. Before any write it runs the recorder's host checks (ADR 0068): the sensor's programs root's and not writable by
   others, the boot path augenrules uses, `_laurel`, audit=1 with the backlog limit on the kernel command line, and no
   other rules or io_uring sysctl files.
3. Its sysusers makes `balistid-auditlog` (auditd's log_group) as well as `balistid-read`. The collector's sysusers
   keeps both until the recorder is removed.
4. The recorder component keeps installing its daemons and the ledger key, enables nothing, and no longer runs the
   sensor's host checks, so the bootstrap can install it on a decoy-only host.
5. Order on the host: this change, a decoy reinstall and a reboot (`-e 2`), the next daily test passing; only then a
   separate decision removes the recorder (collector, ledger, auditstat) and archives its files.

## Alternatives considered

- A third component for the sensor: one more bundle, signature and install for files whose only reader is the decoy
  service.
- Leave the files in the recorder and make the decoy installer require it: the recorder's frozen daemons would stay
  installed for good.

## Consequences

- The host's rules pin (auditstat and the collector's `rules-differ`) goes with the recorder: the decoys' daily test
  and range-kvm's decoy check (ADR 0095) stand for it. A host with the decoys' rules reads `rules-differ` in the
  collector today, which does not run.
- The bootstrap still installs the recorder first (release.py FIRST, ADR 0068 point 1) until the recorder's removal.
- Revert: a pull request restoring the tables and release.py, and a recorder reinstall; the files are byte-identical.
- The installed installer checks a bundle against its own tables, so it refuses both new bundles (critic F1 on #359).
  This one transition takes a signed manual route (proposed by the leader on 2026-12-05, reversible; the maintainer
  decides by approving this change): the maintainer verifies the MANIFEST with `ssh-keygen -Y verify`, then one
  cmdcheck runs the installer from that verified bundle, which installs the decoy component and replaces
  /usr/local/lib/balistid/balistid-install. A self-update of the installer waits until the tables change again.
