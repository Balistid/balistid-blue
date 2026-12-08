# Threat model — floor 0 (recorder)

Scope: an Arch Linux host recording via auditd and Laurel (0004), raw SQLite shards (0005),
a Tessera log cosigned and watched from a Raspberry Pi (0006), five processes (0007), and the attack
range VM testing them (0009) and its runner (0011). Rows assume the higher level with a witness off the host; in
local mode, as frozen by 0076, no off-host witness or Pi exists, A2 is unopposed and a dead host alarms only through the opt-in
dead-man (0043). Detection and response start on floor 1. Each row's proof is in `acceptance/0.toml` or tests.
Status: **designed** (control decided, test not passing yet), **partial** (a stated hole), **gap** (no
control; the floor to close it, or "open"), **assumption**. No row is
"covered" until its test passes in CI or the range.

## Assets and actors

Assets: raw records and sealed shards, the Merkle log and cosigned checkpoints, the signing key, the
truth of health and loss signals, the alert path to the maintainer's phone.
- **A1 agent**: an AI agent or malware at the maintainer's uid. The main adversary.
- **A2 root**: root on the host, including A1 after escalation. Root controls every host process,
  key and network peer, so anything it sends to the Pi is hostile input.
- **A3 input**: crafted records or responses aimed at a parser. **A4 network**: LAN or hotspot.
- **A5 supply chain**: dependency, toolchain, Laurel or package. **A6 failure**: crash, power, disk,
  kernel upgrade, clock, Pi failure.

## Threats

| ID | Actor | Threat | Control | Proof | Status |
|---|---|---|---|---|---|
| T1 | A1 | Alter or delete shards, keys, units, config | Service uids own them (0007) | test perm_matrix | designed |
| T2 | A1 | Impersonate Laurel, squat its socket, read the raw stream | systemd-held socket root:_laurel 0660 in root-owned `/run/balistid`, `SO_PEERCRED` (0016); the ledger's socket 0660 in `balistid-ledgerlink`, which only its and the collector's units take (0060) | refusal-flood: root and a uid in `_laurel`'s group refused and counted (0023); range `ledger_sock`: the job's uid refused by the mode, before the backlog | designed |
| T3 | A1 | Act through io_uring, unseen by exit rules | io_uring disabled, `kernel.io_uring_disabled=2` (0004) | smoke test | partial: root can re-enable it; its set up and path ops are recorded, reads and writes not (0061) |
| T4 | A1 | Flood audit to cause loss or fill the store | Loss alarms per stage, auditstat's too (0038); cap drops new; maintainer expiry | loss_alarm_s, raw_cap_gib, rates by range trials (0018) | partial: blind until handled; overflows uncounted, hide later ones (0038); on the host since 0083 Laurel's file drops its oldest generation and counts no loss per stage, auditd's own counters remain |
| T5 | A1 | Change or disable audit rules | Needs root; `-e 2` (0004), digest (0059); writes to `/etc/audit` recorded (0061) | smoke test, rules_locked, audit-set | designed |
| T6 | A1 | Read secrets in recorded command lines | Raw stream closed to A1 (on the host only _laurel and a memberless group read Laurel's file, 0083); derived DB readable | — | gap: redaction before the derived DB, designed with the normalizer (9.3), not floor 3 |
| T7 | A1 | Read or delete alerts | Push to phone; no alert client on the host | — | assumption |
| T8 | A1 | Evade recording: ptrace or `process_vm_writev` into own processes, memfd/execveat, interpreters | Rules for ptrace, execveat, memfd_create | drill | partial: interpreters, mmap exec, envp and the middle of truncated argv (floor 1); x32 ABI syscalls match no syscall rule or watch on kernels with `CONFIG_X86_X32_ABI` (Arch `linux`), mitigation decided before the host install |
| T9 | A1 | Tamper with the Laurel or Balistid Blue build before install | CI/range builds; balistid-install: a MANIFEST the sk key signed with touch+PIN (0058, 0068) | install tests | partial: Laurel unsigned (#244); replay; bootstrap: no flags; key unattested; sha256: CI provenance, no review of unowned source (0015) |
| T10 | A1 | Fill the shared filesystem so loss records cannot be written | Physically reserved headroom, free space a second cap (0013); auditd `disk_full_action` set, `-f 1` | test reserve | partial: a writer that keeps filling a shared filesystem takes the freed reserve; btrfs frees no part of it (UNKNOWN at once) |
| T11 | A1 | Ptrace, alias or fake the CLI | Host CLI is advisory; truth is the Pi and phone | — | partial: host CLI output can lie; the health report is world-readable, and one the collector can neither rewrite nor remove stays OK up to 5 s (0048) |
| T12 | A2 | Rewrite or roll back cosigned history | Witness refuses; Pi verifies (0006, 0031) | fork_refused (range); Pi tests (0031) | partial: Pi only in tests (L11, L12) |
| T13 | A2 | Alter or replace records not yet cosigned | — | anchor-sustained | gap: undetected, window unbounded |
| T14 | A2 | Blind the sensor, forge health, loss or shutdown entries | Announced quiet capped; module, kexec and eBPF loads recorded at exit, after a module's init (0061) | announced_quiet_max_h, self-test tracks | gap: open beyond the cap |
| T15 | A2 | Delete evidence and pass it off as retention | — | — | gap: open |
| T16 | A2 | Attack the Pi through WireGuard, litewitness or tile fetching | Minimal Pi services, pinned, updated; entries decoded strictly (0026) | FuzzDecodeEntry, Pi fuzz (0031) | partial: Pi parsers face root; ntfy needs outbound internet (0026) |
| T17 | A2 | Start a new log origin to reset history | Pi adds a new origin only after the old log's cosigned final (0030) | TestRollover* | designed |
| T18 | A3 | Parser bug in collector, normalizer, auditstat gains privilege | No caps but auditstat's AUDIT_CONTROL, kernel's replies only; sandboxed (0007, 0038) | caps, fuzz_hours, exposure, audit-set | partial: under `-e 2` its cap resets counters, flips loginuid, takes the pid without auditd; collector's group reads audit.log |
| T19 | A3 | Parser bug in the ledger misuses its signing key | No network; key only signs checkpoints; only the collector's and own uid connect (0027, 0030) | fuzz_hours, FuzzDecodeMessage | partial: a compromised ledger signs, steers retention (0029), announces, ends the log (0030) |
| T20 | A3 | Crafted records exhaust memory, disk or the refused-request log | Truncated oversize records, store caps, refusal summaries, ledger link and log caps (0027) | record-max, refusal-flood (0023); rss-1000/burst/large (rss_mib); cpu_cores (0025); truncation-11/10 | designed |
| T21 | A4 | Reach the witness, relay or Pi | WireGuard, relay-uid nftables (0032); relay: Pi /32 (0031) | test_net_deploy, test_relay_deploy; pi_reach | partial: Pi side, IPv6 (L12); A2 can flush the table (0032) |
| T22 | A4 | Shift the host clock so retention deletes early | Age by the witness's clock and the host's (0029) | TestRetention* | partial: root sets both |
| T23 | A5 | Malicious dependency or toolchain | Pins, sha256, reproducible build, govulncheck | CI | partial: Laurel trusted |
| T24 | A6 | Crash or power loss loses committed records | WAL `FULL`, a commit at every Flush (250 ms) or 2 MiB, sealing barrier (0005, 0013); the ledger logs a prefix, a re-issued seq fails its handshake (0027) | crash_loss_ms: kill -9 and reset of the collector, every seq it journaled committed survives (0018, 0023) | designed; hole: a device's volatile write cache is not modelled |
| T25 | A6 | Loss between Laurel and collector | Reconnects are events (0004); drops counted per stage, never blocking (0016) | reconnects_per_day; canary (canary_interval_s) | partial: unread bytes at a collector restart or of a dead Laurel stay uncounted (0016); range trials' barriers and exec windows hold only as ADR 0022 bounds them, and a guest clock step back (root or hypervisor) undoes them; a health record dropped under load is unseen; a Laurel restart mid-event stores it twice under one ID, a partial event then the whole, neither counted, and a line read across it can be lost (#219); on the host since 0083 no collector is in the path: no reconnect, drop count or canary, only the file's age as `balistid status record` reads it (0084) |
| T26 | A6 | Kernel upgrade breaks the sensor, or alarms every week | Results bound to versions; one alarm per kernel | smoke test; ready-1..4 (0023) | designed |
| T27 | A6 | Pi or its alarms die | Dead-man ping (0034) | dead_site_alarm_s | partial (0034): A2 on the Pi's path, or whoever holds a channel's credentials or the ping URL, silences it; a revoked topic is not probed; an accepted push does not prove the phone showed it |
| T29 | A1 | Land a secret or untested code via an intermediate commit, a file gitleaks skips, or a swapped toolchain | Layout gate on every commit, rescan of skipped files, pinned toolchain and module hashes (0003) | tests RangeTest, RescanTest, RescanDetectionTest, ChangeRangeTest, GoGateTest | partial: Go checks run on the head tree only; intermediate commits may not build |
| T28 | A6 | Host offline: outage looks like attack | Cosigned shutdown, suspend announcements (0030); silence alarm | silence_alarm_s | partial: outages and missed announcements alarm too; a dead disk alarms only by the Pi's silence (900 s, 0017) |
| T30 | A3 | Hostile guest output (results disk, serial, CI log) attacks the host reader, QEMU tools or the log | Read as bytes: length-prefixed, capped, unknown JSON fields and nonzero padding refused; `format=` on every drive; serial budget; no guest filesystem opened (0009); a trial's log shows only whole marked printable-ASCII lines (300 B, 400), no link followed, commands stopped | TestParse*, TestQemuArgv, TestRunCommand, TestPlantedQcow2HeaderIsData, Fuzz*, HostLines, TestHostLine* | designed |
| T31 | A3 | Guest escapes QEMU or KVM | QEMU in bwrap: no network or `$HOME`, read-only root, `/dev` and run dir, 3 capped writable files; `-sandbox` (0009); seccomp allowlist (0011) | TestSandboxIsolatesHost (range host only) | partial: QEMU escape: runner's uid (CLI: maintainer's) in bwrap; KVM escape: host kernel (0011) |
| T32 | A5 | Malicious or changed Atomic Red Team test or runner | — | — | gap: pinned commit and review, floor 1 |
| T33 | A1 | Forge or edit range results, or the local git state an image is built from, at the maintainer's uid | Result names image and launcher commit; PASS only if the launcher is a clean build of the image commit, else UNKNOWN (a FAIL stays FAIL) | TestJudge | designed (0011, 0018) |
| T34 | A1 | Make a range build run code or read files on the host: through the work tree, index flags, replace refs, repository config or attributes, a forged object, a symlink, the environment or a shared cache | Build the launcher's own commit from a verified export: git never runs in or reads the source repository; objects copied through an `os.Root` (no links out, no FIFO), `index-pack` and export under data, size and time limits; fixed tool environment, caches, workspace in the stage, no VCS stamp (0010) | TestExport*, TestObjectStore*, TestBuild* and the isolation tests in `internal/rangevm` (0010) | partial: building a commit runs its PKGBUILD and mkosi configuration (build only reviewed commits, 0011); the launcher is as clean as its checkout and storage; a process at that uid can change the build directory during a build, go.mod after its checks included; a module's assembly `#include` reads what the build unit can, like the commit's own code (0010); proxy settings only choose the path (DoS); inflation is bounded only by git memory and time limits (DoS) |
| T35 | A1 | Run code or read host files via the runner's inbox or job directory | retired with the runner (0093) | — | retired |
| T36 | A1 | Exhaust host memory or disk through the runner, starve evidence | retired with the runner (0093) | — | retired |
| T37 | A1 | Pass agent results as evidence | No range evidence is recorded (0093); CI and a dispatch advisory (0028; 0037: payload allowlisted, runs as PR CI); acceptance only from its table (0018) | TrialWorkflow: bad payload refused | partial: trusts CI/GitHub; runner retired (0093) |
| T38 | A1 | Forge or edit a window or its result in `lab/` so the judge counts a verdict no job produced | Content checks (0077 point 3); `verify`, run by the maintainer before signing, needs the anchor kept and every runner result after it in `lab/` byte for byte (point 6, 0078) | windows_match_originals, invalid_never_counted | designed: whole while the anchor is kept (23 jobs; no third; a stale inbox job can drop it, #295; 0078); host root |
| T39 | A1 | Change a pair or rule after its window, or see a window before the rule is written | The job's name binds the pair's and rules' bytes, so they precede the job; one window per program, else INVALID (0077 points 2, 3) | invalid_never_counted | designed: a window made outside the runner can inform a rule (0077 point 8) |
| T40 | A1 | Get MISSED or QUIET from a window that recorded nothing of the job, or from a broken rule | A valid window holds the program's exec under the job's uid and the canary under root; a pair, rule or result that does not decode strictly is INVALID; built-in controls (0077 points 3, 4) | control_empty, control_all, invalid_never_counted | designed: records lost during a run are not reported at 2c09799 |
| T42 | A1 | Read a home key file unseen, or silence or forge the alert | Decoys drawn at install, root-only; locked open/wa rules; own uid, traverse ACL, HTTPS, secret only it reads; daily test of each rule, nonce (0085, 0087) | acceptance/4.toml | designed: shadow; harmless readers alert; only the maintainer sees silence |
| T43 | A1 | Persist in the home unseen: a shell startup file, a user unit, an autostart entry, authorized_keys; read a private key named id_* | auditd watches each path, Laurel names the program and parent, the decoy service sends it and a removed rule, one window per technique, nothing passed; daily refused-attempt proof per target (0097) | acceptance/5.toml | partial: shadow; own edits alarm too; an open window counts writes and key reads unnamed and is holdable; a studied actor hides a dir= tree's ancestor past the daily test (open); unwatched: project agent settings and hooks, ~/.local/bin, environment.d, ~/.ssh/rc and config |
| T44 | A1 | Write a startup file, authorized_keys | tmpfiles `+i` on files at install; statx daily (0099) | ADR 0099 tests | draft: open writer |

## Assumptions

The kernel, firmware and boot chain are not compromised. The maintainer reads alerts on the phone,
runs no alert client on the host and keeps the Pi's admin credentials off the host. auditd and
Laurel (0004) and the range's guest image (0071) are trusted. A gap stays listed until a floor closes it with a test.
