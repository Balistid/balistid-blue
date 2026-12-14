# Decisions in force

One line per ADR: what still holds. "amended": later ADRs changed part of it; "frozen": ADR 0076 froze it unmet;
"dormant": decided, not built. An ADR only for what is hard to reverse; the rest goes to the PR or STATUS.md (0001).

| ADR | State | What holds |
|---|---|---|
| 0001 | amended 0002, 0042 | ENGINEERING.md rules; CI gates, rebase merges, `Agent:` trailer, Apache-2.0 |
| 0002 | amended 0041, 0044 | The bot pushes and merges on green CI; owned paths wait for the maintainer |
| 0003 | amended 0016 | Runtime code is Go without cgo or `replace`, release binaries built only in CI |
| 0004 | amended 0038, 0059, 0061 | Floor 0 records through auditd and Laurel; rules in the repo, installed by root |
| 0005 | amended 0029, 0050 | Raw records in append-only sealed SQLite day shards; a full store drops new records |
| 0006 | frozen; amended 0026, 0030, 0031, 0034, 0043 | Tessera log, cosigned and watched by an off-host witness |
| 0007 | amended 0016, 0038, 0048, 0059 | Small processes with separate uids; only auditstat holds a capability |
| 0008 | in force | Go follows ENGINEERING.md section 7, enforced by .golangci.yml |
| 0009 | amended 0011, 0018, 0022, 0028, 0077 | The range VM is the boundary; QEMU in bwrap; INVALID never passes |
| 0010 | amended 0011, 0022 | Range images come from a verified export; git never runs in the source repo |
| 0011 | superseded by 0093 | balistid-runner ran agent jobs only in the range; agents wrote the inbox; retired (0093) |
| 0012 | in force | ENGINEERING.md holds the simplicity rules, including the 100-line reason |
| 0013 | amended 0026, 0027 | The store keeps a seals index, flushes losses every 250 ms, trusts only indexed shards |
| 0014 | amended 0049, 0077, 0082, 0083 | THREAT_MODEL.md is one table under a line cap (now in docs_budget.py) |
| 0015 | amended 0041 | Code no root-installed binary compiles merges on green CI; the rest is owned |
| 0016 | frozen | The collector never blocks Laurel: bounded queue that drops and counts, one writer |
| 0017 | frozen; amended 0038, 0054 | Collector health is UNKNOWN until a canary is stored; a watchdog on the writer |
| 0018 | frozen; amended 0019-0023, 0057 | Collector trials are a closed table; verdicts PASS, MISS or INVALID |
| 0019 | frozen; amended 0020, 0023 | A generated number gets 100 ms grace; a control is judged like its metric |
| 0020 | frozen | Failure trials stop writeback, freeze the writer and require every number to survive |
| 0021 | in force | Repeated INVALID runs make the metric INVALID; INVALID never makes a MISS |
| 0022 | amended 0052 | The range image installs the collector and reads only sealed shards |
| 0023 | frozen; amended 0024, 0025, 0057 | Methods for the collector's remaining floor-0 metrics |
| 0024 | amended 0025, 0057 | The range VM boots with 4 vCPUs and 2048 MiB; changing that needs an ADR |
| 0025 | amended 0046 | cpu_cores is decided on the reference host; in the range it is only a trend |
| 0026 | frozen; amended 0027, 0030 | One typed ledger entry per event, strict decoding, the MPL-2.0 Tessera exception |
| 0027 | frozen; amended 0029, 0030, 0036, 0038, 0059, 0062 | The collector streams leaves to the ledger |
| 0028 | amended 0037, 0081 | range-kvm on GitHub is advisory, never evidence, and holds no secret |
| 0029 | frozen | A shard retires only after the witness's cosign time and the host clock both pass |
| 0030 | frozen; amended 0036 | A clean stop is announced through the ledger; the log rolls over by hand |
| 0031 | frozen; amended 0034, 0036, 0039, 0043 | The Pi watcher recomputes roots, alerts on fork, gap, loss, silence |
| 0032 | frozen; amended 0043 | Only the relay reaches the Pi, through balistid-net and WireGuard |
| 0033 | amended 0035 | Findings carry severity, class and fix risk; one full round and one reply round |
| 0034 | dormant; amended 0043, 0058, 0072 | A dead Pi would be reported by an outside dead-man ping; not built |
| 0035 | in force | Review briefs name the change's goal; the maintainer decides before a third round |
| 0036 | frozen; amended 0039, 0072 | Range ntfy sink and the Pi's alarm trials per cause |
| 0037 | in force | range-trial runs one advisory trial per repository_dispatch from main |
| 0038 | amended 0059 | auditstat polls AUDIT_GET every 5 s with CAP_AUDIT_CONTROL only |
| 0039 | frozen; amended 0045, 0047, 0062, 0072 | The Pi alerts per loss stage; a trial counts its own alert only |
| 0040 | amended 0043, 0046, 0056, 0076 | Only an off-host witness refuses a rewrite of history; local mode does not |
| 0041 | in force | CI runs on merge_group; fuzz targets are listed from source |
| 0042 | in force | Gate changes are approved on summary and verdicts, with one Opus critic each |
| 0043 | frozen; amended 0048, 0072 | Local mode: litewitness and balistid-pi on the host, history "local only" |
| 0044 | amended 0063 | adr/ is not owned; gates, acceptance, deploy and packaging are |
| 0045 | in force | The kernel-loss bracket ends at the first audit_lost printk |
| 0046 | in force | cpu_cores at most 1.0, cpu_cores_typical at most 0.05 |
| 0047 | in force | The crash bracket starts at Laurel's stop; overflow must be proven before the kill |
| 0048 | in force | balistid status is OK only when every unit and a fresh report are OK |
| 0049 | amended 0077 | Residual limits go into existing threat model rows, not new ones |
| 0050 | in force | shard.Read hashes and reads a private copy of the shard |
| 0051 | amended 0060, 0064 | Each partial or gap row names a milestone or the ADR that accepts it |
| 0052 | in force | A metric is decided by a range trial, an installed-default test or a host measurement |
| 0053 | in force | Install manifests are signed with a FIDO2 ed25519-sk key; first install is trust on first use |
| 0054 | in force | rss_mib is decided by three range trials; the canary runs every 29 s |
| 0055 | amended 0064, 0067, 0076 | A floor closes after a security audit and a deletion pass on one commit |
| 0056 | amended 0076, 0104 | Only the maintainer's host installs the recorder |
| 0057 | in force | Guest steal is judged per 1-2 s span; over 1 % voids the run |
| 0058 | amended 0068, 0093 | balistid-install verifies the signature and installs only manifest files to a fixed table |
| 0059 | amended 0061, 0070, 0095 | auditstat digests the loaded rules and the collector reports rules-differ |
| 0060 | amended 0061, 0062, 0064 | A hole is accepted only if it needs the witness, detection or upstream |
| 0061, 0095 | in force; 0095 proposed | Rules v3 record root covering its tracks; the range self-test exercises them and reads a random decoy whose rules load first (0095) |
| 0062 | dormant | Counting gaps in the kernel's serials as loss stage 9; not built |
| 0063 | in force | The maintainer is named by the handle jvc0n |
| 0064 | amended 0068, 0076 | New floor-0 holes only on the install path, the product bar or under a day |
| 0065 | amended 0076 | A product PR is a merged feat/fix/perf/refactor/test/security PR; the K1 gate is stopped |
| 0066 | in force | CI mutates changed lines of security packages and fails on escaped mutants |
| 0067 | dormant | A red-team pass before floor 0 closes, waiting with the store and witness |
| 0068, 0104 | amended 0083, 0104; 0104 proposed | The recorder installs first from its signed bundle; only auditd is enabled; 0104: a stranger's bootstrap installs the `sensor` (auditd's and Laurel's configuration) first and gets decoys only over it |
| 0069 | frozen | Anchor-gap and truncation trials stay defined, unmeasured |
| 0070 | in force | The collector is "UNKNOWN starting" for 15 s before audit-stale |
| 0071 | in force | The range trusts the guest image it builds |
| 0072 | dormant | Alarm delivery in local mode shown at the witness install; no witness exists |
| 0073 | amended 0076 | The collector records per-unit CPU; the 7-day computation was never built |
| 0074 | amended 0082, 0089 | The started record carries kernel; the judge component is retired (0089) |
| 0075 | amended 0076 | 9.5 is stopped; passing it never closes floor 0 |
| 0076 | amended 0083, 0104 | Floor 1 first: the floor-0 recorder stays frozen with 43 metrics unmet |
| 0077 | amended 0078, 0079, 0086 | The judge's job, import, table and verify commands and window rules |
| 0078 | amended 0079, 0086 | The judge anchors on the runner's newest result |
| 0079 | amended 0080, 0086 | The judge re-implements the runner's window contract with strict decoding |
| 0080 | amended 0086 | eq and contains compare strings as Laurel decodes them |
| 0081 | in force | range-kvm skips prose-only pull requests; push and the weekly run always build |
| 0082 | superseded by 0089 | balistid-judge wrote state.json and exec.jsonl; retired, its input ended |
| 0083 | amended 0084 | Laurel writes one rotated 512 MiB file with the session id on the host |
| 0084 | in force | balistid status record answers whether Laurel's file is written now |
| 0085, 0094, 0102, 0103 | amended 0087; 0094, 0102, 0103 proposed | Decoys report a read to the phone, with a daily test and a random topic; 0094: their messages lose "shadow", persistence (0097) keeps it; 0102: the test's checks run quietly every 15 min; 0103: `remove decoy` takes only what the install made |
| 0086 | in force | The pilot's data lives in the lab repository; Blue keeps the judge and its test windows |
| 0087 | in force | Traverse-only ACL set by the maintainer, open and perm=wa rules, inode matching |
| 0088 | in force | Every Go package names its ADR in docs_budget; ADRs from 0088 name the existing tool (R9) |
| 0089 | in force | The host judge is retired; floor 0's loss and reconnect metrics wait with the other 23 |
| 0090, 0100, 0101 | in force, proposed, proposed | A file dialog's or file manager's read of a decoy alarms with a label, never a pass; 0100: alerts leave beside the reader, loudest first, and only an unknown program at a decoy or the SSH key rings; 0101: in English, a fixed title no process writes into, two lines of who and one action |
| 0092 | rejected | No scheduled-message dead-man on a laptop: NetworkManager is down before sleep.target, and a suspend opens a silent window |
| 0093 | proposed | The host runner is retired: its code, component and units go; the installer's shared checks move to the decoy and recorder tests |
| 0097, 0099 | proposed | Persistence writes and key reads in the home go to the phone in shadow through the decoy service, one window per technique; 0099: tmpfiles locks the existing startup files and authorized_keys, the daily test checks each |
