# 0095 — The range's self-test reads a decoy

- Status: proposed (accepted when merged with the maintainer's approval, after S2 gate decision E picks variant b)
- Date: 2026-12-05
- Decided-by: jvc0n (by approving this change after gate decision E)
- Agent: claude/opus-5.5
- Amends ADR 0059 points 3 and 5: the self-test boot loads one rules file besides the repository's.

## Context

The decoys' input is the audit rules and Laurel (ADR 0085, 0087): a change there reaches the live decoys only through
the host's next reinstall and boot, and a broken one is seen by the next daily test, up to a day later. range-kvm runs
on every pull request but never ran a decoy. Gate E's variant (b) keeps the range for exactly this check; this is its
first step, a draft that closes if the gate picks variant (a).

## Decision

1. On the self-test boot only (no trial, no job disk), the guest's rules hook, which runs before audit-rules, draws a
   random decoy name, writes the decoy and a harmless sibling in a root-only directory outside every shipped watch
   tree, and writes `00-balistid-decoy.rules` with the installer's own generator (`decoy.RulesText`). No host decoy's
   name exists in the repository or the image. A job or trial boot refuses the file.
2. The self-test's `audit_rules` reads the kernel's list itself: the decoy file's rules first, by position, then
   exactly the shipped rules (Shipped's count and digest), and auditstat's report equal to that list. The order and
   the count are checked, never a rule's key alone, so no rule under the decoys' key hides in the pin; each of the
   first N payloads is only checked to carry the bytes `balistid-decoy`, what they watch is pinned by the generator's
   tests. The collector's pin is unchanged: in the range it reads `rules-differ`, which no fact judges.
3. A new fact `decoy_read`, expected `caught,caught,quiet,quiet` (roadmap S4's four verdicts, 2026-12-09): before the
   store is read, as root (the guest's unit has no User=), `head` and `base64` read the decoy, `ls -laR` walks its
   directory and `head` reads the sibling; the service's matcher (`decoy.ReadRule`, not its marker filter or size
   limit) must find both reads of the decoy and nothing for the walk or the sibling, each its own verdict: a stat,
   listing or xattr read of a decoy makes no record (ADR 0085, 0087).
4. Draft until the S2 gate's question 7 (roadmap S5's measurement, not a mechanism): a fact `freeze`, expected
   `frozen=5/5,thawed=5/5,refused=3/3`, run before the canary. A worker as balistid-job in a unit the system manager
   holds reads the decoy; once `decoy.ReadRule` finds it in the store, `systemctl freeze` holds within 10 s; the same
   user's three tries (write cgroup.freeze, move the worker into its delegated cgroup, `systemctl thaw`) fail with
   the permission's message; a root thaw keeps the pid and a gapless count. A fact `freeze_escape`, expected (before
   its first run) `worker=frozen,child=running,child_in=user-manager`: a child the worker starts with `systemd-run
   --user` before its read lives in user@.service and runs on. Not measured: an agent's own uid with a session and
   polkit agent, the host's latency. v1 (18c0dba, 10 s from the touch): `frozen=3/5`, two rounds over 10 s with the
   store's wait; the 10 s then moved to the store (written 2026-12-09 while ec400b8 ran, before its result). v2
   (cbf99a1): from the touch 9.6, 8.7, 8.8, 7.8, 8.8 s, so 5/5 under 10 s, margin 0.36 s in round 1; the freeze 3-6
   ms after the read reached the store, the rest the store's wait; the same user refused 3/3 with the messages.

## Alternatives considered

- A separate boot or trial for the decoy: it runs only on request, so a rules change would still reach the host
  unchecked; and it needs the trial machinery variant (b) removes.
- A fixed test decoy in deploy/audit/balistid.rules: Shipped is also the host's pin, so the host would carry the
  range's test rule.
- No check (variant a): every change to the rules or Laurel reaches the live decoys unchecked.

## Consequences

- Not proven here: the host's Laurel writes a file (host.toml), the range's writes the collector's socket, so a break
  in host.toml passes; the service, its state and ntfy stay the host's daily test.
- Only the b64 open rule is shown to fire; the b32 open and the write watch are shown to load.
- On the host the collector compares the whole loaded list with Shipped, so a host with the decoys' rules reads
  `rules-differ` (critic P1 on #354, from before this change; the host's collector does not run now). The recorder's
  sensor-config move at gate E has to settle it.
- The rules trials' own proof is stale (it expects 7 rules); unchanged here.
