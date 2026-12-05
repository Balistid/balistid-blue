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
   the count are checked, never a rule's key alone, so no rule under the decoys' key hides in the pin. The
   collector's pin is unchanged: in the range it reads `rules-differ`, which no fact judges.
3. A new fact `decoy_read`, expected `caught,quiet`: a plain process reads the decoy and the sibling before the store
   is read, and the decoy service's own match (`decoy.ReadRule`) finds the first and not the second.

## Alternatives considered

- A separate boot or trial for the decoy: it runs only on request, so a rules change would still reach the host
  unchecked; and it needs the trial machinery variant (b) removes.
- A fixed test decoy in deploy/audit/balistid.rules: Shipped is also the host's pin, so the host would carry the
  range's test rule.
- No check (variant a): every change to the rules or Laurel reaches the live decoys unchecked.

## Consequences

- Not proven here: the host's Laurel writes a file (host.toml), the range's writes the collector's socket, so a break
  in host.toml passes; the service, its state and ntfy stay the host's daily test.
- The rules trials' own proof is stale (it expects 7 rules); unchanged here.
