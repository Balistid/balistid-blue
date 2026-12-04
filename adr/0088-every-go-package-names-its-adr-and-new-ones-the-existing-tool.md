# 0088 — Every Go package names its ADR, and a new one names the existing tool it weighed

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (R9 audit of 2026-12-03 and its remediation plan; this change by approving it)
- Agent: claude/opus-5.5

## Context

R9 says not to write a sensor someone maintains. The audit of 2026-12-03 (an independent architect, read only) found
that the sensor follows it. Five components were decided without naming an existing tool: the runner (0011), the
collector (0016), the installer's carrier (0058), the judge's rule format (0077) and the decoys (0085). The template
line in 0000 asks for it, but nothing checks it, and `docs_budget.py` let any `cmd/*/*.go` or `internal/*/*.go` in.

## Decision

1. `docs_budget.py` lists every Go package with the number of the ADR that chose it. A Go file or a testdata file
   in a package that is not listed is outside the layout. An internal package's subpackages inherit its entry.
2. The packages of 2026-12-04 are `LEGACY_PACKAGES`, a list that only shrinks (`LEGACY_MAX`). A new package goes into
   `NEW_PACKAGES` with an ADR numbered 0088 or later, which carries in its Alternatives a line
   `- Existing tool: <name> <url>: <why not>` or `- Existing tool: none found (searched: <where>)`. CI fails without it.
3. Older ADRs are not edited, because most of them are at the 60-line cap. For the five gaps, this ADR records what
   was not weighed then:
   - 0011, the runner: no existing tool named; systemd units with a timer are the carrier already.
   - 0016, the collector: auditbeat, the Wazuh agent and osquery were not weighed. On the host, Laurel's own file
     carries the record since 0083, and the collector is frozen with floor 0 (0076).
   - 0058, the install carrier: a signed pacman package was not weighed. pacman verifies OpenPGP signatures, not
     the maintainer's FIDO2 SSH key (INFERRED), so the signed MANIFEST stays.
   - 0077, the rule format: Sigma, chosen in the stack notes, dropped out silently. A Sigma subset for `rule.go` is
     decided by its own ADR before S3.
   - 0085, the decoys: Canarytokens, now in 0085's Alternatives.

## Alternatives considered

- Existing tool: none found (searched: golangci-lint linters, GitHub for "ADR lint" checkers): the check is about
  this repository's own map of packages to decisions.
- One line added to each older ADR: 12 of the 17 named ADRs are at the 60-line cap, so each would lose content.
- A list of grandfathered ADRs: a second mechanism of exceptions; the number 0088 is one boundary.

## Consequences

A new package fails CI until its ADR names the existing tool. The judge's removal, a separate change, also removes
its entry. The audit's other verdicts wait for their own decisions.
