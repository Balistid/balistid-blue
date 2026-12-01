# 0086 — The pilot's data moves to the lab repository

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-01
- Decided-by: jvc0n (2026-12-01: consent in session to remove the exact 77 files; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0077 (point on `agent-errors.jsonl`), 0079 and 0080 where they place the pilot's pairs, rules and results
  in this repository; changes the layout allowlist of `tools/ci/docs_budget.py`.

## Context

The rule pairs pilot (ADR 0077-0080) now lives in the lab repository with its pairs, rules, results and blind rule
author, where its recompute reproduces 14 of 21, 0 of 22 and 1 of 1 (lab main e20a947; the author as the same blob
at ed0a91e). Blue keeps the judge (`cmd/balistid-lab`, `internal/detect`) and the recorded windows, which the host
judge's decoder test reads for `decoder_disagrees` (`acceptance/2.toml`).

## Decision

1. `lab/pairs`, `lab/rules`, `lab/results` and `tools/lab/write-rules.py` leave this repository; git history keeps them.
   The layout allowlist no longer admits those paths or `lab/agent-errors.jsonl`; `lab/windows` stays by `WINDOW_FILE`.
2. Without pairs and rules no window here is valid, so `acceptance/1.toml` (floor 1) is measured in the lab
   repository from now on; the file stays as it was decided. The CI step comparing `balistid-lab table lab` twice
   and from a fresh tree is removed: over no valid window it would pass with nothing compared.
3. The windows are the judge's test data, not a lab result.

## Alternatives considered

- Keep pairs and rules here so the table has data: the pilot's data would live in two repositories.
- Make the CI step fail on no valid window: it would fail on every pull request.

## Consequences

- A change to the judge's table code is checked here by the unit tests of `internal/detect` only, no longer over
  the pilot's data. The lab repository keeps the table the judge produced and recomputes the verdicts from it; no
  repository runs the table twice or from a fresh tree any more.
- Revert: restore the four paths from git history and the CI step.
