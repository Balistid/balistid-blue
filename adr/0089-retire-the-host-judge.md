# 0089 — Retire the host judge

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (by approving this change, which closes acceptance/2 with its missed result of 2026-11-28)
- Agent: claude/opus-5.5
- Supersedes ADR 0082 and ADR 0074 point 1 (the component `judge`); amends ADR 0076 point 1.

## Context

The host judge reads the collector's sealed store (ADR 0074, 0082). That store holds no sensor record since
2026-11-24 (ADR 0083, Context), and since 2026-11-29 the collector is out of the events' path (ADR 0083 point 3):
the judge's input has ended and will not grow. It ran once, on 2026-11-28 (`STATUS.md`). The question it answered,
which runs were an agent's, is answered on the host by Laurel's file, which carries `CLAUDE_CODE_SESSION_ID` since
ADR 0083, counted by `acceptance/3.toml` (`host_probes_with_session`).

## Decision

1. `cmd/balistid-judge`, `deploy/judge`, the installer's component `judge` and its CI build, bundle and tests
   leave the repository. `balistid-install judge` is refused as an unknown component. `internal/detect`'s
   `Judge` field is the lab's judge (ADR 0077) and stays.
2. `acceptance/2.toml` closes with its result as measured on 2026-11-28: the probes missed (STATUS.md at 8e8de38);
   its four other metrics tested a tool that is gone. `probes_assigned`'s question moves to
   `acceptance/3.toml`, whose numbers do not change. The file stays as the record; its `status` says "closed".
3. The installed copy on the host (`/usr/local/lib/balistid/balistid-judge`, `balistid-judge.service`) needs root
   to remove (R8): it is a step in the next root batch the maintainer runs; the results of the one run in
   `/var/lib/balistid/judge` are kept. No installer code is added for it, as ADR 0083 did not for the collector.
4. `THREAT_MODEL.md` row T41 leaves with its two metrics. Floor 0's `loss_per_day` and `reconnects_per_day`
   (`acceptance/0.toml`) are judged from the collector's sealed store, which carries nothing on the host since 0083:
   they are unbound like the 23 metrics in ADR 0076 point 1, until floor 0 is decided. If it thaws, their method is
   built over Laurel's file.

## Alternatives considered

- Keeping it: CI builds, bundles and mutation-tests a binary whose input ended; nothing would ever run it again.
- Pointing it at Laurel's file: a second reader of the raw stream, against ADR 0083's closed group (T6), and R9.

## Consequences

- Floor 0's two metrics wait with the other 23; reviving floor 0 needs a method over Laurel's file.
- Until the maintainer removes it, the host keeps an inert unit and binary that nothing starts.
- Revert: a pull request restoring the removed files from the commit before this one, and ADR 0082.
