# 0094 — The decoys go live

- Status: proposed (accepted when merged with the maintainer's approval, after the S2 gate decides D3)
- Date: 2026-12-05
- Decided-by: jvc0n (by approving this change after the S2 gate)
- Agent: claude/opus-5.5
- Amends ADR 0085 point 4: the word "shadow" leaves the messages.

## Context

The decoys run in shadow since 2026-12-02 (ADR 0085 point 4): every message says "shadow" until the gate after seven
days, and `acceptance/4.toml` holds the numbers the gate reads. Shadow is only that word. The service sends the same
messages for the same events either way: nothing is silenced in shadow, the file dialog's label (ADR 0090) and the
open window's "N more times" count apply in both, and the daily test is the same. The gate's data by 2026-12-05: the
daily test passed on 3.12. and 5.12. (4.12. failed under an induced stop, D1), the first test after the 4.12.
reinstall saw all three rules, and reads by a relative name or through /proc/self/fd alarm because the service
matches a decoy by its inode.

## Decision

1. The service's messages drop the "shadow: " prefix: "started", "decoy N touched" with its label and counts, "gap in
   laurel's file ...", "test passed <number>", "test failed <number> <cause>". There is no switch back: a message
   either is the product's or does not exist. Persistence messages (ADR 0097) keep "shadow: " until their own week
   ends (amended 2026-12-08); the daily test that also proves them is live.
2. Nothing else changes: the rules, the matching, the channel, what a message may carry (the decoy's number, no path,
   no content, no secret), the daily test and the open window (a reader's window came later, ADR 0090).
3. The change installs as a decoy reinstall from a signed release (names, topic and rules kept); it is merged and
   installed only after the S2 gate decides D3 on `acceptance/4.toml`.

## Alternatives considered

- A setting that turns shadow on or off: a second path to keep tested, and a way to make the alarms say "shadow"
  again without a release.
- A louder message (ntfy priority) in live: not decided here; the gate may ask for it with data on how often the
  harmless readers touch a decoy.

## Consequences

- From the install on, a message on the phone is an alarm, not a trial. The harmless readers the gate counts (an
  agent's rg across the home, a backup, a file dialog) still alarm; the gate decides what to do about them.
- The install needs: the maintainer's approve of this change, the signing of the decoy MANIFEST at the merged
  commit, the stop and start lines for the service, and one cmdcheck.
