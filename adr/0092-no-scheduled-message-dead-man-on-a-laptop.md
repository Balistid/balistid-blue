# 0092 — No scheduled-message dead-man on a laptop

- Status: rejected (2026-12-04, built as #348 and closed after the critic's NO-GO; S2 gate decision D4)
- Date: 2026-12-04
- Decided-by: jvc0n (closed #348; the leader decided D4 for him)
- Agent: claude/opus-5.5

## Context

A silent decoy service is noticed only by the next daily test, up to about a day late (ADR 0085). The proposal: the
service keeps one message waiting on ntfy under a sequence ID, due in 30 minutes and scheduled again every 15
minutes; a oneshot at `sleep.target` pushes it to three days over a suspend. ntfy.sh accepted the replaces, the
three-day delay and the deletion on 2026-12-04. It was built (#348) and reviewed once by a critic.

## Decision

Not built. Two findings make it either false or a hole on a laptop:

1. **The pre-sleep message cannot go out.** NetworkManager disconnects wlan0 before "Reached target Sleep" in 77 of
   77 suspends from 2026-11-23 to 2026-12-04 (the journal; 0 to 5 s before). Every suspend over 30 minutes would send
   a false "heartbeat stopped", about 2.4 a day on this machine. ADR 0030 point 4 met the same order.
2. **The three-day delay is a silent window anyone at the user's uid can open.** The user may suspend (polkit
   default), and at resume, as a member of wheel, cut the network through NetworkManager without a password before
   the service's next heartbeat, whose 15 minutes count on the monotonic clock. The phone then stays silent up to
   three days while the decoys are blind, without root or the service's uid.

The laptop's dead-man is the daily test and "shadow: started" after every start (S2 gate, residual of D4).

## Alternatives considered

- Existing tool: healthchecks.io https://healthchecks.io: it cannot tell a laptop's sleep from its death either, and adds a party.
- Existing tool: Uptime Kuma https://github.com/louislam/uptime-kuma on a Pi: the same blindness to sleep; the Pi is unused.
- A test every two hours while awake: catches a silent service within two hours, but its absence is noticed only
  by the maintainer, and it costs 12 messages a day.

## Consequences

- A proposal of a dead-man for this host has to answer both findings first.
- The branch `feat/decoy-deadman` stays as the record of what was built.
