# 0091 — A dead-man message waits on ntfy for the decoys

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-04
- Decided-by: jvc0n (by approving this change)
- Agent: claude/opus-5.5
- Amends ADR 0085 (the decoys' messages).

## Context

A decoy service that stops, a machine that is off or a network that is down is noticed today only by the next daily
test, up to a day later. On 2026-12-04 a throwaway topic on ntfy.sh accepted a scheduled message replaced three
times under one sequence ID, a message due in three days, and its deletion; each request answered 200.

## Decision

1. The service schedules "shadow: heartbeat stopped" under the sequence `balistid-deadman`, due in 30 minutes, at
   its start and every 15 minutes after; a failed try is tried again a minute later. Each schedule replaces the
   waiting one, so the message arrives only after 30 minutes without one.
2. A oneshot unit at `sleep.target`, as the service's uid with its sandbox, runs `balistid-decoy sleep`, which
   schedules the same message due in three days, ntfy's longest; the service's next heartbeat after the resume
   brings it back to 30 minutes. A sleep of more than three days alerts.
3. Nothing cancels it: a stop that cancelled would be the off switch of whoever stops the service. An install that
   keeps the service stopped over 30 minutes alerts once.
4. It goes to the alarms' topic with the alarms' sender; the text carries no path. About 96 requests a day.

## Alternatives considered

- Existing tool: ntfy's scheduled messages https://docs.ntfy.sh/publish/: used; no new party, no new secret.
- Existing tool: healthchecks.io https://healthchecks.io: a third party would learn the machine's activity pattern and need its own channel to the phone.
- Existing tool: Uptime Kuma https://github.com/louislam/uptime-kuma: needs an always-on second machine, which there is none (the Pi is unused).
- A timer of the maintainer's user posting the heartbeat: it would need the topic readable by that user, which
  acceptance/4 `user_tampers` forbids ("post to the channel as the service").
- The suspend through logind's D-Bus signal in the service: a D-Bus library and AF_UNIX in its sandbox, for what a
  unit at `sleep.target` does.

## Consequences

- Root, or the service's uid, can keep the heartbeat going while it blinds the decoys: the dead-man catches a
  failure, not an attacker who imitates the service.
- ntfy.sh is the one path: when it is down, neither alarms nor the dead-man arrive.
- Whether a replace counts against ntfy.sh's 250 messages a day is not known (its answer named only 60 requests per
  5 minutes); at most 96 of the 250 go to the heartbeat.
- The publish at a suspend may race the network going down; then a night asleep sends the message once. The first
  nights after the install show it.
