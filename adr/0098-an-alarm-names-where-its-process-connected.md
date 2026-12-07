# 0098 — A decoy's or a key read's message names where its process connected

- Status: proposed (accepted when merged with the maintainer's approval, after ADR 0097 and the S2 gate)
- Date: 2026-12-06
- Decided-by: jvc0n (2026-12-06: plan addendum 6; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0097 (the persistence rules file); pilot #362 and the host sample of 2026-12-06.

## Context

Pilot #362 measured four ways a stolen key leaves (HTTP POST, DNS labels, git push, a raw socket), each with a twin
using the same tool. auditd saw every connect of both; only the destination told them apart, and the attacker picks
it; DNS labels looked like any lookup; Falco's default rules saw none. Watching connects for exfiltration alone
therefore cannot tell theft from work. What the service already catches, a decoy read or a read of a real key, says
which process to follow.

## Decision

1. The persistence rules file adds `-a always,exit -F arch=b64|b32 -S connect -F uid=<user> -F a2=16|28
   -k balistid-decoy-net`, one rule per address length (inet, inet6), so the kernel drops local sockets; a short unix
   path can have either length, so the service still keeps inet and inet6 only. `-e 2` forbids a rule per process
   after boot, and the service is unprivileged, so the rule covers the user's uid.
   The key begins with the decoy key, so the follower's byte marker passes it; the service routes it first.
2. A decoy message or a `key-read` message that would go out now waits `NetWait` (10 s, a constant until the shadow
   week says otherwise) and names up to three inet or inet6 destinations of connects made in that time by the
   alarm's process or a process whose parent it is, the rest counted: `...; then connected to 127.0.0.4:4444`.
   A local socket names nothing. A connect raises nothing of its own and is not logged.
3. The window opens at the alarm, so a second read in it is counted as before. A waiting message goes out when a
   record of the decoy rules more than 1 s past its wait by event time is read, or at a tick, after the file is read
   to its end; one still waiting a `NetWait` later says "connects not all read", and an alarm past 16 waiting says
   "connects not watched". A waiting message is owed: the cursor counts it, and a restart sends it counted, without
   its connects. A failed send joins its window's count and goes out at the window's end with its connects.

## Alternatives considered

- Existing tool: the Neo23x0 auditd ruleset https://github.com/Neo23x0/auditd filters connects by `a2=16`/`a2=28`; taken.
- Existing tool: Laurel's `label-keys` and `propagate-labels` would replace the pid/ppid match and reach grandchildren;
  they change the recorder's Laurel config, so they are evaluated before merge, with decision E.

## Consequences

- Volume: the host sample (44 min, 2026-12-06) saw at least 9 new connections a minute of the user's processes, a
  lower bound (shorter ones fall between samples); that is far below what auditd and Laurel carried in #362.
- Noise: within 10 s of a python or curl start, the process or its children connected in 8 % of 169 starts; across
  the whole uid the same window held 3.5 connects on average, which is why only the process and its children count.
- Open: a grandchild's connect is not named (one parent level); a connect after the wait is not named; DNS-label
  exfiltration stays unseen; a decoy message goes out up to `NetWait` later than before.
