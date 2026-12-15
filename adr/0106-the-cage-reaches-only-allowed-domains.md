# 0106 — The cage reaches only allowed domains, from a network of its own

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-15
- Decided-by: jvc0n (the plan approved in plan mode 2026-12-15 ~09:20; the network namespace of point 1 was added after
  it, and this text and its numbers are decided by approving this change)
- Agent: claude/opus-5.5

## Context

The cage (ADR 0105) bounds files and processes, not the network: an npm postinstall in the clone can read its `.env`
and send it anywhere. An agent still needs its API, package registries and GitHub, so cutting the network is no answer.

## Decision

1. Every process of the cage runs in one network namespace of its own, which holds a loopback and no route. Its own
   servers on localhost work, the maintainer's are not there, and nothing leads out. A run whose namespace is missing
   does not start.
2. One port leads out: a systemd socket inside the namespace hands each connection through `systemd-socket-proxyd` to
   tinyproxy, from Arch's extra repository, in a unit and under a system account of its own. `FilterDefaultDeny` with
   `FilterType fnmatch` makes its list an allowlist of whole host names: `github.com` admits neither `evilgithub.com`
   nor `github.com.evil.net`. CONNECT goes to port 443 only.
3. An nftables table of the cage's own, `inet balistid_cage`, is the second layer, in the host's namespace: whatever the
   cage's uid sends there is dropped and counted, so a process of the cage outside its namespace reaches nothing. The
   proxy's account is held to ports 80 and 443 and the resolver, and kept off the host's localhost. `cage run` refuses
   to start without the table. No rule names another uid, the maintainer's included.
4. A service that sends on a caller's behalf sends under its own uid, from the host's network, so neither layer sees it.
   The cage needs no DNS, as CONNECT carries the name, so it loses its ways to ask: `/run/systemd/resolve` is
   inaccessible to it, and a D-Bus policy refuses its account systemd-resolved, and avahi and cups where they run.
5. The account holds no subordinate ids: a process under one would carry another uid.
6. `cage setup` turns it on. `sudo cage net` shows the list, the counters and the names refused; `cage net allow
   <domain>` and `deny` ask for the password, as they change what the cage may do. `cage net allow '*'` opens every domain
   through the proxy, for work that reads the open web, until `cage net deny '*'`; `cage net` and `cage status` say so.
   `cage remove` takes all of it back.
7. The default list is short: the hosts Claude Code and Codex document or were measured to need, npm's and PyPI's
   registries, and GitHub. Object stores where anyone may own a bucket (`storage.googleapis.com`) and telemetry are out.
8. An agent's ordinary work counts as much as the blocking (npm, pip, git, its own servers). Where the two collide, the
   work wins and this ADR names the limit.

## Why not an existing tool alone (R9)

nftables alone knows addresses, not names, and by uid it cannot tell the cage's own localhost from the maintainer's. A
namespace alone has no way out. tinyproxy alone is advice: a process that ignores `HTTPS_PROXY` goes straight out. `nono
proxy` filters names as well, but Arch has it only as a binary in the AUR. The change composes the kernel's namespaces,
systemd's socket units, nftables and tinyproxy, and adds no filter or daemon of its own.

## Consequences

- **The allowlist narrows exfiltration, it does not stop it.** A postinstall can still send a `.env` to an allowed
  host: a gist or a push to GitHub with a stranger's token, a publish to npm. The proxy sees the host's name, not the
  content, and no TLS is opened to look. Keys that matter do not belong in the cage's clone.
- A CDN that serves other sites behind an allowed name (domain fronting) is inside that name.
- With `'*'` the list narrows nothing, and the local network's web servers (ports 80 and 443) are reached too. The
  maintainer's localhost, other ports and any way around the proxy stay closed. The numbers are the default's, the list.
- A local service this ADR does not name, reached over a Unix or D-Bus socket and willing to send for anyone, is a way
  out.
- A tool that ignores the proxy variables, SSH and QUIC do not work in the cage. git over HTTPS does.
- The numbers are `acceptance/cage-net.toml`, approved here before the first commit of the layer's code (R3).
