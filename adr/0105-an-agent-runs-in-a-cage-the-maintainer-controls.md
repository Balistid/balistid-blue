# 0105 — An agent runs in a cage the maintainer stops, freezes and cleans

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-14
- Decided-by: jvc0n (the plan approved in plan mode 2026-12-14 ~21:30; this change by approving it)
- Agent: claude/opus-5.5

## Context

The witness tells the maintainer what an agent did; nothing yet bounds what an agent on this host can reach while it
works. Agents run as the maintainer, with their keys, sessions and terminal. A cage was built and measured outside
this repository (`balistid-cage`, 14 Dec 2026): two Codex security rounds, a critic, VM runs 17 to 23 against written
predictions, and Product's acceptance on a clean Arch image (12 of 13 bars, the thirteenth fixed and measured since).
The lead decided it becomes an optional component here, so it ships through the same signature, installer and remove.

## Decision

1. `cage` is a root bash script at `/usr/local/bin/cage`, installed by `balistid-install cage <dir>` from the signed
   release, never by the bootstrap. It runs agents as a separate expired account, `agent`, in that account's
   `user-<uid>.slice`, through `systemd-run` with a private /tmp, /dev/shm and IPC, ProtectSystem=strict and
   ProtectHome=tmpfs with only its own home bound in. The maintainer's home is out of its sight.
2. `cage setup <project>` (root, password) makes the account, its clone of the project, a NOPASSWD sudoers line for
   the maintainer (`run`, `fetch`, `freeze`, `thaw`, `kill`, `status`), a polkit rule that refuses linger, and its
   lines in `cron.deny` and `at.deny`. `cage remove --yes` takes each back.
3. `freeze`, `thaw` and `kill` act on the whole slice through systemd and the cgroup freezer. `kill` cleans the home
   but the clones and the agents' login files, and fails while anything of the account still runs. A root-only flock
   orders launches against `kill`; an interactive run carries a one-time admission that `kill` revokes.
4. Work leaves the cage only by `cage fetch`: the clone's bundle into `refs/remotes/cage/*`, with no hook, submodule
   fetch or maintenance and with object checks. Output reaches the terminal through tmux with the clipboard off, or
   through `cat -v`; `--raw` keeps the bytes and refuses a terminal.
5. `balistid-install remove cage --yes` runs `cage remove --yes`, then removes the script only if it is the file the
   install recorded (`/usr/local/lib/balistid/cage-installed`, its sha256).
6. Proof is local: the VM harness under `tools/cage-vm/` writes its log with the sha256 of the script it put in the
   image and the line its gates print. A CI gate fails a change to the script without a log of that sha. It guards
   against a forgotten run, not a lie: an agent makes the VM proof, and it can be forged. The boundary is the
   maintainer's approval under CODEOWNERS and the FIDO signature (T9). A verified proof (a VM in CI) comes when the
   cage goes to anyone but the maintainer. The log covers the harness's gates; the rest of `acceptance/cage.toml`
   is Product's cagetest on the same sha.

## Why not an existing tool alone (R9)

bwrap, firejail and nono confine one process tree by its file view and network, which the agent's own sandbox also
does; none gives a separate uid the maintainer can freeze, kill and clean from outside without a password, and a
process that daemonizes leaves their tree. `systemd-run --uid` alone gives the slice but no clean home, no fetch path
and no terminal filter. The cage composes those (systemd, cgroup v2, sudoers, polkit, tmux, git bundle) and adds
only the order between them. An agent's own sandbox still runs inside it (acceptance K2, K3).

## Consequences

- Nothing in the cage limits the network yet (README limit; acceptance N rows wait for the next step).
- What the agent writes in its clone and login files survives a kill by design; `cage fetch` never runs it.
- Root's script is trusted code: a change ships with a VM log of its sha (point 6).
