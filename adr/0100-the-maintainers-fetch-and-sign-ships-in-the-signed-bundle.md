# 0100 — The maintainer's fetch and sign step ships in the signed bundle

- Status: proposed (accepted when merged with the maintainer's approval)
- Date: 2026-12-09
- Decided-by: jvc0n (2026-12-09: plan addendum; this change by approving it)
- Agent: claude/opus-5.5
- Amends ADR 0053 and 0058: the maintainer still compares and signs, from a root-owned program, not from a script.

## Context

ADR 0058 has the maintainer sign a MANIFEST only if it equals the one the push CI run on main printed. On 2026-12-09
that comparison, the download and the signature ran as one script in a directory the agents write. An agent could
change it to print a match it never checked, so the maintainer had to check the script's sha256 before each run. Each
install also took about sixteen manual steps, the maintainer's main obstacle to installing at all.

## Decision

1. `balistid-fetch-sign <run> <go-release job> <commit>` downloads the decoy bundle, takes the decoy MANIFEST from
   that job's log by the MANIFEST's own grammar (its three head lines, then a sha256 and a name per line), and signs
   the downloaded MANIFEST only if it equals that block, the run is a green push to main at the commit and the job is
   that run's green go-release. It signs with `ssh-keygen -Y sign` without an agent socket, so the token's touch and
   PIN stay on the terminal, and verifies against the root-owned `/etc/balistid/allowed_signers`. It refuses root.
2. It is a binary of the decoy component (`internal/fetchsign`, `cmd/balistid-fetch-sign`), built and hashed like
   the others and written by `balistid-install` to `/usr/local/lib/balistid/balistid-fetch-sign`, root:root 0755.
   The maintainer runs that copy; the first install of it still goes the old way, the script with its sha256 checked.
3. It changes nothing before the checks, and nothing but `~/balistid-decoy-<commit 7>`, which must not exist, and its
   `MANIFEST.sig`. Its output is the match and the verification, or STOP with the reason.

## Alternatives considered

- Existing tool: gh https://cli.github.com: it downloads the artifact and prints the log, and is what this program
  runs; it cannot compare a log block with a file or sign, so it is a step, not the whole.
- Existing tool: ssh-keygen https://man.openbsd.org/ssh-keygen: signs and verifies (ADR 0053); it is called, not
  replaced.
- Keep the script and check its sha256 each time: a step the maintainer forgets once is a silent pass.
- Install it by a root shell from the scratch directory: a root action outside the installer (R1, R8).

## Consequences

- The comparison reads only the go-release job's log, never the whole run's, and a guest's line (range-kvm prints it
  behind "guest: ") cannot match the header line exactly.
- A changed `gh` output format makes it stop, not pass; the maintainer then compares by hand as before.
- Not covered: a compromised `gh` or `ssh-keygen` on the host; both are root-owned system binaries.
