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

1. `balistid-fetch-sign <run> <go-release job> <commit>` checks that the run is a green push of `ci.yml` to main at
   the commit, that the commit is on main (a tag named main passes the name), and that the job is that run's green
   go-release, takes the decoy MANIFEST from the job's log by the
   MANIFEST's grammar (one header on a line gh prefixed, three head lines, then a sha256 and a name per line), and
   downloads the bundle into `~/balistid-decoy-<commit 7>`, which it creates and which must not exist.
2. It signs the MANIFEST inside the bundle tar, the one the installer verifies, only if it equals that block: those
   bytes from stdin, so a file swapped after the comparison is not what is signed. `MANIFEST.sig` is written new,
   through no link, then `install.Check` verifies the directory as root will: signature, the key's touch and PIN
   flags, every file's sha256, against the root-owned `allowed_signers`. Only then does it print SHODA. It refuses root.
3. Nothing of the user's environment or gh's config reaches a request or a signature (2026-12-09 review: gh honours
   `http_unix_socket` in `~/.config/gh`, which an agent writes, and sends every request there). `gh auth token` only
   reads the stored token; every other gh call gets a fixed environment, the token, and a config directory and home
   under /proc that cannot exist; ssh-keygen gets only `LC_ALL=C`, as in the installer (no agent socket, no
   `SSH_SK_PROVIDER`, no askpass). The tools are `/usr/bin/gh` and `/usr/bin/ssh-keygen`, no shell.
4. It is a binary of the decoy component (`internal/fetchsign`, `cmd/balistid-fetch-sign`), code-owned, built and
   hashed like the others, written by `balistid-install` to `/usr/local/lib/balistid/balistid-fetch-sign`,
   root:root 0755. The first install of it still goes the old way, the script with its sha256 checked.

## Alternatives considered

- Existing tool: gh https://cli.github.com: it downloads the artifact and prints the log, and is what this program
  runs; it cannot compare a log block with a file or sign, so it is a step, not the whole.
- Existing tool: ssh-keygen https://man.openbsd.org/ssh-keygen: signs (ADR 0053); it is called, not replaced.
- Existing tool: GitHub artifact attestations https://docs.github.com/en/actions/concepts/security/artifact-attestations:
  free for this public repository, signed through Sigstore's public instance, and `gh attestation verify
  --signer-workflow --source-ref --source-digest` would replace the log parsing with a signed provenance. Not taken
  here: the trust root stays GitHub Actions either way, and the go-release job would need `id-token: write`. Proposed
  for the S2 gate as the replacement of ADR 0058's log comparison.
- Keep the script and check its sha256 each time: a step the maintainer forgets once is a silent pass.
- Install it by a root shell from the scratch directory: a root action outside the installer (R1, R8).

## Consequences

- A guest's line (range-kvm prints it behind "guest: ") or a time inside a log line cannot match the header.
- A changed `gh` output format makes it stop, not pass; the maintainer then compares by hand as before.
- Not covered: a compromised `gh`, `ssh-keygen` or system CA store (root-owned), and the key handle
  `~/.ssh/balistid_install_sk`, which the agent can replace; the token still needs a touch and a PIN.
