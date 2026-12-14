#!/usr/bin/env python3
"""Fail on any tracked path outside the repository layout allowlist, and on prose over its caps.

Rule R12 (ENGINEERING.md): running code first, documents about it second. The allowlist is closed:
a path that matches no entry fails, whatever its suffix. Prose files also have line and byte caps.
Only regular files are allowed (no symlinks, no submodules). Every path segment follows a strict
grammar (lowercase, at most one extension from a short list) unless it is one of a few exact names or
a window's file under lab/; the gitleaks default path allowlist matches only names outside that grammar,
so no tracked file can hide from the secret scan by its name. Sizes are measured on the committed blob, not the
checked-out file (which .gitattributes filters could change). Changing either list requires an ADR (adr/0001-repo-governance.md);
code directories are added by the ADR that picks the implementation language.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import re
import subprocess
import sys
from pathlib import Path

# Every Go package and the ADR that chose it (R9): a package not listed is not in the layout. A new package goes into
# NEW_PACKAGES with an ADR from R9_FROM on, which names in its Alternatives the existing tool it weighed:
# "- Existing tool: <name> <url>: <why not>" or "- Existing tool: none found (searched: ...)". LEGACY_PACKAGES are
# the packages of 2026-12-04, covered by ADR 0088; that list only shrinks (LEGACY_MAX).
R9_FROM = 88
LEGACY_MAX = 32
EXISTING_TOOL = re.compile(rb"^- Existing tool: (none found \(searched: [^)]+\)|\S.* https?://\S+: \S.*)$", re.M)
NEW_PACKAGES: dict[str, int] = {}
LEGACY_PACKAGES: dict[str, int] = {
    "cmd/balistid": 48, "cmd/balistid-auditstat": 38, "cmd/balistid-collector": 16, "cmd/balistid-decoy": 85,
    "cmd/balistid-install": 53, "cmd/balistid-lab": 77, "cmd/balistid-ledger": 27,
    "cmd/balistid-pi": 31, "cmd/balistid-range": 9, "cmd/balistid-range-guest": 9, "cmd/balistid-relay": 26,
    "internal/anchor": 27, "internal/auditstat": 38, "internal/buildinfo": 3,
    "internal/collector": 16, "internal/cosign": 29, "internal/decoy": 85, "internal/detect": 77, "internal/entry": 26,
    "internal/install": 53, "internal/link": 27, "internal/rangeguest": 9, "internal/rangejob": 11,
    "internal/rangevm": 9, "internal/rawrecord": 5, "internal/relay": 26, "internal/shard": 5,
    "internal/status": 48, "internal/store": 5, "internal/unixsock": 7, "internal/watch": 31, "internal/wholefile": 3,
}
GO_PACKAGES = {**LEGACY_PACKAGES, **NEW_PACKAGES}

# Prose: (pattern, max lines). Byte cap is lines * BYTES_PER_LINE.
DOCS: tuple[tuple[str, int], ...] = (
    ("README.md", 120),
    ("SECURITY.md", 60),
    ("THREAT_MODEL.md", 123),  # ADR 0014, 0049, 0077, 0083, 0089
    ("ENGINEERING.md", 160),
    ("CLAUDE.md", 80),
    ("AGENTS.md", 60),
    ("STATUS.md", 40),
    ("adr/[0-9][0-9][0-9][0-9]-*.md", 60),
    ("adr/README.md", 100),  # the index of what each ADR still decides
    (".github/pull_request_template.md", 40),
)
BYTES_PER_LINE = 120

# Everything else that may be tracked.
LAYOUT: tuple[str, ...] = (
    "LICENSE",
    ".gitignore",
    ".editorconfig",
    ".gitattributes",
    ".gitleaks.toml",
    "zizmor.yml",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/workflows/*.yml",
    ".github/actionlint.yml",
    ".github/ISSUE_TEMPLATE/*.yml",
    # The README's banner, for GitHub's dark and light theme; both contents are pinned (PINNED).
    ".github/banner-dark.svg",
    ".github/banner-light.svg",
    "githooks/pre-commit",
    "githooks/commit-msg",
    "tools/ci/*.py",
    # The cage's VM harness, run on the maintainer's machine, and the log of its last passing run (ADR 0105).
    "tools/cage-vm/run",
    "tools/cage-vm/guest",
    "tools/cage-vm/osc52",
    "tools/cage-vm/proof",
    "tools/ci/tests/*.py",
    "tools/ci/mutation-blacklist",  # equivalent mutants the mutation gate skips (ADR 0066)
    "acceptance/[0-9].toml",
    "acceptance/cage.toml",  # the cage's numbers (ADR 0105)
    # The judge's test windows, bytes from the runner kept as they are (ADR 0077), match WINDOW_FILE, not this list.
    # Go and deployment layout (ADR 0003).
    "go.mod",
    "go.sum",
    ".golangci.yml",
    *(f"{package}/*.go" for package in GO_PACKAGES),
    *(f"{package}/*/*.go" for package in GO_PACKAGES if package.startswith("internal/")),
    *(f"{package}/testdata/*.{ext}" for package in GO_PACKAGES for ext in ("json", "jsonl")),
    *(f"{package}/*/testdata/*.{ext}" for package in GO_PACKAGES if package.startswith("internal/") for ext in ("json", "jsonl")),
    "packaging/*/PKGBUILD",
    "deploy/audit/*.rules",
    # The cage's root script (ADR 0105).
    "deploy/cage/cage",
    "deploy/auditd/auditd.conf",
    "deploy/laurel/config.toml",
    "deploy/laurel/host.toml",
    "deploy/auditd/laurel-plugin.conf",
    "deploy/sysctl/balistid.conf",
    "deploy/systemd/*.service",
    "deploy/systemd/*.timer",
    # Decoys on the host, by exact name (ADR 0085).
    "deploy/decoy/sysusers.conf",
    "deploy/decoy/tmpfiles.conf",
    "deploy/decoy/balistid-decoy.service",
    # The maintainer's public signing key, the first install's trust anchor (ADR 0053, 0058).
    "deploy/install/allowed_signers",
    # Collector, by exact name (ADR 0016, 0017).
    "deploy/collector/sysusers.conf",
    "deploy/collector/tmpfiles.conf",
    "deploy/collector/balistid-collector.service",
    "deploy/collector/balistid-collector.socket",
    # Ledger, by exact name (ADR 0027).
    "deploy/ledger/sysusers.conf",
    "deploy/ledger/tmpfiles.conf",
    "deploy/ledger/balistid-ledger.service",
    # Attack range (ADR 0009).
    "range/mkosi.conf",
    "range/balistid-range-guest.service",
    "range/balistid-job.conf",
    # The collector in the range image (ADR 0022).
    "range/balistid-range-store.service",
    "range/balistid-collector-range.conf",
    # A rules trial's differing rules before audit-rules.service (ADR 0059, point 5).
    "range/balistid-range-rules.service",
    "range/audit-rules-range.conf",
    # The ledger in the range image, with a key made in the VM (ADR 0027).
    "range/balistid-range-ledger-key.service",
    "range/balistid-ledger-range.conf",
    # Relay, by exact name (ADR 0006, 0026).
    "deploy/relay/sysusers.conf",
    "deploy/relay/balistid-relay.service",
    # auditstat, the one long-running unit with a capability, by exact name (ADR 0038).
    "deploy/auditstat/sysusers.conf",
    "deploy/auditstat/balistid-auditstat.service",
    # Announcements of a clean stop, by exact name (ADR 0030).
    "deploy/announce/balistid-announce.service",
    "deploy/announce/balistid-announce-suspend.service",
    # The Pi's watcher, installed on the Pi by hand, by exact name (ADR 0031).
    "deploy/pi/sysusers.conf",
    "deploy/pi/balistid-pi.service",
    "deploy/pi/balistid-pi-failed.service",
    # The relay-only firewall and the tunnel to the Pi, by exact name (ADR 0032).
    "deploy/net/sysusers.conf",
    "deploy/net/nftables.conf",
    "deploy/net/balistid-net.service",
    # The relay and a pinned litewitness in the range image, its own module (ADR 0026, point 5).
    "range/balistid-relay-range.conf",
    # The Pi's watcher standing in for the Pi in the range image (ADR 0031).
    "range/balistid-pi-range.conf",
    # Its ntfy stand-in for the alarm trials (ADR 0036).
    "range/balistid-range-ntfy.service",
    "range/balistid-range-witness-key.service",
    "range/balistid-range-witness-agent.service",
    "range/balistid-range-witness.service",
    # The tunnel to a namespace standing in for the Pi (ADR 0032, point 4).
    "range/balistid-range-net-key.service",
    "range/balistid-range-pi-net.service",
    "range/balistid-net-range.conf",
    "range/witness/go.mod",
    "range/witness/go.sum",
)

REGULAR_MODES = {"100644", "100755"}
# Exact names allowed outside the grammar (uppercase or a leading dot or two dots).
EXACT_SEGMENTS = {
    "LICENSE", "README.md", "SECURITY.md", "THREAT_MODEL.md", "ENGINEERING.md", "CLAUDE.md",
    "AGENTS.md", "STATUS.md", ".gitignore", ".editorconfig", ".gitattributes", ".gitleaks.toml",
    ".github", "CODEOWNERS", "ISSUE_TEMPLATE", "PKGBUILD", ".golangci.yml",
    "banner-dark.svg", "banner-light.svg",
}
# The only exact names a directory may take; a file's exact name is never a directory's (ADR 0077).
EXACT_DIRS = {".github", "ISSUE_TEMPLATE"}
DIR_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
FILE_RE = re.compile(
    r"^[a-z0-9][a-z0-9_-]*(?:\.(?:md|py|yml|toml|go|mod|sum|json|jsonl|rules|conf|service|socket|timer))?$"
)
# A window holds every file the runner wrote for one result, under its id in lower case (ADR 0079 point 2). The
# .txt names are allowed only here, as leaves; .gitleaks.toml's content_key path takes this id (a test compares them).
WINDOW_ID = r"[0-9]{8}t[0-9]{6}z-[0-9a-f]{8}-[a-z0-9][a-z0-9-]{0,63}"
WINDOW_FILE = re.compile(
    rf"lab/windows/{WINDOW_ID}/(?:result\.json|job-laurel\.txt|job-out\.txt|serial(?:-[1-9][0-9]*)?\.txt)"
)
# Every blob under lab/ is printable ASCII and LF, as gitleaks git skips a binary blob; together they hold at most
# LAB_BYTES (ADR 0079 point 9).
LAB_CONTENT = re.compile(rb"[\x20-\x7e\n]*")
# go-mutesting v2.10.40 skips the mutants a comment marks (internal/annotation): reviewed exceptions go to
# tools/ci/mutation-blacklist by checksum instead.
MUTATION_DIRECTIVE = re.compile(rb"mutator-disable")
LAB_BYTES = 16 << 20
# Characters a source file never needs raw and a reader cannot see or that end a line for some readers: no-break
# space, line and paragraph separators, BOM, zero-width ones and bidi controls (Trojan Source). A tool that
# decodes escapes on write leaves them in code unseen; written as an escape they pass.
INVISIBLE_CODEPOINTS = (0xA0, 0x200B, 0x200C, 0x200D, 0x2028, 0x2029, 0x2060, 0xFEFF, *range(0x202A, 0x202F),
                        *range(0x2066, 0x206A))
INVISIBLE = re.compile("[" + "".join(map(chr, INVISIBLE_CODEPOINTS)) + "]")
# testdata/ holds only .json and .jsonl (LAYOUT), so no source file there is exempt.
SOURCE_SUFFIXES = (".go", ".py", ".sh", ".toml", ".yml", ".yaml")

# Path patterns that the default config of the pinned gitleaks (v8.30.1, config/gitleaks.toml)
# exempts from scanning, minus those the name grammar already blocks (dot or uppercase segments,
# dotted directory names) and with every vendor/ path folded into one pattern. A tracked path matching
# one is refused, except go.mod and go.sum at the root, whose whole content must instead match a strict
# grammar (CONTENT_GRAMMAR), and the collector's socket unit and the README's two banners, whose content is pinned
# (PINNED), so nothing can hide in them.
# Update this list together with GITLEAKS_VERSION in ci.yml.
GITLEAKS_SKIPPED = tuple(re.compile(p) for p in (
    r"gitleaks\.toml",
    r"(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    r"(?i)\.(?:eot|[ot]tf|woff2?)$",
    r"(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    r"go\.(?:mod|sum|work(?:\.sum)?)$",
    r"(?:^|/)vendor/",
    r"(?:^|/)gradlew(?:\.bat)?$",
    r"(?:^|/)gradle\.lockfile$",
    r"(?:^|/)mvnw(?:\.cmd)?$",
    r"(?:^|/)node_modules(?:/.*)?$",
    r"(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$",
    r"(?:^|/)bower_components(?:/.*)?$",
    r"(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js",
    r"(?:^|/)javascript\.json$",
    r"(?:^|/)(?:Pipfile|poetry)\.lock$",
    r"(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
    r"(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$",
    r"\.gem$",
    r"verification-metadata\.xml",
    r"Database.refactorlog",
))
_MOD_PATH = r"[A-Za-z0-9.~_+/-]+"
_MOD_VER = r"v[0-9A-Za-z.+-]+"
CONTENT_GRAMMAR = {
    "go.sum": re.compile(rf"^{_MOD_PATH} {_MOD_VER}(?:/go\.mod)? h1:[A-Za-z0-9+/]{{43}}=$"),
    "go.mod": re.compile(
        rf"^(?:module {_MOD_PATH}|go \d+\.\d+(?:\.\d+)?|toolchain go\d+\.\d+\.\d+"
        rf"|require {_MOD_PATH} {_MOD_VER}(?: // indirect)?|require \(|\t{_MOD_PATH} {_MOD_VER}"
        rf"(?: // indirect)?|\)|)$"
    ),
}
# The range witness module's files take the root's grammar.
CONTENT_GRAMMAR["range/witness/go.sum"] = CONTENT_GRAMMAR["go.sum"]
CONTENT_GRAMMAR["range/witness/go.mod"] = CONTENT_GRAMMAR["go.mod"]

# Files gitleaks skips that no grammar can make safe: every reviewed version is pinned, so any change is a
# change here, in code-owned tools/ci (ADR 0003, point 4), and --range still passes the older commits.
PINNED = {
    "deploy/collector/balistid-collector.socket": {"79d6b3020d547eb7d4ca361afed2b52099583a5d48253d914d7c0890e85f6305"},
    ".github/banner-dark.svg": {"3e0481ef1d3cee7a94a28093b2287f4b01b55d1aaf14cadb49bfff7098e534f6"},
    ".github/banner-light.svg": {"df77e9c5c7af3f084365f0d765d6031a85c5e0363e17b7b5a63e00f546d1a880"},
}
# Files root installs (units, rules, the range image, packages): every line is printable ASCII, no tab,
# at most 200 bytes. Anything else (a NUL, U+2028, a no-break space, a line over systemd's limit) lets
# systemd, auditd or a shell read a line the tests and the review read differently. An allowlist (R7).
# The range image's drop-ins repeat the installed argv and add the range's flags on one ExecStart line (the unit
# tests refuse continuation lines), so their lines may run to 300 bytes; they never reach a host (ADR 0022).
ROOT_INSTALLED = ("deploy/", "range/", "packaging/")


def line_cap(path: str) -> int:
    """The longest line a root-installed file at path may hold."""
    return 300 if path.startswith("range/") else 200


def unreadable_line(data: bytes, path: str) -> int | None:
    """The first line of the root-installed file at path that is not printable ASCII of at most line_cap(path)
    bytes, or None; a path outside range/ (or none) gets 200."""
    pattern = re.compile(rb"[\x20-\x7e]{0,%d}" % line_cap(path))
    for number, line in enumerate(data.split(b"\n"), 1):
        if not pattern.fullmatch(line):
            return number
    return None


def content_violation(path: str, data: bytes) -> str | None:
    """Check files that gitleaks skips line by line against their only legal shape."""
    grammar = CONTENT_GRAMMAR[path]
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return "content is not ASCII"
    if path == "go.sum" and text == "":
        return None
    if text.endswith("\n"):
        text = text[:-1]
    for number, line in enumerate(text.split("\n"), 1):
        if not grammar.match(line):
            return f"line {number} breaks the {path} grammar"
    return None


def grammar_violation(path: str) -> str | None:
    *dirs, name = path.split("/")
    for seg in dirs:
        if seg not in EXACT_DIRS and not DIR_RE.match(seg):
            return f"directory name {seg!r} breaks the name grammar"
    if name not in EXACT_SEGMENTS and not FILE_RE.match(name) and not WINDOW_FILE.fullmatch(path):
        return f"file name {name!r} breaks the name grammar"
    return None


def matches(path: str, pattern: str) -> bool:
    """Match segment by segment so that '*' never crosses a '/'."""
    parts, pats = path.split("/"), pattern.split("/")
    return len(parts) == len(pats) and all(fnmatch.fnmatchcase(p, q) for p, q in zip(parts, pats))


def tracked_entries(repo: Path, rev: str | None = None) -> list[tuple[str, str, str]]:
    """Return (mode, object sha, path) for every index entry, or every entry of a commit's tree."""
    cmd = ["ls-files", "-z", "--stage"] if rev is None else ["ls-tree", "-r", "-z", "--full-tree", rev]
    out = subprocess.run(["git", "-C", str(repo), *cmd], check=True, capture_output=True).stdout
    entries = []
    for record in out.decode("utf-8", "surrogateescape").split("\0"):
        if record:
            meta, path = record.split("\t", 1)
            fields = meta.split()
            # ls-files prints mode, sha, stage; ls-tree prints mode, type, sha.
            mode, sha = (fields[0], fields[1]) if rev is None else (fields[0], fields[2])
            entries.append((mode, sha, path))
    return entries


def commits_in(repo: Path, rev_range: str) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--reverse", rev_range],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    if not out:
        raise SystemExit(f"docs-budget: range {rev_range!r} has no commits")
    return out


def blob(repo: Path, sha: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), "cat-file", "blob", sha],
        check=True,
        capture_output=True,
    ).stdout


def doc_cap(path: str) -> int | None:
    for pattern, cap in DOCS:
        if matches(path, pattern):
            return cap
    return None


# The README's "Repository map" table must name every component directory, and only real paths, so the
# map cannot drift from the tree. Under these roots a component is two levels deep (cmd/<name>/).
MAP_HEADING = "## Repository map"
DEEP_ROOTS = {"cmd", "internal", "deploy", "packaging", "tools"}


def components(paths: set[str]) -> set[str]:
    found = set()
    for path in paths:
        parts = path.split("/")
        if len(parts) > 1:
            depth = 2 if parts[0] in DEEP_ROOTS and len(parts) > 2 else 1
            found.add("/".join(parts[:depth]) + "/")
    return found


def mapped_paths(readme: str) -> set[str]:
    """Backticked paths in the first column of the table under the map heading. The raw text is read, so a
    row hidden in an HTML comment or code fence still counts; accepted, the map is documentation, not a
    boundary, and README.md is not code-owned."""
    found, in_map = set(), False
    for line in readme.splitlines():
        if line.startswith("## "):
            in_map = line.strip() == MAP_HEADING
        elif in_map and line.startswith("|"):
            first = line.split("|")[1] if line.count("|") >= 2 else ""
            found.update(re.findall(r"`([^`]+)`", first))
    return found


def map_violations(repo: Path, entries: list[tuple[str, str, str]]) -> list[str]:
    paths = {path for _, _, path in entries}
    readme = next((sha for _, sha, path in entries if path == "README.md"), None)
    if readme is None:
        return ["README.md: missing; it holds the repository map"]
    mapped = mapped_paths(blob(repo, readme).decode("utf-8", "replace"))
    violations = [f"README.md: repository map has no row for `{c}`" for c in sorted(components(paths) - mapped)]
    known = components(paths) | paths
    for name in sorted(mapped - known):
        violations.append(f"README.md: repository map names `{name}`, which is not a component or a tracked file")
    return violations


def r9_violations(repo: Path, entries: list[tuple[str, str, str]]) -> list[str]:
    adrs = {int(m[1]): sha for _, sha, path in entries if (m := re.fullmatch(r"adr/(\d{4})-[a-z0-9-]+\.md", path))}
    violations = []
    if len(LEGACY_PACKAGES) > LEGACY_MAX:
        violations.append(f"LEGACY_PACKAGES: {len(LEGACY_PACKAGES)} > {LEGACY_MAX}; a new package goes into NEW_PACKAGES")
    violations += [f"{p}: a legacy package names ADR {n:04d}, which is new" for p, n in LEGACY_PACKAGES.items() if n >= R9_FROM]
    for package, number in NEW_PACKAGES.items():
        if number < R9_FROM:
            violations.append(f"{package}: a new package needs an ADR from {R9_FROM:04d} on, not {number:04d} (R9)")
            continue
        if number not in adrs:
            violations.append(f"{package}: its ADR {number:04d} is not tracked")
            continue
        alternatives = blob(repo, adrs[number]).partition(b"## Alternatives considered")[2].split(b"\n## ")[0]
        if not EXISTING_TOOL.search(alternatives):
            violations.append(f"{package}: ADR {number:04d} names no existing tool in its Alternatives (R9)")
    return violations


def invisible_violation(path: str, data: bytes) -> str | None:
    """The first invisible character of a source file, as a violation."""
    if not path.endswith(SOURCE_SUFFIXES):
        return None
    text = data.decode("utf-8", errors="replace")
    found = INVISIBLE.search(text)
    if not found:
        return None
    line = text.count("\n", 0, found.start()) + 1
    return f"line {line} has U+{ord(found.group()):04X} raw; write it as an escape"


def check(repo: Path, rev: str | None = None) -> list[str]:
    violations = []
    lab_bytes = 0
    entries = tracked_entries(repo, rev)
    violations.extend(map_violations(repo, entries))
    violations.extend(r9_violations(repo, entries))
    for mode, sha, path in entries:
        if mode not in REGULAR_MODES:
            violations.append(f"{path}: mode {mode} is not a regular file")
            continue
        problem = grammar_violation(path)
        if problem:
            violations.append(f"{path}: {problem}")
            continue
        if path.endswith(".go") and "testdata" in path.split("/"):
            violations.append(f"{path}: Go code under testdata is never built, vetted or linted")
            continue
        # .gitleaks.toml is skipped by gitleaks itself; that risk is accepted in ADR 0001 (code-owned).
        if path != ".gitleaks.toml" and any(p.search(path) for p in GITLEAKS_SKIPPED):
            if path in PINNED:
                if hashlib.sha256(blob(repo, sha)).hexdigest() not in PINNED[path]:
                    violations.append(f"{path}: content differs from its pinned sha256")
                    continue
            elif path not in CONTENT_GRAMMAR:
                violations.append(f"{path}: gitleaks would skip this path")
                continue
            else:
                problem = content_violation(path, blob(repo, sha))
                if problem:
                    violations.append(f"{path}: {problem}")
                    continue
        # a file with a content grammar (range/witness/go.mod) is checked by it, tabs included
        if path.startswith(ROOT_INSTALLED) and path not in CONTENT_GRAMMAR and (number := unreadable_line(blob(repo, sha), path)):
            violations.append(f"{path}: line {number} is not printable ASCII of at most {line_cap(path)} bytes")
            continue
        if problem := invisible_violation(path, blob(repo, sha)):
            violations.append(f"{path}: {problem}")
            continue
        if path.endswith(".go") and MUTATION_DIRECTIVE.search(blob(repo, sha)):
            violations.append(f"{path}: a go-mutesting directive would let the source skip its own mutants (ADR 0066)")
            continue
        if path.startswith("lab/"):
            data = blob(repo, sha)
            lab_bytes += len(data)
            if not LAB_CONTENT.fullmatch(data):
                violations.append(f"{path}: content is not printable ASCII and LF only")
        cap = doc_cap(path)
        if cap is None:
            if not any(matches(path, pattern) for pattern in LAYOUT) and not WINDOW_FILE.fullmatch(path):
                hint = ": a new Go package goes into NEW_PACKAGES with its ADR (R9)" if path.endswith(".go") else ""
                violations.append(f"{path}: not in repository layout allowlist{hint}")
            continue
        data = blob(repo, sha)
        lines = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
        if lines > cap:
            violations.append(f"{path}: {lines} lines > cap {cap}")
        if len(data) > cap * BYTES_PER_LINE:
            violations.append(f"{path}: {len(data)} bytes > cap {cap * BYTES_PER_LINE}")
    if lab_bytes > LAB_BYTES:
        violations.append(f"lab/: {lab_bytes} bytes > cap {LAB_BYTES}")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--range", dest="rev_range",
                        help="check the tree of every commit in this range, not the index")
    args = parser.parse_args(argv)
    if args.rev_range:
        violations = [f"{c[:12]}: {v}" for c in commits_in(args.repo, args.rev_range)
                      for v in check(args.repo, c)]
    else:
        violations = check(args.repo)
    for v in violations:
        print(f"docs-budget: {v}", file=sys.stderr)
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
