"""Tests for tools/ci/release.py (ADR 0011, point 1; ADR 0058): MANIFEST v1, the local build that must match CI's,
and the first-install command that runs only an installer the typed key's signature names (T37).
"""

from __future__ import annotations

import bz2
import concurrent.futures
import gzip
import hashlib
import lzma
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import release  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
TRIGGER = ("name: ci\n\non:\n  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\n"
           "  # The merge queue's group commit runs every job before it lands (ADR 0041).\n"
           "  merge_group:\n    types: [checks_requested]\n"
           "  # Weekly on main, so govulncheck sees advisories published without a new commit.\n"
           "  schedule:\n    - cron: \"17 5 * * 1\"\n")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
PRINCIPAL, NAMESPACE = "maintainer@balistid.dev", "install@balistid.dev"


def go_code(src: str) -> str:
    """Go source without comments, so a commented-out declaration does not count."""
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL))

# ci.yml go-release, the whole job: the builds, the bundle, the printed MANIFEST and root command, the upload.
RELEASE_JOB = """
  go-release:
    needs: [go-static, go-test, go-race, selftest, docs-budget, pin-check, commit-lint, secrets, workflow-lint]
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    env:
      GOFLAGS: -mod=readonly
      GOWORK: "off"
      GOTOOLCHAIN: local
      CGO_ENABLED: "0"
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Install Go (pinned by sha256) and check it against go.mod
        run: |
          curl --retry 3 --retry-all-errors -fsSLo "$RUNNER_TEMP/go.tgz" "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
          echo "$GO_SHA256  $RUNNER_TEMP/go.tgz" | sha256sum -c -
          tar -xzf "$RUNNER_TEMP/go.tgz" -C "$RUNNER_TEMP"
          echo "$RUNNER_TEMP/go/bin" >> "$GITHUB_PATH"
          "$RUNNER_TEMP/go/bin/go" version
          python3 tools/ci/go_gate.py toolchain --go-mod go.mod \\
            --goversion "$("$RUNNER_TEMP/go/bin/go" env GOVERSION)" --expect "$GO_VERSION"
      - name: Reproducible release build (no built binary runs in this job)
        run: |
          flags="-X github.com/Balistid/balistid-blue/internal/buildinfo.Version=${GITHUB_SHA}"
          a="$RUNNER_TEMP/build-a" b="$RUNNER_TEMP/other/build-b"
          mkdir -p "$a" "$b" "$RUNNER_TEMP/home-b" "$RUNNER_TEMP/tmp-b"
          git archive HEAD | tar -x -C "$a"
          git archive HEAD | tar -x -C "$b"
          # balistid-pi runs on the maintainer's arm64 Pi, installed by the hash printed below (ADR 0031).
          for target in balistid:amd64 balistid-auditstat:amd64 balistid-collector:amd64 balistid-ledger:amd64 \\
            balistid-decoy:amd64 balistid-install:amd64 balistid-pi:arm64; do
            cmd="${target%:*}" arch="${target#*:}"
            (cd "$a" && GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags "$flags" -o "$cmd" "./cmd/$cmd")
            (cd "$b" && umask 077 && HOME="$RUNNER_TEMP/home-b" TMPDIR="$RUNNER_TEMP/tmp-b" \\
              GOPATH="$RUNNER_TEMP/gopath-b" GOCACHE="$RUNNER_TEMP/cache-b" GOARCH="$arch" \\
              go build -trimpath -buildvcs=false -ldflags "$flags" -o "$cmd" "./cmd/$cmd")
          done
          # No built binary runs in this job: one run here could change what is bundled before it is
          # hashed. test_release.py checks the -X path names the real variable (it is ignored silently).
          for cmd in balistid balistid-auditstat balistid-collector balistid-ledger \\
            balistid-decoy balistid-install balistid-pi; do
            python3 tools/ci/go_gate.py same "$a/$cmd" "$b/$cmd"
            sha256sum "$a/$cmd"
          done
          for c in recorder decoy sensor cage; do
            python3 tools/ci/release.py manifest --component "$c" --bin "$a" --tree "$a" \\
              --signers "$a/deploy/install/allowed_signers" --commit "$GITHUB_SHA" --out "$RUNNER_TEMP/files-$c"
            mkdir "$RUNNER_TEMP/$c"
            python3 tools/ci/release.py bundle --dir "$RUNNER_TEMP/files-$c" --out "$RUNNER_TEMP/$c/balistid-$c-bundle.tar"
            cp "$RUNNER_TEMP/files-$c/MANIFEST" "$RUNNER_TEMP/$c/MANIFEST"
          done
      # The maintainer signs a MANIFEST only if it equals the one this step prints on a push to main (ADR 0058,
      # point 1). A pull request runs its own workflow and can print anything, so the main workflow prints nothing there.
      - name: MANIFESTs of the recorder, the sensor, the decoys and the cage, and the first-install command
        if: github.event_name == 'push'
        run: |
          for c in recorder decoy sensor cage; do
            echo "MANIFEST of the $c at $GITHUB_SHA:"
            cat "$RUNNER_TEMP/$c/MANIFEST"
          done
          python3 tools/ci/release.py bootstrap --signers deploy/install/allowed_signers
      # The maintainer downloads one, signs its MANIFEST and installs with balistid-install (ADR 0058, 0068).
      - name: Upload the recorder's bundle and its MANIFEST
        if: github.event_name == 'push'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: balistid-recorder-bundle
          path: |
            ${{ runner.temp }}/recorder/balistid-recorder-bundle.tar
            ${{ runner.temp }}/recorder/MANIFEST
          if-no-files-found: error
          retention-days: 30
      - name: Upload the decoys' bundle and its MANIFEST
        if: github.event_name == 'push'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: balistid-decoy-bundle
          path: |
            ${{ runner.temp }}/decoy/balistid-decoy-bundle.tar
            ${{ runner.temp }}/decoy/MANIFEST
          if-no-files-found: error
          retention-days: 30
      - name: Upload the sensor's bundle and its MANIFEST
        if: github.event_name == 'push'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: balistid-sensor-bundle
          path: |
            ${{ runner.temp }}/sensor/balistid-sensor-bundle.tar
            ${{ runner.temp }}/sensor/MANIFEST
          if-no-files-found: error
          retention-days: 30
      - name: Upload the cage's bundle and its MANIFEST
        if: github.event_name == 'push'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: balistid-cage-bundle
          path: |
            ${{ runner.temp }}/cage/balistid-cage-bundle.tar
            ${{ runner.temp }}/cage/MANIFEST
          if-no-files-found: error
          retention-days: 30
"""


class Key:
    """A software signing key made at test runtime in a temp directory; nothing secret is committed. A missing
    ssh-keygen fails the test rather than skipping it."""

    def __init__(self, directory: Path):
        self.path = directory / "k"
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.path)], check=True)
        kind, blob = (self.path.parent / "k.pub").read_text().split()[:2]
        self.signers = f'{PRINCIPAL} namespaces="{NAMESPACE}" {kind} {blob}\n'
        out = subprocess.run([SSH_KEYGEN, "-l", "-f", f"{self.path}.pub"], check=True, capture_output=True, text=True)
        self.fingerprint = out.stdout.split()[1]

    def sign(self, manifest: Path, out: Path, namespace: str = NAMESPACE) -> None:
        sig = manifest.parent / (manifest.name + ".sig")
        sig.unlink(missing_ok=True)
        subprocess.run([SSH_KEYGEN, "-q", "-Y", "sign", "-f", str(self.path), "-n", namespace, str(manifest)], check=True)
        shutil.move(sig, out)


def write_inputs(root: Path, signers: str = "maintainer@balistid.dev x\n", installer: str = "#!/bin/sh\n",
                 component: str = release.FIRST) -> tuple[str, Path, Path, Path]:
    """manifest's inputs for component: its binaries and the installer in bin/, its deploy files in tree/."""
    binaries, deploy = release.COMPONENTS[component]
    bindir = root / "bin"
    bindir.mkdir()
    for name in binaries:
        (bindir / name).write_bytes(b"\x7fELF " + name.encode())
    (bindir / release.INSTALLER).write_text(installer)
    tree = root / "tree"
    for name, rel in deploy.items():
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(f"{name}\n")
    keys = root / "allowed_signers"
    keys.write_text(signers)
    return component, bindir, tree, keys


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = write_inputs(self.tmp, component="decoy")
        self.out = self.tmp / "out"

    def test_manifest_is_v1_with_every_file_sorted_as_sha256sum_writes_it(self):
        digest = release.manifest(*self.inputs, COMMIT, self.out)
        text = (self.out / "MANIFEST").read_text()
        self.assertEqual(digest, hashlib.sha256(text.encode()).hexdigest())
        lines = text.splitlines()
        self.assertEqual(lines[:3], ["balistid-manifest 1", "component decoy", f"commit {COMMIT}"])
        self.assertEqual([line.split("  ")[1] for line in lines[3:]], sorted(release.files("decoy")))
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), sorted([*release.files("decoy"), "MANIFEST"]))
        check = subprocess.run(["sha256sum", "-c", "--strict", "-"], cwd=self.out, capture_output=True,
                               input="\n".join(lines[3:]) + "\n", text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        for name, mode in (("balistid-decoy", 0o755), ("balistid-install", 0o755), ("tmpfiles.conf", 0o644),
                           ("allowed_signers", 0o644)):
            self.assertEqual((self.out / name).stat().st_mode & 0o777, mode, name)

    def test_symlinked_or_missing_input_fails(self):
        deploy = self.inputs[2] / "deploy" / "decoy"
        (deploy / "tmpfiles.conf").unlink()
        with self.assertRaises(FileNotFoundError):
            release.manifest(*self.inputs, COMMIT, self.out)
        (deploy / "tmpfiles.conf").symlink_to(self.inputs[1] / "balistid-decoy")
        with self.assertRaises(ValueError):
            release.manifest(*self.inputs, COMMIT, self.tmp / "out2")

    def test_existing_output_directory_fails(self):
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            release.manifest(*self.inputs, COMMIT, self.out)

    def test_a_commit_that_is_not_40_hex_fails(self):
        for commit in ("main", "4d1be61", "A" * 40, "a" * 41, ""):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                release.manifest(*self.inputs, commit, self.tmp / f"out-{len(commit)}")

    def test_manifest_covers_exactly_deploy_decoy(self):
        self.assertEqual({rel.removeprefix("deploy/decoy/") for rel in release.COMPONENTS["decoy"][1].values()},
                         {p.name for p in (REPO / "deploy" / "decoy").iterdir()})

    def test_every_deploy_source_is_a_tracked_file(self):
        for component, (_, deploy) in release.COMPONENTS.items():
            for name, rel in deploy.items():
                with self.subTest(component=component, name=name):
                    self.assertTrue((REPO / rel).is_file() and not (REPO / rel).is_symlink(), rel)

    # What release.py bundles is what the installer's table installs, under the names it reads; the sensor's
    # files go where the range image puts them (ADR 0068, point 2).
    def test_files_and_names_are_the_installers(self):
        session = go_code((REPO / "internal/rangevm/session.go").read_text())
        image = {src: (dst, mode) for src, dst, mode in re.findall(r'^\t\{"([^"]+)", "([^"]+)", (0o[0-7]+)\},$', session, re.M)}
        programs = dict(re.findall(r'^\t\{"[^"]+", "\.", "\./cmd/([a-z-]+)", "([a-z/._-]+)"\},$', session, re.M))
        self.assertIn("balistid-collector", programs)
        package = "".join(go_code((REPO / "internal/install" / f).read_text())
                          for f in ("recorder.go", "cage.go", "sensor.go"))
        consts = dict(re.findall(r'^(?:\t|const )([a-zA-Z]+) += "([a-z0-9/._-]+)"$', package, re.M))
        tables = {}
        for component, src in (("recorder", "recorder.go"), ("decoy", "decoy.go"), ("cage", "cage.go"), ("sensor", "sensor.go")):
            code = go_code((REPO / "internal/install" / src).read_text())
            table = code[code.index(f"var {component}Table = []target{{"):]
            table = table[:table.index("\n}\n")]
            rows = re.findall(r'^\t\{"([a-z0-9._-]+)", "([a-z0-9/._-]+)", (0o[0-7]+)\},$', table, re.M)
            for name, dest, mode in re.findall(r'^\t\{"([a-z0-9._-]+)", ([a-zA-Z]+ \+ "[^"]+"|[a-zA-Z]+), (0o[0-7]+)\},$', table, re.M):
                head, _, tail = dest.partition(' + "')
                rows.append((name, consts[head] + tail.rstrip('"'), mode))
            for name, head, sep, tail, mode in re.findall(
                    r'^\t\{"([a-z0-9._-]+)", ([a-zA-Z]+) \+ "([^"]+)" \+ ([a-zA-Z]+), (0o[0-7]+)\},$', table, re.M):
                rows.append((name, consts[head] + sep + consts[tail], mode))
            names = [name for name, _, _ in rows] + (["allowed_signers"] if "{signersName, " in table else [])
            tables[component] = names
            if component == "sensor":  # its bundle carries the decoys' files (sensor.go decoyCarried, ADR 0104)
                self.assertIn("carries: decoyCarried", code)
                names = sorted(set(names) | set(tables["decoy"]))
            with self.subTest(component=component):
                self.assertEqual(sorted(names), sorted(release.files(component)))
            checked = 0
            for name, dest, mode in rows:
                source = release.COMPONENTS[component][1].get(name, "")
                # The host's Laurel file goes where the range's goes (ADR 0083).
                source = {"deploy/laurel/host.toml": LaurelConfigTest.RANGE}.get(source, source)
                if image.get(source, ("", ""))[0].startswith("etc/"):
                    with self.subTest(component=component, name=name):
                        self.assertEqual((dest, mode), image[source])
                    checked += 1
                if component == "recorder" and name in release.COMPONENTS[component][0]:
                    with self.subTest(component=component, name=name):
                        self.assertEqual((dest, mode), (programs[name], "0o755"))
                    checked += 1
            self.assertEqual(checked, {"recorder": 9, "decoy": 0, "cage": 0, "sensor": 2}[component])
        self.assertIn('return "balistid-" + c.name + "-bundle.tar"',
                      go_code((REPO / "internal/install/component.go").read_text()))
        # A stranger's first install is the sensor, which the decoys go over (ADR 0104).
        self.assertEqual((release.FIRST, release.BUNDLE), ("sensor", "balistid-sensor-bundle.tar"))
        verify = go_code((REPO / "internal/install/verify.go").read_text())
        self.assertIn(f'sigName     = "{release.SIG}"', verify)
        self.assertIn(f'signersName = "{release.SIGNERS}"', verify)
        self.assertIn("maxSigBytes = 4 << 10", verify)
        self.assertEqual(release.SIG_MAX_BYTES, 4 << 10)
        self.assertIn(f"maxSignersBytes = {release.SIGNERS_MAX_BYTES}", (REPO / "internal/install/signers.go").read_text())
        self.assertIn("const MaxManifestBytes = 64 << 10", (REPO / "internal/install/manifest.go").read_text())
        self.assertEqual(release.MANIFEST_MAX_BYTES, 64 << 10)
        bundle = go_code((REPO / "internal/install/bundle.go").read_text())
        self.assertIn(f"MaxBundleBytes = {release.BUNDLE_MAX_MIB} << 20", bundle)

    # The local build must produce CI's bytes, and nothing else may run in CI's release job: its tail is
    # pinned whole, and its build lines use release.py's flags.
    def test_build_equals_ci(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        job = ci[ci.index("\n  go-release:"):ci.index("\n  selftest:")]
        self.assertEqual(job, RELEASE_JOB)
        self.assertEqual(ci[:ci.index("\npermissions:")], TRIGGER)
        self.assertIn(f'flags="{release.VERSION_FLAG}${{GITHUB_SHA}}"', RELEASE_JOB)
        builds = [line for line in RELEASE_JOB.splitlines() if "go build" in line]
        self.assertEqual(len(builds), 2)
        for line in builds:
            self.assertTrue(line.endswith("go " + " ".join(release.GO_BUILD) + ' "$flags" -o "$cmd" "./cmd/$cmd")'))
        for cmd in {release.INSTALLER}.union(*(binaries for binaries, _ in release.COMPONENTS.values())):
            self.assertIn(f" {cmd}:amd64 ", RELEASE_JOB)
        for setting in ("GOFLAGS: -mod=readonly", 'GOWORK: "off"', 'CGO_ENABLED: "0"', "GOTOOLCHAIN: local"):
            self.assertIn(setting, job)

    # The weekly run has no commit range, so the two range checks skip it, and with them the release.
    def test_scheduled_run_skips_range_checks_and_release(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        for job in ("docs-budget", "commit-lint"):
            self.assertIn(f"\n  {job}:\n    # A scheduled run has no commit range to check.\n"
                          "    if: github.event_name != 'schedule'\n", ci)
        self.assertEqual(ci.count("github.event_name != 'schedule'"), 2)
        self.assertIn("docs-budget", RELEASE_JOB.split("needs:")[1].splitlines()[0])

    # A merge group's range is its own, and only a push or a group lifts the Agent trailer for Dependabot (ADR 0041).
    def test_merge_group_checks_the_groups_range(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        for job in ("docs-budget", "commit-lint"):
            body = ci[ci.index(f"\n  {job}:\n"):]
            body = body[:body.index("\n\n  ")]
            for line in ("          GROUP_BASE: ${{ github.event.merge_group.base_sha }}\n",
                         "          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}\n"):
                with self.subTest(job=job, line=line):
                    self.assertIn(line, body)
        self.assertEqual(ci.count("--dependabot-pr"), 1)
        self.assertIn('          if [ "$EVENT" = "push" ] || [ "$EVENT" = "merge_group" ] || '
                      '[ "$PR_AUTHOR" = "dependabot[bot]" ]; then\n            set -- "$@" --dependabot-pr\n', ci)

    # The bundle is uploaded only after every other check of the same run passed, a job added later included.
    # range-kvm alone is advisory until the maintainer makes it required (ADR 0028, point 4).
    def test_release_needs_every_other_job(self):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        jobs = set(re.findall(r"(?m)^  ([a-z0-9-]+):$", ci[ci.index("\njobs:"):]))
        needs = re.findall(r"(?m)^    needs: \[(.*)\]$", RELEASE_JOB)
        self.assertEqual(len(needs), 1)
        self.assertIn("range-kvm", jobs)
        # range-kvm and mutation run on pull requests and the merge queue only, never on the push a release builds.
        self.assertEqual(set(needs[0].split(", ")), jobs - {"go-release", "range-kvm", "mutation"})

    # -X with a path that names no variable is ignored silently; CI runs no built binary to see it.
    def test_version_flag_names_the_real_variable(self):
        module = re.findall(r"^module (\S+)$", (REPO / "go.mod").read_text(), re.MULTILINE)
        self.assertEqual(release.VERSION_FLAG, f"-X {module[0]}/internal/buildinfo.Version=")
        code = go_code((REPO / "internal/buildinfo/buildinfo.go").read_text())
        self.assertEqual(re.findall(r'(?m)^var Version = "dev"$', code), ['var Version = "dev"'])

    def test_a_commented_out_version_does_not_count(self):
        for src in ('/*\nvar Version = "dev"\n*/\n', '// var Version = "dev"\n'):
            self.assertEqual(re.findall(r'(?m)^var Version = "dev"$', go_code(src)), [])

    def test_build_refuses_a_commit_that_is_not_40_hex(self):
        for commit in ("main", "4d1be61", "A" * 40, "a" * 41):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                release.build(REPO, commit, release.FIRST, self.out)


# The host's Laurel writes one rotated file a group reads and logs the session's id; the range keeps the
# collector's socket (ADR 0083). Any other difference between the two files fails, so they cannot drift apart.
class LaurelConfigTest(unittest.TestCase):
    RANGE = "deploy/laurel/config.toml"
    GROUP = "balistid-read"
    READER = "deploy/decoy/balistid-decoy.service"
    AUDITLOG = {"file": "audit.log", "size": 512 * 1024 * 1024, "generations": 40, "read-groups": [GROUP]}

    def test_the_recorder_bundle_writes_a_rotated_file_its_group_reads(self):
        host = tomllib.loads((REPO / release.COMPONENTS["recorder"][1]["laurel-config.toml"]).read_text())
        lab = tomllib.loads((REPO / self.RANGE).read_text())
        log = host["auditlog"]
        # The whole section, as ADR 0083 point 1 decides it: any other file name, size, number of generations, key
        # or reader fails. Another group could be one that already has members (a user's own group), and then every
        # agent of that user would read the raw stream (T6).
        self.assertEqual(log, self.AUDITLOG)
        for key, value in self.AUDITLOG.items():
            self.assertIs(type(log[key]), type(value), key)      # true == 1 in Python, and Laurel refuses a Boolean
        # Laurel only warns and leaves a group out of the file's ACL when it does not exist.
        sysusers = "".join((REPO / rel).read_text() for name, rel in release.COMPONENTS["recorder"][1].items()
                           if name.endswith("sysusers.conf"))
        self.assertRegex(sysusers, rf"(?m)^g {self.GROUP} -$")
        # No member anywhere under deploy/, however the line is spaced; one unit takes the group, the decoys' (ADR 0085),
        # and only on its one SupplementaryGroups line.
        takers = set()
        for path in sorted((REPO / "deploy").rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(errors="replace")
            with self.subTest(file=str(path.relative_to(REPO))):
                if path.name.endswith("sysusers.conf"):
                    self.assertNotRegex(text, rf"(?m)^\s*m\s+\S+\s+{self.GROUP}(\s|$)")
                if path.suffix in (".service", ".socket", ".timer") and self.GROUP in text:
                    takers.add(path.relative_to(REPO).as_posix())
        self.assertEqual(takers, {self.READER})
        lines = [line.strip() for line in (REPO / self.READER).read_text().splitlines()
                 if self.GROUP in line and not line.lstrip().startswith(("#", ";"))]
        self.assertEqual(lines, [f"SupplementaryGroups={self.GROUP}"])
        lab["auditlog"] = dict(self.AUDITLOG)
        lab["enrich"]["execve-env"] = [*lab["enrich"]["execve-env"], "CLAUDE_CODE_SESSION_ID"]
        self.assertEqual(host, lab)

    def test_the_range_image_keeps_the_collectors_socket(self):
        self.assertNotEqual(release.COMPONENTS["recorder"][1]["laurel-config.toml"], self.RANGE)
        session = go_code((REPO / "internal/rangevm/session.go").read_text())
        self.assertIn(f'\t{{"{self.RANGE}", "etc/laurel/config.toml", 0o644}},\n', session)
        # One source for that destination: a second entry would be copied over the first.
        self.assertEqual(session.count('"etc/laurel/config.toml"'), 1)
        socket = re.findall(r"(?m)^ListenStream=(/\S+)$",
                            (REPO / "deploy/collector/balistid-collector.socket").read_text())
        self.assertEqual(len(socket), 1)
        lab = tomllib.loads((REPO / self.RANGE).read_text())
        self.assertEqual(lab["auditlog"], {"file": f"unix:{socket[0]}"})


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        release.manifest(*write_inputs(self.tmp), COMMIT, self.tmp / "files")

    def test_equal_inputs_give_equal_bytes(self):
        a = release.bundle(self.tmp / "files", self.tmp / "a.tar")
        b = release.bundle(self.tmp / "files", self.tmp / "b.tar")
        self.assertEqual(a, b)
        with tarfile.open(self.tmp / "a.tar") as tar:
            members = tar.getmembers()
        self.assertEqual([m.name for m in members], ["MANIFEST", *release.files(release.FIRST)])
        self.assertTrue(all(m.isreg() and m.uid == 0 and m.mtime == 0 for m in members))

    def test_a_link_in_the_directory_fails(self):
        (self.tmp / "files" / "laurel-plugin.conf").unlink()
        (self.tmp / "files" / "laurel-plugin.conf").symlink_to("/etc/passwd")
        with self.assertRaises(ValueError):
            release.bundle(self.tmp / "files", self.tmp / "a.tar")


class FingerprintTest(unittest.TestCase):
    def test_it_is_the_one_ssh_keygen_prints(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        key = Key(tmp)
        (tmp / "s").write_text(key.signers)
        self.assertEqual(release.fingerprint(tmp / "s"), key.fingerprint)
        for bad in ("", key.signers * 2, key.signers.rstrip("\n"), key.signers.replace(" ssh", "  ssh"),
                    key.signers.replace(key.signers.split()[3], "!!!!")):
            with self.subTest(bad=bad):
                (tmp / "s").write_text(bad)
                with self.assertRaises(ValueError):
                    release.fingerprint(tmp / "s")

    def test_the_readme_publishes_the_committed_key(self):
        # The fingerprint README.md publishes is the committed key's; ownership of both files guards the rest.
        repo = Path(__file__).resolve().parents[3]
        published = re.findall(r"SHA256:[A-Za-z0-9+/]{43}", (repo / "README.md").read_text())
        self.assertEqual(published, [release.fingerprint(repo / "deploy" / "install" / release.SIGNERS)])


class BootstrapTest(unittest.TestCase):
    """Runs the command CI prints, as root types it, with stand-ins for runuser (reads as the caller), logger
    and tar (both recorded) ahead of its fixed PATH, real ssh-keygen and runtime keys, and a stand-in
    balistid-install that records how it ran."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.mark = self.tmp / "ran"
        self.installed = self.tmp / "installed-balistid-install"
        self.log = self.tmp / "log"
        self.log.write_text("")
        self.key = Key(self.subdir("key"))
        self.stage = self.release(self.key, self.key, "stage")
        self.bundle = self.stage / release.BUNDLE
        # A broken variant may stop before its rm; the test removes every copy it caused.
        before = set(Path("/tmp").glob("balistid-install.*"))
        self.addCleanup(lambda: [shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink()
                                 for p in set(Path("/tmp").glob("balistid-install.*")) - before])
        self.stubs = self.tmp / "stubs"
        self.stubs.mkdir()
        for name, body in (("runuser", 'while [ "$1" != -- ]; do shift; done; shift; exec "$@"'),
                           ("logger", ":"), ("tar", '/usr/bin/tar "$@"'), ("head", '/usr/bin/head "$@"'),
                           ("id", "echo 1000")):
            (self.stubs / name).write_text(f'#!/bin/sh\necho "{name} $*" >> {self.log}\n{body}\n')
            (self.stubs / name).chmod(0o755)

    def subdir(self, name: str) -> Path:
        d = self.tmp / name
        d.mkdir()
        return d

    def release(self, signer: Key, listed: Key, name: str, installer: str | None = None,
                namespace: str = NAMESPACE) -> Path:
        """A download directory: the bundle with listed's allowed_signers, its MANIFEST signed by signer."""
        work = self.subdir(name + "-work")
        script = installer or f'#!/bin/sh\necho "$0 $*" > {self.mark}\nls "$2" > {self.mark}.ls\n'
        release.manifest(*write_inputs(work, listed.signers, script), COMMIT, work / "files")
        stage = self.subdir(name)
        release.bundle(work / "files", stage / release.BUNDLE)
        signer.sign(work / "files" / "MANIFEST", stage / release.SIG, namespace)
        return stage

    def printed(self, signers: str | None = None) -> list[str]:
        (self.tmp / "signers").write_text(signers or self.key.signers)
        out = subprocess.run([sys.executable, str(REPO / "tools/ci/release.py"), "bootstrap", "--signers",
                              str(self.tmp / "signers")], capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(len(out), 6)
        self.assertIn("README.md and", out[1])
        self.assertIn("balistid.dev", out[2])
        argv = shlex.split(out[5])
        self.assertEqual(argv[:3], ["/usr/bin/env", "-i", f"PATH={release.ROOT_PATH}"])
        # The installed installer's path stands in the test's directory, so a test decides whether one exists.
        script = argv.index("-c") + 1
        self.assertEqual(argv[script].count(release.INSTALLED), 1)
        argv[script] = argv[script].replace(release.INSTALLED, str(self.installed))
        return [*argv[:2], f"PATH={self.stubs}:{release.ROOT_PATH}", *argv[3:]]

    def run_bootstrap(self, stage: str, argv: list[str] | None = None, env: dict | None = None,
                      maintainer: str = "maint") -> subprocess.CompletedProcess:
        return subprocess.run(argv or self.printed(), input=f"dir={stage}\nuser={maintainer}\n",
                              env=env or {"PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=90)

    def logged(self, name: str) -> list[str]:
        return [line for line in self.log.read_text().splitlines() if line.startswith(name + " ")]

    def assert_ran_nothing(self, r: subprocess.CompletedProcess, mismatch: bool = False):
        """mismatch: ssh-keygen verified, but with a key other than the typed one."""
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists(), "an installer ran")
        want = ["logger -s -t balistid-install the manifest is not signed by the typed key"] if mismatch else []
        want.append(f"logger -s -t balistid-install bootstrap stopped, status {r.returncode}")
        self.assertEqual(self.logged("logger"), want)
        self.log.write_text("")

    def test_the_signed_bundle_runs_its_installer_from_the_copy(self):
        r = self.run_bootstrap(str(self.stage))
        self.assertEqual(r.returncode, 0, r.stderr)
        script, verb, copy, fp = self.mark.read_text().split()
        installer = hashlib.sha256((self.tmp / "stage-work" / "files" / "balistid-install").read_bytes()).hexdigest()
        self.assertEqual((script, verb, fp), (f"{copy}/{installer}", release.FIRST, self.key.fingerprint))
        self.assertTrue(copy.startswith("/tmp/balistid-install."))
        listed = sorted(Path(f"{self.mark}.ls").read_text().split())
        self.assertEqual(listed, sorted([release.BUNDLE, release.SIG, "k", "m", installer]))
        self.assertFalse(Path(copy).exists(), "the root-only copy outlived the bootstrap")
        self.assertEqual(self.logged("runuser"), [f"runuser -u maint -- cat -- {self.stage}/{release.BUNDLE}",
                                                  f"runuser -u maint -- cat -- {self.stage}/{release.SIG}"])
        self.assertEqual(self.logged("tar"), [f"tar -xO {m}" for m in (release.SIGNERS, "MANIFEST", release.INSTALLER)])
        self.assertEqual(self.logged("head"), [f"head -c {n}" for n in (release.BUNDLE_MAX_MIB << 20, release.SIG_MAX_BYTES)])
        for cap in (release.SIGNERS_MAX_BYTES, release.MANIFEST_MAX_BYTES, release.BUNDLE_MAX_MIB << 20):
            self.assertIn(f"( ulimit -f {cap // 512} && timeout 20 tar -xO ", release.BOOTSTRAP)
        self.assertEqual(self.logged("logger"), [])

    def test_another_signer_runs_nothing(self):
        other = Key(self.subdir("other-key"))
        for label, stage, mismatch in (("its own key listed", self.release(other, other, "own"), True),
                                       ("the maintainer's key listed", self.release(other, self.key, "listed"), False)):
            with self.subTest(label):
                self.assert_ran_nothing(self.run_bootstrap(str(stage)), mismatch)

    def test_another_typed_fingerprint_runs_nothing(self):
        other = Key(self.subdir("other-key"))
        self.assert_ran_nothing(self.run_bootstrap(str(self.stage), self.printed(other.signers)), mismatch=True)

    def test_another_namespace_runs_nothing(self):
        stage = self.release(self.key, self.key, "file-ns", namespace="file")
        self.assert_ran_nothing(self.run_bootstrap(str(stage)))

    def test_unsigned_runs_nothing(self):
        (self.stage / release.SIG).unlink()
        self.assert_ran_nothing(self.run_bootstrap(str(self.stage)))

    def test_an_altered_manifest_runs_nothing(self):
        files = self.tmp / "stage-work" / "files"
        (files / "MANIFEST").write_text((files / "MANIFEST").read_text().replace(f"commit {COMMIT}", f"commit {COMMIT[::-1]}"))
        self.bundle.unlink()
        release.bundle(files, self.bundle)
        self.assert_ran_nothing(self.run_bootstrap(str(self.stage)))

    # The command checks no sk flags, so it is the first install only: with an installer in place it reads nothing.
    def test_an_installed_host_runs_nothing(self):
        self.installed.write_text("#!/bin/sh\n")
        r = self.run_bootstrap(str(self.stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists())
        self.assertEqual(self.logged("runuser"), [])
        self.assertIn("logger -s -t balistid-install an installer is installed: run it, not this", self.logged("logger"))

    # A verifier that prints the right line and then fails is a failure: its exit status gates, not only its output.
    def test_a_verifier_that_fails_after_saying_good_runs_nothing(self):
        (self.stubs / "ssh-keygen").write_text('#!/bin/sh\n/usr/bin/ssh-keygen "$@"\nexit 7\n')
        (self.stubs / "ssh-keygen").chmod(0o755)
        r = self.run_bootstrap(str(self.stage))
        self.assertEqual(r.returncode, 7)
        self.assertFalse(self.mark.exists())

    # tar reads the bundle on stdin: a compressed bundle is refused, never handed to a decompressor as root.
    def test_a_compressed_bundle_runs_no_decompressor(self):
        data = self.bundle.read_bytes()
        for name, packed in (("gzip", gzip.compress(data)), ("bzip2", bz2.compress(data)), ("xz", lzma.compress(data))):
            with self.subTest(name):
                for tool in ("gzip", "bzip2", "xz", "zstd", "lzip", "lzma", "lzop", "compress", "uncompress"):
                    (self.stubs / tool).write_text(f'#!/bin/sh\necho "decompressor {tool} $*" >> {self.log}\nexit 1\n')
                    (self.stubs / tool).chmod(0o755)
                self.bundle.write_bytes(packed)
                r = self.run_bootstrap(str(self.stage))
                self.assertEqual(self.logged("decompressor"), [])
                self.assert_ran_nothing(r)

    # tar's own status counts: a bundle it reads only in part, with every member root needs intact, runs nothing.
    def test_a_malformed_bundle_runs_nothing(self):
        data = bytearray(self.bundle.read_bytes())
        with tarfile.open(self.bundle) as tar:
            offset = next(m.offset for m in tar.getmembers() if m.name == "laurel-plugin.conf")
        data[offset + 148] ^= 0x01  # the header checksum of a member root does not extract
        self.bundle.write_bytes(bytes(data))
        r = self.run_bootstrap(str(self.stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists(), "the installer ran from a bundle tar could not read")

    # A member over its cap stops the extraction instead of being cut.
    def test_a_member_over_its_cap_runs_nothing(self):
        stage = self.release(self.key, Key(self.subdir("long-key")), "long")
        files = self.tmp / "long-work" / "files"
        (files / "allowed_signers").write_text(self.key.signers + "#" * release.SIGNERS_MAX_BYTES)
        (stage / release.BUNDLE).unlink()
        release.bundle(files, stage / release.BUNDLE)
        r = self.run_bootstrap(str(stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists())

    # Only a 64-hex digest names what runs: a signed MANIFEST whose installer line holds a path runs nothing outside.
    def test_a_signed_manifest_naming_a_path_runs_nothing(self):
        outside = Path(tempfile.mkdtemp(dir="/tmp", prefix="balistid-test-"))
        self.addCleanup(shutil.rmtree, outside)
        hit = self.tmp / "executed"
        (outside / "evil").write_text(f"#!/bin/sh\ntouch {hit}\n")
        (outside / "evil").chmod(0o755)
        files = self.tmp / "stage-work" / "files"
        text = re.sub(r"(?m)^[0-9a-f]{64}(  balistid-install)$", rf"../{outside.name}/evil\1", (files / "MANIFEST").read_text())
        self.assertIn(f"../{outside.name}/evil  balistid-install", text)
        (files / "MANIFEST").write_text(text)
        self.bundle.unlink()
        release.bundle(files, self.bundle)
        self.key.sign(files / "MANIFEST", self.stage / release.SIG)
        r = self.run_bootstrap(str(self.stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(hit.exists(), "a file the MANIFEST named by path ran")
        self.assertFalse(self.mark.exists())

    # The signature binds the MANIFEST; an installer that is not the one it names never runs, signed or not.
    def test_another_installer_under_a_good_signature_runs_nothing(self):
        files = self.tmp / "stage-work" / "files"
        (files / "balistid-install").write_text(f"#!/bin/sh\ntouch {self.mark}\n")
        self.bundle.unlink()
        release.bundle(files, self.bundle)
        r = self.run_bootstrap(str(self.stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists())

    def test_typed_stage_and_maintainer_are_never_parsed(self):
        marker = self.tmp / "expanded"
        for stage, user in ((f"/tmp/$(touch {marker})", "maint"), (str(self.stage), f"maint$(touch {marker})"),
                            (f"/tmp/`touch {marker}`", "maint")):
            with self.subTest(stage=stage, user=user):
                self.run_bootstrap(stage, maintainer=user)
                self.assertFalse(marker.exists())

    # Root's shell may carry a PATH, TMPDIR or exported function that answers "Good" for any signature.
    def test_root_shell_environment_does_not_reach_the_check(self):
        tmpdir = self.tmp / "agent-tmp"
        tmpdir.mkdir()
        good = f'echo "Good \\"{NAMESPACE}\\" signature for {PRINCIPAL} with ED25519 key {self.key.fingerprint}"'
        (self.tmp / "ssh-keygen").write_text(f"#!/bin/sh\n{good}\n")
        (self.tmp / "ssh-keygen").chmod(0o755)
        other = Key(self.subdir("other-key"))
        env = {"PATH": f"{self.tmp}:{os.environ['PATH']}", "TMPDIR": str(tmpdir),
               "BASH_FUNC_ssh-keygen%%": f"() {{ {good}; }}"}
        self.assert_ran_nothing(self.run_bootstrap(str(self.release(other, other, "env")), env=env), mismatch=True)
        self.assertEqual(list(tmpdir.iterdir()), [])

    def test_a_fifo_does_not_hang_the_root_shell(self):
        self.bundle.unlink()
        os.mkfifo(self.bundle)
        r = self.run_bootstrap(str(self.stage))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.mark.exists())

    def test_an_empty_or_relative_stage_runs_nothing(self):
        for stage in ("", "relative/stage", "-"):
            with self.subTest(stage=stage):
                self.assert_ran_nothing(self.run_bootstrap(stage))
                self.assertEqual(self.logged("runuser"), [])

    def test_printed_command_has_no_placeholder_and_no_single_quote(self):
        self.assertNotIn("'", release.BOOTSTRAP)
        self.assertEqual(self.printed()[-1], self.key.fingerprint)
        self.assertNotIn("set -e", release.BOOTSTRAP)

    def test_lines_without_their_prefix_run_nothing(self):
        r = subprocess.run(self.printed(), input=f"{self.stage}\nmaint\n", env={"PATH": os.environ["PATH"]},
                           capture_output=True, text=True, timeout=60)
        self.assert_ran_nothing(r)

    # A typo in the wrapper may make sh read commands from the typed lines (-s) or treat the script as
    # a file name: the typed lines must only assign, so a program planted at the typed path never runs.
    def test_a_mistyped_wrapper_runs_nothing_typed(self):
        hit = self.tmp / "executed"
        planted = self.tmp / "planted"
        planted.write_text(f"#!/bin/sh\ntouch {hit}\n")
        planted.chmod(0o755)
        argv = self.printed()
        flag = argv.index("-c")
        for letter in "abcdefghijklmnopqrstuvwxyz":
            with self.subTest(letter=letter):
                broken = [*argv[:flag], f"-{letter}", *argv[flag + 1:]]
                subprocess.run(broken, input=f"dir={planted}\nuser={planted}\n", env={"PATH": os.environ["PATH"]},
                               cwd=self.tmp, capture_output=True, text=True, timeout=60)
                self.assertFalse(hit.exists())
                self.assertFalse(self.mark.exists())

    def test_a_system_account_never_reads_the_bundle(self):
        (self.stubs / "id").write_text(f'#!/bin/sh\necho "id $*" >> {self.log}\necho 0\n')
        self.assert_ran_nothing(self.run_bootstrap(str(self.stage), maintainer="root"))
        self.assertEqual(self.logged("runuser"), [])

    # Root types this by hand: no dropped character anywhere, and none of the typos that turned a test into a
    # command, a redirect or a background job in the gate, may run an installer the typed key did not sign.
    def test_no_dropped_or_mistyped_character_runs_another_installer(self):
        other = Key(self.subdir("other-key"))
        hit = self.tmp / "executed"
        evil = self.release(other, other, "evil", installer=f"#!/bin/sh\ntouch {hit}\n")
        text = release.BOOTSTRAP
        variants = [(f"drop {i}: {text[max(0, i - 12):i + 12]!r}", text[:i] + text[i + 1:]) for i in range(len(text))]
        gate = range(text.index("v=$("), text.index("*) logger"))
        for c in "!:>&$*":
            variants += [(f"{c!r} at {i}", text[:i] + c + text[i + 1:]) for i in gate]
            variants += [(f"{c!r} before {i}", text[:i] + c + text[i:]) for i in gate]
        # The evil release is live: typed with its own key's fingerprint, the unbroken command runs it.
        own = self.printed(other.signers)
        subprocess.run(own, input=f"dir={evil}\nuser=maint\n", env={"PATH": os.environ["PATH"]}, capture_output=True,
                       text=True, timeout=60)
        self.assertTrue(hit.exists())
        hit.unlink()
        argv = self.printed()
        script = argv.index("-c") + 1

        def run(variant: str) -> None:
            subprocess.run([*argv[:script], variant, *argv[script + 1:]], input=f"dir={evil}\nuser=maint\n",
                           env={"PATH": os.environ["PATH"]}, cwd=self.tmp, capture_output=True, text=True, timeout=60)

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(run, [v for _, v in variants]))
        if hit.exists() or self.mark.exists():
            for label, variant in variants:  # name the first variant that ran it
                hit.unlink(missing_ok=True)
                self.mark.unlink(missing_ok=True)
                run(variant)
                self.assertFalse(hit.exists() or self.mark.exists(), label)
            self.fail("an installer ran, but no variant alone runs it again")


if __name__ == "__main__":
    unittest.main()
