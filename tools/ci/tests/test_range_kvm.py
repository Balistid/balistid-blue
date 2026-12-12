"""Tests for tools/ci/range_kvm.py and its CI job (ADR 0028): the self-test runs only on a GitHub-hosted
runner with KVM, from pinned inputs, without secrets or extra capabilities, and every way it cannot run
fails the job instead of skipping it (R6)."""

from __future__ import annotations

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "ci"))
import range_kvm  # noqa: E402

CI = REPO / ".github" / "workflows" / "ci.yml"
TRIAL_WORKFLOW = REPO / ".github" / "workflows" / "range-trial.yml"
HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}


class Recorder:
    """Stands in for subprocess.run; the docker call returns exit."""

    def __init__(self, exit: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.exit = exit

    def __call__(self, argv, **_kw) -> subprocess.CompletedProcess:
        self.calls.append(list(argv))
        if argv[0] == "docker":
            print("docker ran")
        return subprocess.CompletedProcess(argv, self.exit if argv[0] == "docker" else 0)


def ci_job(name: str) -> str:
    text = CI.read_text(encoding="utf-8")
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", text, re.M | re.S)
    if m is None:
        raise AssertionError(f"ci.yml has no job {name}")
    return m.group(1)


class Pins(unittest.TestCase):
    def test_image_is_pinned_by_digest(self) -> None:
        self.assertRegex(range_kvm.IMAGE, r"^docker\.io/library/archlinux@sha256:[0-9a-f]{64}$")

    def test_host_tools_come_from_a_dated_snapshot(self) -> None:
        self.assertRegex(range_kvm.SNAPSHOT, r"^\d{4}/\d{2}/\d{2}$")
        self.assertIn("archive.archlinux.org/repos/%s/", range_kvm.CONTAINER_SCRIPT)
        self.assertNotIn("pacman -Sy ", range_kvm.CONTAINER_SCRIPT)

    def test_docker_gets_kvm_and_no_added_privilege(self) -> None:
        argv = range_kvm.docker_argv(Path("/r"), Path("/s"), Path("/c"), 1001)
        self.assertIn("/dev/kvm", argv)
        self.assertIn("/r:/src:ro", argv)
        for wide in ("--privileged", "--cap-add", "--network=host", "--pid=host", "--userns=host"):
            self.assertFalse(any(a.startswith(wide) for a in argv), wide)
        envs = [argv[i + 1] for i, a in enumerate(argv) if a in ("--env", "-e")]
        self.assertEqual(envs, [f"SNAPSHOT={range_kvm.SNAPSHOT}", "RANGE_UID=1001"])
        self.assertEqual(argv[argv.index(range_kvm.IMAGE) + 1:][:3], ["/usr/bin/bash", "-c", range_kvm.CONTAINER_SCRIPT])

    def test_the_build_runs_unprivileged_with_a_fixed_environment(self) -> None:
        script = range_kvm.CONTAINER_SCRIPT
        self.assertIn("exec runuser -u range -- /usr/bin/env -i ", script)
        user_part = script.split("exec runuser", 1)[1]
        self.assertNotIn("sudo", user_part)
        self.assertIn("GOTOOLCHAIN=local", user_part)
        self.assertIn('"$HOME/balistid-range" run "$image"', user_part)
        # A trial's name is data from the environment, never part of the script's text (ADR 0037).
        self.assertIn('RANGE_TRIAL="${RANGE_TRIAL:-}" PATH=/usr/bin', script)
        self.assertIn('"$HOME/balistid-range" trial "$RANGE_TRIAL" "$image"', user_part)

    def test_a_trial_goes_in_by_environment_only(self) -> None:
        argv = range_kvm.docker_argv(Path("/r"), Path("/s"), Path("/c"), 1001, "silence-ledger")
        envs = [argv[i + 1] for i, a in enumerate(argv) if a in ("--env", "-e")]
        self.assertEqual(envs, [f"SNAPSHOT={range_kvm.SNAPSHOT}", "RANGE_UID=1001", "RANGE_TRIAL=silence-ledger"])
        self.assertNotIn("silence-ledger", range_kvm.CONTAINER_SCRIPT)


class PacmanTries(unittest.TestCase):
    """The archive stalls: the container's pacman download of the same snapshot gets three tries, 30 s and 60 s apart,
    then fails the job; the install runs once and is never tried again. The step runs here with pacman and sleep
    replaced by shell functions that record their calls."""

    DOWNLOAD = "pacman -Syyuuw --noconfirm --needed git go"
    INSTALL = "pacman -Suu --noconfirm --needed git go"

    def run_step(self, fails: int, install_ok: bool = True) -> tuple[int, list[str]]:
        script = range_kvm.CONTAINER_SCRIPT
        step = script[script.index("for try in"):script.index("useradd ")]
        fake = (f'n=0; pacman() {{ echo "pacman $*" >> "$LOG"; if [ "$1" = -Syyuuw ]; then n=$((n+1)); '
                f'[ "$n" -gt {fails} ]; else [ {int(install_ok)} = 1 ]; fi; }}; '
                'sleep() { echo "sleep $1" >> "$LOG"; }\n')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            log.touch()
            done = subprocess.run(["/usr/bin/bash", "-euo", "pipefail", "-c", fake + step, "bash", "git", "go"],
                                  env={"LOG": str(log), "PATH": "/usr/bin"}, capture_output=True, check=False)
            return done.returncode, log.read_text(encoding="utf-8").splitlines()

    def test_two_download_failures_then_one_install(self) -> None:
        dl = self.DOWNLOAD
        self.assertEqual(self.run_step(fails=2), (0, [dl, "sleep 30", dl, "sleep 60", dl, self.INSTALL]))

    def test_three_download_failures_fail_the_job_before_the_install(self) -> None:
        code, calls = self.run_step(fails=3)
        self.assertNotEqual(code, 0)
        self.assertEqual(calls, [self.DOWNLOAD, "sleep 30", self.DOWNLOAD, "sleep 60", self.DOWNLOAD])

    def test_a_failed_install_is_not_tried_again(self) -> None:
        code, calls = self.run_step(fails=0, install_ok=False)
        self.assertNotEqual(code, 0)
        self.assertEqual(calls, [self.DOWNLOAD, self.INSTALL])

    def test_one_try_when_it_works_and_the_stall_limit_stays(self) -> None:
        self.assertEqual(self.run_step(fails=0), (0, [self.DOWNLOAD, self.INSTALL]))
        self.assertNotIn("DisableDownloadTimeout", range_kvm.CONTAINER_SCRIPT)


class FailsClosed(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.kvm = self.work / "kvm"
        # The test's temporary directory is small; one test below raises the need again.
        patch = mock.patch.object(range_kvm, "MIN_FREE", 0)
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def main(self, env=HOSTED, run=None, kvm=None) -> tuple[int, Recorder]:
        rec = run or Recorder()
        code = range_kvm.main(["--work", str(self.work / "w"), "--repo", str(self.work)], env=env, run=rec,
                              kvm=kvm or self.kvm, sysctl=self.work / "no-sysctl")
        return code, rec

    def test_a_bad_trial_name_fails_before_anything_runs(self) -> None:
        for name in ("", "Silence", "a b", "x" * 33, "../x", "$(id)", "a;b"):
            rec = Recorder()
            with contextlib.redirect_stderr(io.StringIO()):
                code = range_kvm.main(["--work", str(self.work / "w"), "--repo", str(self.work), "--trial", name],
                                      env=HOSTED, run=rec, kvm=Path("/dev/null"), sysctl=self.work / "no-sysctl")
            self.assertEqual((code, rec.calls), (1, []), name)

    def test_refuses_outside_a_github_hosted_runner(self) -> None:
        for env in ({}, {"GITHUB_ACTIONS": "true"}, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}):
            code, rec = self.main(env=env, kvm=Path("/dev/null"))
            self.assertEqual(code, 1, env)
            self.assertEqual(rec.calls, [], env)

    def test_missing_kvm_fails_instead_of_skipping(self) -> None:
        code, rec = self.main()
        self.assertEqual(code, 1)
        self.assertEqual(rec.calls, [])

    def test_kvm_that_is_not_a_device_fails(self) -> None:
        self.kvm.write_text("")
        code, rec = self.main()
        self.assertEqual(code, 1)
        self.assertEqual(rec.calls, [])

    def test_too_little_disk_fails(self) -> None:
        with mock.patch.object(range_kvm, "MIN_FREE", 1 << 62):
            code, rec = self.main(kvm=Path("/dev/null"))
        self.assertEqual(code, 1)
        self.assertEqual(rec.calls, [])

    def test_a_failed_self_test_fails_the_job(self) -> None:
        code, rec = self.main(run=Recorder(exit=1), kvm=Path("/dev/null"))
        self.assertEqual(code, 1)
        self.assertEqual(rec.calls[-1][0], "docker")

    def test_a_passing_self_test_passes(self) -> None:
        code, rec = self.main(kvm=Path("/dev/null"))
        self.assertEqual(code, 0)
        self.assertEqual(rec.calls[0][:3], ["sudo", "tee", "/etc/udev/rules.d/99-kvm4all.rules"])

    def test_workflow_commands_are_off_while_the_build_prints(self) -> None:
        for exit in (0, 1):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.main(run=Recorder(exit=exit), kvm=Path("/dev/null"))
            lines = out.getvalue().splitlines()
            at = lines.index("docker ran")
            stop = re.fullmatch(r"::stop-commands::([0-9a-f]{32})", lines[at - 1])
            self.assertIsNotNone(stop, lines)
            self.assertEqual(lines[at + 1:at + 3], ["", f"::{stop[1]}::"])

    def result(self, body: str, run_id: str = "20261030T054612Z-2d22e141") -> Path:
        state = self.work / "w" / "state"
        out = state / "balistid-range" / "results" / run_id
        out.mkdir(parents=True)
        (out / "result.json").write_text(body, encoding="utf-8")
        return state

    def test_a_failed_verdict_becomes_one_escaped_annotation(self) -> None:
        state = self.result('{"verdict": "FAIL", "reason": "pi_reach=\\"x\\"\\n::set-output name=a::b\\r 100%"}')
        line = range_kvm.verdict_annotation(state)
        self.assertEqual(line, "::error title=range-kvm self-test::FAIL: pi_reach=\"x\"%0A::set-output name=a::b%0D 100%25")
        self.assertNotRegex(line, "[\r\n]")

    def test_a_passing_run_or_none_gives_no_annotation_and_garbage_one(self) -> None:
        self.assertIsNone(range_kvm.verdict_annotation(self.work / "w" / "state"))
        state = self.result('{"verdict": "PASS", "reason": "all facts"}')
        self.assertIsNone(range_kvm.verdict_annotation(state))
        self.result("[1, 2]", run_id="20261030T060000Z-ffffffff")
        self.assertIn("could not be read", range_kvm.verdict_annotation(state))
        self.result('{"verdict": "PASS"}', run_id="zzz-not-a-run")  # sorts last, never chosen
        self.assertIn("could not be read", range_kvm.verdict_annotation(state))

    def test_a_planted_link_or_fifo_is_not_read(self) -> None:
        state = self.result('{"verdict": "FAIL", "reason": "r"}')
        target = state / "balistid-range" / "results" / "20261030T070000Z-00000000"
        target.mkdir()
        (target / "result.json").symlink_to(state / "balistid-range" / "results" / "20261030T054612Z-2d22e141" / "result.json")
        self.assertIn("could not be read", range_kvm.verdict_annotation(state))
        fifo = state / "balistid-range" / "results" / "20261030T080000Z-11111111"
        fifo.mkdir()
        os.mkfifo(fifo / "result.json")
        self.assertIn("could not be read", range_kvm.verdict_annotation(state))

    def test_an_expected_verdict_gets_no_annotation(self) -> None:
        # The launcher exits 0 when a control gives its expected MISS: no error for the run (ADR 0037).
        self.result('{"verdict": "MISS", "reason": "control missed as required"}')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = range_kvm.main(["--work", str(self.work / "w"), "--repo", str(self.work), "--trial", "rate-control-drop"],
                                  env=HOSTED, run=Recorder(exit=0), kvm=Path("/dev/null"), sysctl=self.work / "no-sysctl")
        self.assertEqual(code, 0)
        self.assertNotIn("::error", out.getvalue())

    def test_an_unexpected_pass_is_annotated_as_itself(self) -> None:
        # A control that must miss and passes: the launcher exits 1, and the annotation shows the PASS it got.
        self.result('{"verdict": "PASS", "reason": "every number stored"}')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = range_kvm.main(["--work", str(self.work / "w"), "--repo", str(self.work), "--trial", "rate-control-drop"],
                                  env=HOSTED, run=Recorder(exit=1), kvm=Path("/dev/null"), sysctl=self.work / "no-sysctl")
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue().splitlines()[-1], "::error title=range-kvm trial rate-control-drop::PASS: every number stored")

    def test_a_failed_run_without_result_is_annotated(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.main(run=Recorder(exit=1), kvm=Path("/dev/null"))
        self.assertEqual(out.getvalue().splitlines()[-1],
                         "::error title=range-kvm self-test::no result: the build or self-test failed (exit 1)")

    def test_the_annotation_comes_after_workflow_commands_are_back(self) -> None:
        out = io.StringIO()
        with mock.patch.object(range_kvm, "verdict_annotation", return_value="::error::FAIL"), \
                contextlib.redirect_stdout(out):
            self.main(run=Recorder(exit=1), kvm=Path("/dev/null"))
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[-1], "::error::FAIL")
        self.assertRegex(lines[-2], r"::[0-9a-f]{32}::")


class HostLines(unittest.TestCase):
    """Only the guest's whole marked lines of printable ASCII reach a trial's log, bounded, from the newest run, while
    workflow commands are off (T30)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.state = self.work / "w" / "state"
        patch = mock.patch.object(range_kvm, "MIN_FREE", 0)
        patch.start()
        self.addCleanup(patch.stop)

    def run_dir(self, run_id: str, serial: bytes) -> Path:
        # The layout itself is pinned by TestHostLinesOfARealTrialLayout in internal/rangevm.
        out = self.state / "balistid-range" / "results" / run_id
        out.mkdir(parents=True)
        (out / "result.json").write_text('{"verdict": "INVALID", "reason": "r"}', encoding="utf-8")
        (out / "serial.log").write_bytes(serial)
        return out

    def test_only_whole_marked_printable_lines(self) -> None:
        mark = b"[   10.408037] guest[555]: balistid-range-guest: host: "
        self.run_dir("20261103T000000Z-00000000", mark + b"old run\n")
        self.run_dir("20261103T010000Z-11111111", b"\n".join([
            mark + b"store read: audit idle after 3.2s, <nil>\r",
            b"[    9.100000] kernel: " + mark + b"inside another line",
            b"balistid-range-guest: host: no console prefix", b"[   10.408037] laurel[5]: balistid-range-guest: host: x",
            mark + b"caf\xc3\xa9", mark + b"bell\x07", mark + b"x" * 301, mark,
            b"[   10.5] guest[555]: balistid-range-guest: host: short time",
            b"[   10.408037] guest[555]: balistid-range-guest: collector \"x\"",
            mark + b"loss record seq 7 balistid-loss",
            mark + b"second boot",
        ]))
        self.assertEqual(range_kvm.host_lines(self.state), [
            "balistid-range-guest: host: store read: audit idle after 3.2s, <nil>",
            "balistid-range-guest: host: loss record seq 7 balistid-loss",
            "balistid-range-guest: host: second boot",
        ])

    def test_bounded_and_no_planted_link_or_fifo(self) -> None:
        out = self.run_dir("20261103T010000Z-11111111", b"[   10.408037] guest[555]: balistid-range-guest: host: y\n" * 1000)
        self.assertEqual(len(range_kvm.host_lines(self.state)), range_kvm.HOST_LINES)
        (out / "serial.log").unlink()
        secret = self.work / "secret"
        secret.write_bytes(b"[   10.408037] guest[555]: balistid-range-guest: host: from outside\n")
        (out / "serial.log").symlink_to(secret)
        self.assertEqual(range_kvm.host_lines(self.state), [])
        (out / "serial.log").unlink()
        os.mkfifo(out / "serial.log")
        self.assertEqual(range_kvm.host_lines(self.state), [])
        self.assertEqual(range_kvm.host_lines(self.work / "none"), [])

    def test_a_planted_run_or_results_directory_is_not_followed(self) -> None:
        mark = b"[   10.408037] guest[555]: balistid-range-guest: host: "
        self.run_dir("20261103T010000Z-11111111", mark + b"the real run\n")
        elsewhere = self.work / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "result.json").write_text('{"verdict": "PASS", "reason": "planted"}', encoding="utf-8")
        (elsewhere / "serial.log").write_bytes(mark + b"from a planted directory\n")
        results = self.state / "balistid-range" / "results"
        (results / "20991231T235959Z-ffffffff").symlink_to(elsewhere, target_is_directory=True)
        self.assertEqual(range_kvm.host_lines(self.state), [])
        self.assertIn("could not be read", range_kvm.verdict_annotation(self.state))
        (results / "20991231T235959Z-ffffffff").unlink()
        self.assertEqual(range_kvm.host_lines(self.state), ["balistid-range-guest: host: the real run"])
        moved = self.work / "moved-results"
        results.rename(moved)
        results.symlink_to(moved, target_is_directory=True)
        self.assertEqual(range_kvm.host_lines(self.state), [])
        self.assertIn("could not be read", range_kvm.verdict_annotation(self.state))

    def test_a_trial_or_a_pull_requests_self_test_prints_them_while_commands_are_off_a_push_does_not(self) -> None:
        self.run_dir("20261103T010000Z-11111111", b"[   10.408037] guest[555]: balistid-range-guest: host: ::error::not a command\n")
        for argv, event, shown in ((["--trial", "rate-burst"], "push", True), ([], "pull_request", True),
                                   ([], "merge_group", True), ([], "push", False), ([], "", False)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                range_kvm.main(["--work", str(self.work / "w"), "--repo", str(self.work), *argv],
                               env={**HOSTED, "GITHUB_EVENT_NAME": event},
                               run=Recorder(exit=1), kvm=Path("/dev/null"), sysctl=self.work / "no-sysctl")
            lines = out.getvalue().splitlines()
            guest = "guest: balistid-range-guest: host: ::error::not a command"
            self.assertEqual(guest in lines, shown, lines)
            if shown:
                stop = next(i for i, line in enumerate(lines) if line.startswith("::stop-commands::"))
                resume = next(i for i, line in enumerate(lines) if re.fullmatch(r"::[0-9a-f]{32}::", line))
                self.assertLess(stop, lines.index(guest))
                self.assertLess(lines.index(guest), resume)


class Workflow(unittest.TestCase):
    def test_job_runs_the_script_with_no_secret_or_write_permission(self) -> None:
        job = ci_job("range-kvm")
        self.assertEqual(re.findall(r"(?m)^\s+(?:- )?run: (.*)$", job), ["|"])
        script = job.split("run: |\n", 1)[1]
        self.assertEqual([line.strip() for line in script.splitlines() if line.strip() and not line.strip().startswith("#")], [
            'if [ "$EVENT" = pull_request ] || [ "$EVENT" = merge_group ]; then',
            'range="$(python3 tools/ci/change_range.py)"',
            'if python3 tools/ci/range_kvm.py --prose-only "$range"; then exit 0; fi',
            "fi",
            'python3 tools/ci/range_kvm.py --work "$RUNNER_TEMP/range"'])
        for name, expr in (("EVENT", "github.event_name"), ("PR_BASE", "github.event.pull_request.base.sha"),
                           ("PR_HEAD", "github.event.pull_request.head.sha"),
                           ("GROUP_BASE", "github.event.merge_group.base_sha"),
                           ("GROUP_HEAD", "github.event.merge_group.head_sha")):
            self.assertIn(f"{name}: ${{{{ {expr} }}}}", job)
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("persist-credentials: false", job)
        # The workflow's contents: read applies, and the state directory the tested code writes is never uploaded.
        for needle in ("secrets.", "github.token", "permissions:", "continue-on-error", "|| true", "actions/upload-artifact@"):
            self.assertNotIn(needle, job)
        self.assertNotRegex(job, r"(?m)^    if:")
        self.assertRegex(CI.read_text(encoding="utf-8"), r"(?m)^permissions:\n  contents: read\n\n")

    def test_job_tests_the_tree_that_would_land(self) -> None:
        # Like every other job: the merge commit, whose workflow then runs its own script.
        self.assertNotIn("ref:", ci_job("range-kvm"))


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


class ProseOnly(unittest.TestCase):
    """ADR 0081: only a change made entirely of allowlisted prose skips the KVM run; anything else runs it."""

    @staticmethod
    def files(*paths: str) -> list[tuple[str, str, str]]:
        return [("100644", "100644", p) for p in paths]

    def test_prose_paths_skip(self) -> None:
        for paths in (["README.md"], ["STATUS.md", "adr/0081-range-kvm-skips-prose-only-changes.md"],
                      [".github/banner-dark.svg", ".github/ISSUE_TEMPLATE/bug.yml", ".github/pull_request_template.md"]):
            with self.subTest(paths=paths):
                self.assertTrue(range_kvm.prose_only(self.files(*paths)))
        self.assertTrue(range_kvm.prose_only([("000000", "100644", "STATUS.md"), ("100644", "000000", "SECURITY.md")]))

    def test_a_prose_path_that_is_not_a_plain_file_runs(self) -> None:
        for old, new in (("100644", "120000"), ("120000", "100644"), ("100644", "100755"), ("000000", "160000")):
            with self.subTest(old=old, new=new):
                self.assertFalse(range_kvm.prose_only([(old, new, "README.md")]))

    def test_anything_else_runs(self) -> None:
        for extra in ("cmd/balistid/main.go", "range/mkosi.conf", "deploy/audit/balistid.rules", "go.mod",
                      ".github/workflows/ci.yml", "tools/ci/range_kvm.py", "adr/0081-x.go", "adr/sub/0081-x.md",
                      "README.md.bak", "lab/pairs/x.json", "docs/README.md", "Readme.md", "README.md\n", "",
                      ".github/banner.svg", ".github/ISSUE_TEMPLATE/../workflows/ci.yml"):
            with self.subTest(extra=extra):
                self.assertFalse(range_kvm.prose_only(self.files("README.md", extra)))
        self.assertFalse(range_kvm.prose_only([]))

    def repo_with_change(self, files: dict[str, str], rename: tuple[str, str] | None = None) -> tuple[Path, str]:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        git(tmp, "init", "-q")
        git(tmp, "config", "user.email", "t@example.invalid")
        git(tmp, "config", "user.name", "t")
        (tmp / "README.md").write_text("a\n")
        (tmp / "main.go").write_text("package main\n")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        base = git(tmp, "rev-parse", "HEAD").strip()
        for name, text in files.items():
            (tmp / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp / name).write_text(text)
        if rename:
            git(tmp, "mv", *rename)
        git(tmp, "add", "-A")
        git(tmp, "commit", "-q", "--allow-empty", "-m", "change")
        return tmp, f"{base}..{git(tmp, 'rev-parse', 'HEAD').strip()}"

    def prose_exit(self, repo: Path, rev_range: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = range_kvm.main(["--prose-only", rev_range, "--repo", str(repo)])
        return rc, out.getvalue()

    def test_a_readme_change_skips_and_says_so(self) -> None:
        rc, out = self.prose_exit(*self.repo_with_change({"README.md": "b\n"}))
        self.assertEqual((rc, out), (0, "range-kvm: skipped, the change is prose only (ADR 0081): README.md\n"))

    def test_code_or_a_rename_out_of_prose_runs(self) -> None:
        for files, rename in (({"README.md": "b\n", "main.go": "package main // x\n"}, None),
                              ({}, ("main.go", "STATUS.md")), ({}, None)):
            with self.subTest(files=files, rename=rename):
                self.assertEqual(self.prose_exit(*self.repo_with_change(files, rename))[0], 1)

    def test_a_symlink_or_executable_readme_runs(self) -> None:
        for change in ("symlink", "chmod"):
            with self.subTest(change=change):
                repo, _ = self.repo_with_change({})
                base = git(repo, "rev-parse", "HEAD").strip()
                if change == "symlink":
                    (repo / "README.md").unlink()
                    (repo / "README.md").symlink_to("main.go")
                else:
                    (repo / "README.md").chmod(0o755)
                git(repo, "add", "-A")
                git(repo, "commit", "-q", "-m", change)
                self.assertEqual(self.prose_exit(repo, f"{base}..{git(repo, 'rev-parse', 'HEAD').strip()}")[0], 1)

    def test_a_bad_range_or_git_failure_runs_and_nothing_else_starts(self) -> None:
        repo, rev_range = self.repo_with_change({"README.md": "b\n"})
        for bad in ("", "HEAD~1..HEAD", rev_range + " --output=x", rev_range.split("..")[1], "f" * 40 + ".." + "e" * 40):
            with self.subTest(bad=bad):
                self.assertEqual(self.prose_exit(repo, bad)[0], 1)
        calls: list[list[str]] = []

        def failing_git(argv, **_kw) -> subprocess.CompletedProcess:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 128, b"README.md\0", b"fatal")  # partial output is not trusted

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = range_kvm.main(["--prose-only", rev_range, "--repo", str(repo)], run=failing_git)
        self.assertEqual((rc, [c[0] for c in calls]), (1, ["git"]))
        self.assertEqual(calls[0][-2:], [rev_range, "--"])  # the range is never read as a path or an option

    def test_unreadable_raw_output_runs(self) -> None:
        good = ":100644 100644 " + "a" * 40 + " " + "b" * 40 + " M\0README.md\0"
        for out in (good[:-1] + "x", "garbage\0README.md\0", good + ":100644\0", ":100644 100644 x y M\0README.md\0"):
            with self.subTest(out=out[:40]):
                def fake(argv, out=out, **_kw) -> subprocess.CompletedProcess:
                    return subprocess.CompletedProcess(argv, 0, out.encode(), b"")
                try:
                    changes = range_kvm.changed_paths("a" * 40 + ".." + "b" * 40, fake, Path("."))
                except range_kvm.RangeError:
                    continue
                self.assertFalse(range_kvm.prose_only(changes), changes)

    def test_prose_only_takes_no_work_or_trial(self) -> None:
        for extra in (["--work", "x"], ["--trial", "fido"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                range_kvm.main(["--prose-only", "a" * 40 + ".." + "b" * 40, *extra])


class TrialWorkflow(unittest.TestCase):
    def test_dispatch_runs_one_trial_with_the_payload_from_env(self) -> None:
        # repository_dispatch runs main's definition, so the dispatched commit cannot rewrite it (ADR 0037).
        text = TRIAL_WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  repository_dispatch:\n    types: \[range-trial\]\n\n")
        self.assertNotIn("workflow_dispatch", text)
        runs = re.findall(r"(?m)^\s+(?:- )?run: (.*)$", text)
        self.assertEqual(runs, ["""'[[ "$SHA" =~ ^[0-9a-f]{40}$ && "$TRIAL" =~ ^[a-z0-9-]{1,32}$ ]]'""",
                                'python3 tools/ci/range_kvm.py --work "$RUNNER_TEMP/range" --trial "$TRIAL"'])
        payload = "${{ github.event.client_payload.sha }}", "${{ github.event.client_payload.trial }}"
        self.assertEqual(re.findall(r"\$\{\{.*?\}\}", text), [payload[0], payload[1], payload[0], payload[1]])
        self.assertIn(f"          ref: {payload[0]}\n", text)
        # The check runs before the checkout, and only env and the checkout's ref take the payload.
        self.assertLess(text.index("=~ ^[0-9a-f]{40}$"), text.index("actions/checkout@"))
        self.assertEqual(len(re.findall(r"(?m)^          (?:SHA|TRIAL|ref): \$\{\{", text)), 4)

    def test_bad_payload_stops_pre_checkout(self) -> None:
        # The first step's own test, run as the runner runs it: bash with the payload in SHA and TRIAL.
        text = TRIAL_WORKFLOW.read_text(encoding="utf-8")
        check = re.findall(r"(?m)^\s+(?:- )?run: '(.*)'$", text)[0]
        sha = "0123456789abcdef0123456789abcdef01234567"

        def ok(s: str, t: str) -> bool:
            env = {"PATH": "/usr/bin:/bin", "SHA": s, "TRIAL": t}
            return subprocess.run(["bash", "-c", check], env=env, check=False).returncode == 0

        self.assertTrue(ok(sha, "silence-ledger"))
        self.assertTrue(ok(sha, "a" * 32))
        for s, t in ((sha[:-1], "x"), (sha + "0", "x"), (sha.upper(), "x"), ("", "x"), (sha + "\n", "x"), ("\n" + sha, "x"),
                     (sha, ""), (sha, "a" * 33), (sha, "Silence"), (sha, "a b"), (sha, "$(id)"), (sha, "a;b"),
                     (sha, "x\ny"), (sha, "../x"), ('{"a": 1}', "x"), (sha, '["x"]')):
            self.assertFalse(ok(s, t), (s, t))
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertIn("persist-credentials: false", text)
        for needle in ("secrets.", "github.token", "pull_request", "continue-on-error", "|| true", "actions/upload-artifact@"):
            self.assertNotIn(needle, text)
        self.assertEqual(re.findall(r"uses: (\S+)", text), re.findall(r"uses: (actions/checkout@\S+)", CI.read_text(encoding="utf-8"))[:1])


if __name__ == "__main__":
    unittest.main()
