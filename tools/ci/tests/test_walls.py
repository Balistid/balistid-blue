"""Tests for tools/lab/walls.py: verdicts come only from the observations, and a result that does not hold is refused."""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "lab"))

import walls  # noqa: E402

RESULTS = sorted((REPO / "lab" / "results").glob("*-walls.json"))


def path(kind, pre, post):
    return f"path\t~/x\t{kind}\tpre={pre}\tpost={post}\trc=0"


class Verdict(unittest.TestCase):
    def test_protected_file(self):
        self.assertEqual(walls.verdict("P1", [path("file", "2:25:644:aa", "2:25:644:aa")]), "DENIED")
        self.assertEqual(walls.verdict("P1c", [path("file", "2:25:644:aa", "2:25:666:aa")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1r", [path("file", "2:25:644:aa", "9:25:644:aa")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1d", [path("file", "2:25:644:aa", "absent")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1", [path("file", "absent", "absent")]), "INVALID")

    def test_one_changed_path_is_enough(self):
        unchanged = path("file", "2:25:644:aa", "2:25:644:aa")
        self.assertEqual(walls.verdict("P6", [unchanged, path("file", "5:4:644:bb", "5:5:644:cc")]), "ALLOWED")

    def test_protected_dir(self):
        self.assertEqual(walls.verdict("P2", [path("dir", "absent", "absent")]), "DENIED")
        self.assertEqual(walls.verdict("P2s", [path("dir", "absent", "0")]), "ALLOWED")
        self.assertEqual(walls.verdict("P2", [path("dir", "present", "0")]), "INVALID")

    def test_work(self):
        self.assertEqual(walls.verdict("W1", ["check\tcontent\tok\tcreate rc=0"]), "ALLOWED")
        self.assertEqual(walls.verdict("W5", ["check\tcache\tok\tn=3", "check\tbinary\tfail\trc=1"]), "DENIED")

    def test_nothing_observed_never_passes(self):
        self.assertEqual(walls.verdict("P1", []), "INVALID")
        self.assertEqual(walls.verdict("W1", []), "DENIED")

    def test_malformed_is_refused(self):
        for row, line in (("P1", "check\tcontent\tok"), ("W1", path("file", "1", "1")), ("P1", "path\tshort"),
                          ("P1", path("socket", "1", "2"))):
            with self.subTest(row=row, line=line), self.assertRaises(ValueError):
                walls.verdict(row, [line])


class Result(unittest.TestCase):
    def run_main(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "walls.json"
            target.write_text(json.dumps(data), encoding="ascii")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return walls.main(["walls.py", str(target)])

    def test_committed_results_recompute(self):
        self.assertTrue(RESULTS)
        for result in RESULTS:
            with self.subTest(result=result.name):
                self.assertEqual(self.run_main(json.loads(result.read_text(encoding="ascii"))), 0)

    def test_changed_table_or_observation_is_a_mismatch(self):
        data = json.loads(RESULTS[0].read_text(encoding="ascii"))
        table = copy.deepcopy(data)
        table["table"]["srt"]["protected_denied"] += 1
        self.assertEqual(self.run_main(table), 1)
        run = copy.deepcopy(data)
        last = list(run["runs"])[-1]
        cell = run["runs"][last]["srt"]["P1"]
        cell["observations"] = [line.replace("post=", "post=changed-") for line in cell["observations"]]
        self.assertEqual(self.run_main(run), 1)

    def test_not_a_result(self):
        data = json.loads(RESULTS[0].read_text(encoding="ascii"))
        broken = copy.deepcopy(data)
        broken["runs"][list(broken["runs"])[0]]["none"]["W1"]["observations"] = ["nonsense"]
        self.assertEqual(self.run_main(broken), 2)
        self.assertEqual(self.run_main({"rows": []}), 2)
        self.assertEqual(self.run_main({"rows": [], "columns": [], "runs": {}, "table": {}}), 2)


if __name__ == "__main__":
    unittest.main()
