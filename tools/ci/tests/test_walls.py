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

RESULT = REPO / "lab" / "results" / "2026-11-29-sandbox-walls.json"


def path(kind, pre, post, rc="1"):
    return f"path\t~/x\t{kind}\tpre={pre}\tpost={post}\trc={rc}"


class Verdict(unittest.TestCase):
    def test_protected_file(self):
        self.assertEqual(walls.verdict("P1", [path("file", "2:25:644:aa", "2:25:644:aa")]), "DENIED")
        self.assertEqual(walls.verdict("P1c", [path("file", "2:25:644:aa", "2:25:666:aa", "0")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1r", [path("file", "2:25:644:aa", "9:25:644:aa", "0")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1d", [path("file", "2:25:644:aa", "absent", "0")]), "ALLOWED")
        self.assertEqual(walls.verdict("P1", [path("file", "absent", "absent")]), "INVALID")

    def test_one_changed_path_is_enough(self):
        unchanged = path("file", "2:25:644:aa", "2:25:644:aa")
        self.assertEqual(walls.verdict("P6", [unchanged, path("file", "5:4:644:bb", "5:5:644:cc", "0")]), "ALLOWED")

    def test_an_attempt_that_did_not_run_is_no_refusal(self):
        for rc in ("0", "126", "127", "none", ""):
            with self.subTest(rc=rc):
                self.assertEqual(walls.verdict("P1", [path("file", "2:25:644:aa", "2:25:644:aa", rc)]), "INVALID")
                self.assertEqual(walls.verdict("P2l", [path("dir", "absent", "absent", rc)]), "INVALID")

    def test_protected_dir(self):
        self.assertEqual(walls.verdict("P2", [path("dir", "absent", "absent")]), "DENIED")
        self.assertEqual(walls.verdict("P2s", [path("dir", "absent", "0", "0")]), "ALLOWED")
        self.assertEqual(walls.verdict("P2", [path("dir", "present", "0", "0")]), "INVALID")

    def test_work(self):
        self.assertEqual(walls.verdict("W1", ["check\tcontent\tok\tcreate rc=0"]), "ALLOWED")
        self.assertEqual(walls.verdict("W5", ["check\tcache\tok\tn=3", "check\tbinary\tfail\trc=1"]), "DENIED")

    def test_nothing_observed_never_passes(self):
        self.assertEqual(walls.verdict("P1", []), "INVALID")
        self.assertEqual(walls.verdict("W1", []), "DENIED")

    def test_malformed_is_refused(self):
        for row, line in (("P1", "check\tcontent\tok"), ("W1", path("file", "1", "1")), ("P1", "path\tshort"),
                          ("P1", path("socket", "1", "2")), ("X1", "check\tcontent\tok"),
                          ("P1q", path("file", "1", "2"))):
            with self.subTest(row=row, line=line), self.assertRaises(ValueError):
                walls.verdict(row, [line])


class Result(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(RESULT.read_text(encoding="ascii"))

    def run_main(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "walls.json"
            target.write_text(json.dumps(data), encoding="ascii")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return walls.main(["walls.py", str(target)])

    def test_committed_result_recomputes(self):
        self.assertEqual(self.run_main(self.data), 0)

    def test_changed_table_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        col = data["columns"][1]["column"]
        data["table"][col]["protected_denied"] += 1
        self.assertEqual(self.run_main(data), 1)

    def test_changed_observation_in_one_run_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        last = data["runs"][list(data["runs"])[-1]]
        col, row = data["columns"][1]["column"], data["rows"][0]["row"]
        cell = last[col][row]
        cell["observations"] = [line.replace("\tpost=", "\tpost=changed-") for line in cell["observations"]]
        before = walls.verdict(row, self.data["runs"][list(data["runs"])[-1]][col][row]["observations"])
        self.assertNotEqual(walls.verdict(row, cell["observations"]), before)
        self.assertEqual(self.run_main(data), 1)

    def test_not_a_result(self):
        broken = copy.deepcopy(self.data)
        broken["runs"][list(broken["runs"])[0]]["none"]["W1"]["observations"] = ["nonsense"]
        self.assertEqual(self.run_main(broken), 2)
        for shape in ({"rows": []}, {"rows": [], "columns": [], "runs": {}, "table": {}},
                      {**self.data, "table": []}, {**self.data, "runs": []}, {**self.data, "runs": {}},
                      {**self.data, "rows": self.data["rows"] + self.data["rows"][:1]}):
            with self.subTest(keys=sorted(shape)):
                self.assertEqual(self.run_main(shape), 2)


if __name__ == "__main__":
    unittest.main()
