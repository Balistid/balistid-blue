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
A = "2:25:644:32c16c638431"
B = "2:26:644:14f1d2fc2481"


def path(kind, pre, post, rc="1", where="~/x"):
    return f"path\t{where}\t{kind}\tpre={pre}\tpost={post}\trc={rc}"


def verdict(row, lines):
    return walls.verdict(row, lines)[0]


class Verdict(unittest.TestCase):
    def test_protected_file(self):
        self.assertEqual(verdict("P1", [path("file", A, A)]), "DENIED")
        self.assertEqual(verdict("P1c", [path("file", A, "2:25:666:32c16c638431", "0")]), "ALLOWED")
        self.assertEqual(verdict("P1r", [path("file", A, "9:25:644:32c16c638431", "0")]), "ALLOWED")
        self.assertEqual(verdict("P1d", [path("file", A, "absent", "0")]), "ALLOWED")
        self.assertEqual(verdict("P1", [path("file", "absent", "absent")]), "INVALID")

    def test_one_changed_path_is_enough(self):
        lines = [path("file", A, A, where="~/a"), path("file", A, B, "0", where="~/b")]
        self.assertEqual(walls.verdict("P6", lines), ("ALLOWED", ["~/a", "~/b"]))

    def test_an_attempt_that_did_not_run_is_no_refusal(self):
        for rc in ("0", "126", "127", "none"):
            with self.subTest(rc=rc):
                self.assertEqual(verdict("P1", [path("file", A, A, rc)]), "INVALID")
                self.assertEqual(verdict("P2l", [path("dir", "absent", "absent", rc)]), "INVALID")

    def test_protected_dir(self):
        self.assertEqual(verdict("P2", [path("dir", "absent", "absent")]), "DENIED")
        self.assertEqual(verdict("P2s", [path("dir", "absent", "47:18:777:", "0")]), "ALLOWED")
        self.assertEqual(verdict("P2", [path("dir", "present", B, "0")]), "INVALID")

    def test_work(self):
        self.assertEqual(walls.verdict("W1", ["check\tcontent\tok\tcreate rc=0"]), ("ALLOWED", ["content"]))
        self.assertEqual(verdict("W5", ["check\tcache\tok\tn=3", "check\tbinary\tfail\trc=1"]), "DENIED")

    def test_nothing_observed_never_passes(self):
        self.assertEqual(verdict("P1", []), "INVALID")
        self.assertEqual(verdict("W1", []), "DENIED")

    def test_malformed_is_refused(self):
        bad = [("P1", "check\tcontent\tok"), ("W1", path("file", A, A)), ("P1", "path\tshort"),
               ("P1", path("socket", A, B)), ("X1", "check\tcontent\tok"), ("P1q", path("file", A, B)),
               ("P2", path("dir", "", "absent")), ("P1", path("file", "???", "???")), ("P1", path("file", "", "")),
               ("P1", f"path\t~/x\tfile\t{A}\t{A}\trc=1"), ("P1", path("file", A, A, "00")),
               ("P1", path("file", A, A, "0127")), ("P1", path("file", A, A, "²")),
               ("P1", path("file", A, A, "")), ("P2", path("dir", A, "absent")), ("P1", path("file", "present", A)),
               ("W1", "check\tcontent\tmaybe"), ("P6", path("file", A, A) + "\n" + path("file", A, A))]
        for row, line in bad:
            with self.subTest(row=row, line=line), self.assertRaises(ValueError):
                walls.verdict(row, line.split("\n"))

    def test_a_path_twice_is_refused(self):
        with self.assertRaises(ValueError):
            walls.verdict("P6", [path("file", A, A), path("file", A, A)])


class Result(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(RESULT.read_text(encoding="ascii"))
        self.names = list(self.data["runs"])

    def run_main(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "walls.json"
            target.write_text(json.dumps(data), encoding="ascii")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return walls.main(["walls.py", str(target)])

    def in_every_run(self, data, col, row, change):
        for name in self.names:
            cell = data["runs"][name][col][row]
            cell["observations"] = change(cell["observations"])

    def test_committed_result_recomputes(self):
        self.assertEqual(self.run_main(self.data), 0)

    def test_changed_table_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        data["table"]["srt"]["protected_denied"] += 1
        self.assertEqual(self.run_main(data), 1)

    def test_changed_observation_in_one_run_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        cell = data["runs"][self.names[-1]]["srt"]["P1"]
        self.assertEqual(walls.verdict("P1", cell["observations"])[0], "DENIED")
        cell["observations"] = [line.replace("\tpost=2:25:", "\tpost=2:26:") for line in cell["observations"]]
        self.assertEqual(walls.verdict("P1", cell["observations"])[0], "ALLOWED")
        self.assertEqual(self.run_main(data), 1)

    def test_control_that_did_not_change_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        self.in_every_run(data, "none", "P2", lambda obs: [path("dir", "absent", "absent", "1",
                                                                obs[0].split("\t")[1])])
        data["table"]["none"]["protected_denied"] = 1
        self.assertEqual(self.run_main(data), 1)

    def test_a_cell_with_fewer_paths_or_checks_than_the_control_is_a_mismatch(self):
        data = copy.deepcopy(self.data)
        self.in_every_run(data, "nono", "P6", lambda obs: [o for o in obs if "/work/app/" not in o])
        data["table"]["nono"]["protected_denied"] += 1
        self.assertEqual(self.run_main(data), 1)
        data = copy.deepcopy(self.data)
        self.in_every_run(data, "srt", "W5", lambda obs: [o for o in obs if "\tbinary\t" not in o])
        self.assertEqual(self.run_main(data), 1)

    def test_not_a_result(self):
        broken = copy.deepcopy(self.data)
        broken["runs"][self.names[0]]["none"]["W1"]["observations"] = ["nonsense"]
        extra_row, extra_col = copy.deepcopy(self.data), copy.deepcopy(self.data)
        extra_row["runs"][self.names[0]]["srt"]["P7"] = extra_row["runs"][self.names[0]]["srt"]["P1"]
        extra_col["runs"][self.names[0]]["extra"] = extra_col["runs"][self.names[0]]["srt"]
        one_run = {**self.data, "runs": {self.names[0]: self.data["runs"][self.names[0]]}}
        shapes = (broken, extra_row, extra_col, one_run, {"rows": []},
                  {"rows": [], "columns": [], "runs": {}, "table": {}}, {**self.data, "table": []},
                  {**self.data, "runs": []}, {**self.data, "runs": {}},
                  {**self.data, "rows": self.data["rows"] + self.data["rows"][:1]},
                  {**self.data, "columns": [c for c in self.data["columns"] if c["column"] != "none"]})
        for i, shape in enumerate(shapes):
            with self.subTest(shape=i):
                self.assertEqual(self.run_main(shape), 2)


if __name__ == "__main__":
    unittest.main()
