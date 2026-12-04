"""Reading a systemd unit as the deploy tests compare it: every test of a unit root installs parses it here."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "ci"))
import docs_budget  # noqa: E402


def parse_unit(text: str, path: str = "") -> dict[str, dict[str, list[str]]]:
    """Sections of a unit file, each mapping a directive to all its values in order. Continuation
    lines are refused, so no directive can hide on the next line, and so is any line outside the gate's
    allowlist for path: Python and systemd end lines at different characters (U+2028 and U+0085 only
    Python, NUL only systemd) and strip different spaces."""
    if number := docs_budget.unreadable_line(text.encode(), path):
        raise ValueError(f"line {number}: outside the root-installed line allowlist")
    sections: dict[str, dict[str, list[str]]] = {}
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if stripped.endswith("\\"):
            raise ValueError(f"line {number}: continuation line")
        if stripped.startswith("[") and stripped.endswith("]"):
            current = sections.setdefault(stripped[1:-1], {})
            continue
        key, sep, value = stripped.partition("=")
        if current is None or not sep:
            raise ValueError(f"line {number}: not a directive in a section")
        current.setdefault(key.strip(), []).append(value.strip())
    return sections


class ParseUnitTest(unittest.TestCase):
    def test_line_outside_the_allowlist_is_refused(self):
        for line in ("# x\x00User=root", "# x\rUser=root", "# x\u2028User=root", "# x\x85User=root",
                     "NoNewPrivileges=yes\u00a0", "# " + "x" * 199):
            with self.subTest(line=line[:12]), self.assertRaises(ValueError):
                parse_unit(f"[Service]\n{line}\n")
        self.assertEqual(parse_unit("[Service]\n# " + "x" * 198 + "\n"), {"Service": {}})

    def test_continuation_line_is_refused(self):
        with self.assertRaises(ValueError):
            parse_unit("[Service]\nExecStart=/bin/x \\\n  --flag\n")


if __name__ == "__main__":
    unittest.main()
