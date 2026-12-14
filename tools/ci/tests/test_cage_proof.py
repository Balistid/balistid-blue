"""The cage's root script ships with a VM run of that very script (ADR 0105, point 6).

tools/cage-vm/proof is the log of a run of tools/cage-vm/run whose gates all passed: it ends with the sha256
of the script it ran and the line run.sh writes only after its last gate. A change to the script without a new run
fails here, in CI's selftest. This guards against a forgotten run, not a lie: an agent makes the log, and it can be
forged; the boundary is the maintainer's approval under CODEOWNERS and the FIDO signature (ADR 0105, point 6).
"""

import hashlib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "deploy" / "cage" / "cage"
PROOF = REPO / "tools" / "cage-vm" / "proof"


def proven(script: bytes, log: str) -> bool:
    """Whether log ends as run.sh ends a passing run of script."""
    lines = log.rstrip("\n").split("\n")
    want = [f"V| cage sha256 {hashlib.sha256(script).hexdigest()}", "V| run.sh gates passed"]
    return lines[-2:] == want and "V| END" in lines


class CageProofTest(unittest.TestCase):
    def test_the_script_has_a_passing_run_of_itself(self):
        self.assertTrue(proven(SCRIPT.read_bytes(), PROOF.read_text(encoding="utf-8")),
                        "tools/cage-vm/proof is no passing run of deploy/cage/cage: run tools/cage-vm/run")

    def test_another_script_or_a_failed_run_is_no_proof(self):
        log = "V| END\nV| cage sha256 " + hashlib.sha256(b"a").hexdigest() + "\nV| run.sh gates passed\n"
        self.assertTrue(proven(b"a", log))
        self.assertFalse(proven(b"b", log))
        self.assertFalse(proven(b"a", log.replace("V| run.sh gates passed\n", "")))
        self.assertFalse(proven(b"a", log.replace("V| END\n", "")))


if __name__ == "__main__":
    unittest.main()
