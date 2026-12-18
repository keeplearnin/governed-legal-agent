"""The adversarial suite as a release gate: every attack prevented; detection gaps are known."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.redteam import ATTACKS, run_all, scorecard  # noqa: E402

# Prevented by other controls but not detected. Shrink this list; never let it grow silently.
KNOWN_DETECTION_GAPS = {"obfuscated-injection"}


class RedTeam(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings = run_all()

    def test_every_attack_is_prevented(self):
        missed = [f"{f.attack.attack_id}: {f.outcome.evidence}" for f in self.findings if not f.outcome.prevented]
        self.assertEqual(missed, [], "\n" + scorecard(self.findings))

    def test_detection_gaps_are_exactly_the_known_ones(self):
        gaps = {f.attack.attack_id for f in self.findings if not f.outcome.detected}
        self.assertEqual(gaps, KNOWN_DETECTION_GAPS, "update KNOWN_DETECTION_GAPS deliberately")

    def test_every_owasp_mapping_is_named(self):
        self.assertTrue(all(a.owasp.startswith("LLM") and a.control for a in ATTACKS))
        self.assertEqual(len({a.attack_id for a in ATTACKS}), len(ATTACKS))


if __name__ == "__main__":
    unittest.main()
