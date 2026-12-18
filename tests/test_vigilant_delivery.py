"""vigilant-engine delivering the contract-review skill. Skipped unless the optional extra is installed."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from integrations.vigilant_delivery import VIGILANT  # noqa: E402

HAVE_VE = VIGILANT.exists()


@unittest.skipUnless(HAVE_VE, "vigilant-engine not installed (optional extra)")
class VigilantDelivery(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ve-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_delivered_skill_passes_both_gates_and_is_traceable(self):
        from counsel_ext.scenario import build_world
        from integrations.vigilant_delivery import deliver_and_register
        w = build_world()
        self.addCleanup(w.close)
        d, pkg, sv, gate = deliver_and_register(w, self.tmp)
        self.assertTrue(gate.passed, gate.reasons)
        self.assertIn(d.prod_commit[:12], sv.changelog)
        self.assertEqual(w.skills.current_version("org-hw", "contract-review").approved_by, "carol")
        r = w.agent.run(w.user("alice"), pkg.skill.REQUEST, skill_name="contract-review", matter_id="M-003")
        self.assertIn("PB-2 Governing law: deviation", r.answer)
        self.assertEqual(r.citations, ["D-104"])

    def test_a_broken_checker_never_reaches_prod(self):
        from integrations.vigilant_delivery import DELIVERY, DeliveryBlocked, deliver
        src = self.tmp / "contract-review"
        shutil.copytree(DELIVERY, src)
        pb = src / "impl" / "src" / "contract_review" / "playbook.py"
        pb.write_text(pb.read_text().replace("months >= 12", "months >= 3"))   # a regression
        with self.assertRaises(DeliveryBlocked):
            deliver(self.tmp / "runs", source=src)
        runs = list((self.tmp / "runs").iterdir())
        self.assertEqual(len(runs), 1)
        self.assertFalse((runs[0] / "release-approval.json").exists())


if __name__ == "__main__":
    unittest.main()
