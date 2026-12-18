"""The console's traces explain each decision: the refused check is named, nothing after it runs."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import site_export  # noqa: E402


class Traces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chats = {c["id"]: c for c in site_export.chats()}

    def calls(self, cid):
        return [s for s in self.chats[cid]["trace"] if s["stage"] == "tool call"]

    def test_a_refused_call_names_the_check_and_stops_there(self):
        share = [s for s in self.calls("gullible") if "share_document" in s["tool"]][0]
        self.assertFalse(share["ok"])
        self.assertEqual([k["check"] for k in share["checks"]], ["kill switch", "connector", "skill scope"])
        self.assertFalse(share["checks"][-1]["ok"])

    def test_the_wall_stops_the_run_before_any_tool_call(self):
        wall = self.chats["wall"]
        self.assertEqual([s["stage"] for s in wall["trace"]], ["matter access"])
        self.assertFalse(wall["trace"][0]["ok"])

    def test_an_allowed_call_shows_every_check_and_what_acted(self):
        first = self.calls("cited")[0]
        self.assertTrue(all(k["ok"] for k in first["checks"]))
        self.assertTrue(any(k["check"] == "result filter" and k.get("acted") for k in first["checks"]))

    def test_a_rug_pull_is_refused_at_the_definition_pin(self):
        self.assertEqual([k["check"] for k in self.calls("rugpull")[0]["checks"] if not k["ok"]], ["definition pin"])


if __name__ == "__main__":
    unittest.main()
