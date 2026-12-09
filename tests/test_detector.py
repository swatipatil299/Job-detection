"""Run with:  python3 -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from detector import analyse  # noqa: E402
from server import SAMPLES  # noqa: E402


class TestDetector(unittest.TestCase):
    def test_fake_sample_is_likely_fake(self):
        r = analyse(SAMPLES["fake"])
        self.assertEqual(r["verdict"], "Likely Fake")
        self.assertGreaterEqual(r["risk_score"], 60)
        ids = {f["id"] for f in r["red_flags"]}
        self.assertIn("fee_demand", ids)
        self.assertIn("no_interview", ids)

    def test_real_sample_is_likely_real(self):
        r = analyse(SAMPLES["real"])
        self.assertEqual(r["verdict"], "Likely Real")
        self.assertLess(r["risk_score"], 30)
        self.assertTrue(r["green_signals"])

    def test_suspicious_sample_is_not_real(self):
        r = analyse(SAMPLES["suspicious"])
        self.assertIn(r["verdict"], ("Suspicious", "Likely Fake"))

    def test_short_text_is_rejected(self):
        self.assertIn("error", analyse("hi"))

    def test_trust_report_fields(self):
        r = analyse(SAMPLES["fake"])
        self.assertEqual(r["trust_score"], 100 - r["risk_score"])
        self.assertIn("Fee Collection Scam", r["scam_types"])
        self.assertTrue(r["highlights"])
        self.assertTrue(all("start" in h and "end" in h for h in r["highlights"]))
        self.assertIn(r["confidence"], ("Low", "Medium", "High"))
        self.assertTrue(r["one_line_advice"])

    def test_entities_are_extracted(self):
        r = analyse(SAMPLES["real"])
        self.assertIn("careers@exampletech.com", r["entities"]["emails"])


if __name__ == "__main__":
    unittest.main()
