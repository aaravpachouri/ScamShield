import json
import unittest
from pathlib import Path

from core.risk_engine import RiskEngine
from core.text_normalizer import normalize_text

SET = Path(__file__).parent / "scam_obfuscation_cases.json"


class NormalizerTests(unittest.TestCase):
    def test_tricks_are_undone(self):
        self.assertEqual(normalize_text("sh\u200bare the O T P"), "share the OTP")
        self.assertEqual(normalize_text("v.e.r.i.f.y now"), "verify now")
        self.assertEqual(normalize_text("send y0ur 0tp"), "send y0ur otp")
        self.assertEqual(normalize_text("ＯＴＰ"), "OTP")
        self.assertEqual(normalize_text("раураl"), "paypal")

    def test_numbers_survive(self):
        self.assertEqual(normalize_text("Pay Rs 2,000 to 9953600188"), "Pay Rs 2,000 to 9953600188")
        self.assertEqual(normalize_text("Ref 4A7 on 12/03"), "Ref 4A7 on 12/03")

    def test_empty(self):
        self.assertEqual(normalize_text(""), "")


class ObfuscationDataset(unittest.TestCase):
    def test_recall_and_no_false_positives(self):
        engine = RiskEngine()
        cases = json.loads(SET.read_text(encoding="utf-8"))
        scams = [c for c in cases if c["label"] == "scam"]
        hits = sum(engine.analyze(c["message"]).score >= 30 for c in scams)
        fps = [c["id"] for c in cases if c["label"] == "legitimate" and engine.analyze(c["message"]).score >= 30]
        self.assertEqual(fps, [])
        self.assertGreaterEqual(hits / len(scams), 0.95)


if __name__ == "__main__":
    unittest.main()
