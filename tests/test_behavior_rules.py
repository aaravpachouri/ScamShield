import json
import time
import unittest
from pathlib import Path

from core.analyzer import ScamAnalyzer
from core.risk_engine import RiskEngine

TESTS = Path(__file__).parent
SETS = [
    "scam_test_cases.json", "scam_holdout_cases.json", "scam_robustness_cases.json",
    "scam_unseen_cases.json", "scam_blind_cases_1.json", "scam_blind_cases_2.json",
]


class RuleDatasetTests(unittest.TestCase):
    def test_no_false_positives_and_recall_floor(self):
        engine = RiskEngine()
        for name in SETS:
            cases = json.loads((TESTS / name).read_text(encoding="utf-8"))
            fps = [c["id"] for c in cases if c["label"] == "legitimate"
                   and engine.analyze(c["message"]).score >= 30]
            scams = [c for c in cases if c["label"] == "scam"]
            hits = sum(engine.analyze(c["message"]).score >= 30 for c in scams)
            with self.subTest(dataset=name):
                self.assertEqual(fps, [])
                self.assertGreaterEqual(hits / len(scams), 0.95)


class BehaviourRuleTests(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def flagged(self, text):
        return self.engine.analyze(text).score >= 30

    def test_scam_behaviours(self):
        for text in [
            "Tell me the OTP you just received so I can cancel the transaction.",
            "Install AnyDesk and give me the code so I can fix your refund.",
            "Pay a security deposit of ₹2,000 to start your first task.",
            "Transfer your money to the RBI safe account for verification.",
            "Aapka account band hone wala hai, jaldi se details bhejo warna access chala jayega.",
        ]:
            with self.subTest(text=text):
                self.assertTrue(self.flagged(text))

    def test_ordinary_notices_stay_clear(self):
        for text in [
            "Your OTP is 903214. Never share it with anybody.",
            "Mutual funds are subject to market risk. Returns are not guaranteed.",
            "Your order has a delivery fee of Rs 40. Review the total in the app.",
            "Beware of fake job offers that ask for registration fees.",
            "Please keep the OTP ready to hand over to the delivery agent at your doorstep.",
        ]:
            with self.subTest(text=text):
                self.assertFalse(self.flagged(text))

    def test_rupee_amounts_are_matched(self):
        # Regression: the rupee sign used to be stored as mojibake in the patterns.
        self.assertTrue(self.flagged("Earn ₹4,000 daily from home. Pay a refundable onboarding deposit of ₹1,499 to start."))


class AnalysisCacheTests(unittest.TestCase):
    def test_repeat_message_is_served_from_cache(self):
        analyzer = ScamAnalyzer()
        calls = []

        def slow_ai(message):
            calls.append(message)
            time.sleep(0.3)
            return {"available": True, "status": "success", "model": "fake", "result": {
                "likely_scam": False, "scam_type": "none", "confidence": 50,
                "manipulation_tactics": [], "explanation": "x", "recommended_action": "y"}}

        analyzer._analyze_with_ai = slow_ai
        first = analyzer.analyze("Hello, meeting at 5 pm tomorrow.")
        start = time.perf_counter()
        second = analyzer.analyze("Hello,  meeting at 5 pm   tomorrow.")
        self.assertLess(time.perf_counter() - start, 0.1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(first["final_score"], second["final_score"])
        second["final_score"] = 999  # callers must not be able to corrupt the cache
        self.assertNotEqual(analyzer.analyze("Hello, meeting at 5 pm tomorrow.")["final_score"], 999)

    def test_failed_ai_result_is_not_cached(self):
        analyzer = ScamAnalyzer()
        calls = []

        def broken_ai(message):
            calls.append(1)
            return {"available": False, "status": "error", "model": "fake", "error": "down"}

        analyzer._analyze_with_ai = broken_ai
        analyzer.analyze("Hello, meeting at 5 pm tomorrow.")
        analyzer.analyze("Hello, meeting at 5 pm tomorrow.")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()


class CategoryTests(unittest.TestCase):
    def test_flagged_messages_get_a_specific_category(self):
        engine = RiskEngine()
        result = engine.analyze("Tell me the OTP you just received so I can cancel the suspicious transaction.")
        self.assertGreaterEqual(result.score, 30)
        self.assertNotEqual(result.category, "No Strong Rule Indicators")
        for name in SETS:
            for case in json.loads((TESTS / name).read_text(encoding="utf-8")):
                if case["label"] == "scam":
                    r = engine.analyze(case["message"])
                    if r.score >= 30:
                        self.assertNotEqual(r.category, "No Strong Rule Indicators", case["id"])
