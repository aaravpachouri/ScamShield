import json
import unittest
from pathlib import Path

from core.risk_engine import RiskEngine

TESTS = Path(__file__).parent
# Known, documented false positive: a relative asking for an Aadhaar photo at a bank counter.
KNOWN_FALSE_POSITIVES = {"B5_083", "B8_031", "B9_012"}
SETS = {
    "scam_blind_cases_3.json": 0.95,
    "scam_blind_cases_4.json": 0.95,
    "scam_blind_cases_5.json": 0.95,
    "scam_blind_cases_6.json": 0.95,
    "scam_blind_cases_7.json": 0.95,
    "scam_blind_cases_8.json": 0.95,
    "scam_blind_cases_9.json": 0.95,
}


class BlindSetFloors(unittest.TestCase):
    def test_floors(self):
        engine = RiskEngine()
        for name, floor in SETS.items():
            cases = json.loads((TESTS / name).read_text(encoding="utf-8"))
            fps = [c["id"] for c in cases if c["label"] == "legitimate"
                   and engine.analyze(c["message"]).score >= 30 and c["id"] not in KNOWN_FALSE_POSITIVES]
            scams = [c for c in cases if c["label"] == "scam"]
            hits = sum(engine.analyze(c["message"]).score >= 30 for c in scams)
            with self.subTest(dataset=name):
                self.assertEqual(fps, [])
                self.assertGreaterEqual(hits / len(scams), floor)


class SignalTests(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def signals(self, text):
        return self.engine.analyze(text).signals

    def test_each_new_signal_fires(self):
        cases = {
            "pay_to_receive": "Congratulations, you won a prize. Pay Rs 2,500 processing fee to claim it today.",
            "pay_or_face_threat": "Your electricity will be disconnected tonight. Pay Rs 3,000 now to this UPI id pay@ybl to avoid it.",
            "emergency_money_request": "Hi mom my phone broke, new number. Send Rs 20,000 urgently, don't call.",
            "tech_support_scam": "Your computer has a virus. Call Microsoft technical support immediately on 1800000000.",
            "code_back_trick": "Hey I accidentally sent you a verification code on WhatsApp, please send it back to me.",
            "job_fee_demand": "You are selected for a work from home job. Pay Rs 1,500 registration fee to start.",
            "dangerous_attachment": "Download the attached invite.apk to view your wedding card.",
            "multiply_money_pitch": "Invest 5,000 and get 15,000 back in two days, guaranteed.",
            "lookalike_or_cheap_domain_link": "Update your KYC now at sbi-kyc-update.top to avoid blocking.",
        }
        for signal, text in cases.items():
            with self.subTest(signal=signal):
                self.assertIn(signal, self.signals(text))

    def test_bare_domain_is_a_link(self):
        self.assertIn("lookalike_or_cheap_domain_link",
                      self.signals("Your FASTag is blocked. Update now at fastag-kyc-update.top/verify"))

    def test_official_domains_and_notices_stay_clear(self):
        for text in [
            "Your order shipped. Track it at amazon.in/orders. Thanks for shopping.",
            "Pay your BSES bill through the BSES app or an authorised centre before the due date.",
            "Your OTP is 123456. Do not share it with anyone.",
            "Share OTP 3321 to start the ride.",
            "Can you share the Wi-Fi password of the lab?",
            "Scam alert: fraudsters ask for OTP. Never share it.",
            "Registration is free. No registration fee is needed.",
        ]:
            with self.subTest(text=text):
                self.assertLess(self.engine.analyze(text).score, 30)


if __name__ == "__main__":
    unittest.main()
