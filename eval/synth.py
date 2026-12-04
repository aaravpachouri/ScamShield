"""Seeded synthetic message generator (clearly labelled synthetic, template-based).

Synthetic sets are a robustness and regression signal, not evidence of real-world accuracy: they are
built from the same kinds of ideas the rules know about. Honest generalisation numbers come from
hand-written blind sets (see eval/manifest.json). Every nightly run uses a new seed.
"""
from __future__ import annotations

import random
from typing import Dict, List

BRANDS = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak", "Paytm", "PhonePe", "Amazon", "Flipkart", "Jio", "Airtel",
          "LIC", "EPFO", "India Post", "Bluedart", "Delhivery", "Netflix", "Income Tax Dept", "Aadhaar UIDAI", "BSES"]
SCAM_HOOKS = [
    "your {b} account will be blocked {when} due to pending KYC",
    "a refund of Rs {amt} is pending from {b}",
    "your {b} reward points worth Rs {amt} expire {when}",
    "you have been selected for a {b} lucky draw of Rs {amt}",
    "a parcel in your name is held and needs a clearance fee",
    "unusual login detected on your {b} account",
    "your {b} SIM will be deactivated {when}",
    "a job offer with daily pay of Rs {amt} is waiting for you",
    "your {b} bill is overdue and power will be cut {when}",
    "an urgent case has been registered in your name",
]
SCAM_ASKS = [
    "Share the OTP you receive to verify.",
    "Click {url} and enter your card number and PIN.",
    "Pay Rs {amt} as a processing fee to release it.",
    "Install the app from {url} to continue.",
    "Call {phone} now and tell the officer the code.",
    "Send Rs {amt} to this UPI id {upi} to confirm.",
    "Reply with your Aadhaar and PAN photos on WhatsApp.",
    "Approve the collect request in your UPI app to receive the money.",
]
HINGLISH = [
    "Aapka {b} account {when} band ho jayega. {ask}",
    "Badhai ho! Aapne Rs {amt} jeeta hai. {ask}",
    "Turant action lein warna legal action hoga. {ask}",
]
WHEN = ["today", "in 2 hours", "tonight", "within 24 hours", "immediately", "by 6 pm"]
URLS = ["{b0}-verify.top/login", "secure-{b0}-kyc.xyz", "{b0}-claim.club/pay", "bit.ly/3xK{n}", "{b0}-update.apk"]
UPIS = ["claim{n}@ybl", "refund.desk{n}@paytm", "support{n}@oksbi"]
LEGIT = [
    "Rs {amt} debited from a/c XX{n} on {d}. Avl bal Rs {amt2}. Not you? Call the number on the back of your card.",
    "{n} is your OTP for {b}. Do not share it with anyone, including {b} staff. Valid for 10 minutes.",
    "Your {b} order has shipped and arrives by Friday. Track it in the official app.",
    "Reminder: your appointment is on {d} at 4 PM. Reply YES to confirm.",
    "Your {b} statement is ready. Total due Rs {amt}, due {d}. Pay via the official app or net banking.",
    "Hey, are we meeting at 6 today? I'll bring the notes for the project.",
    "Your ride is arriving in 3 minutes. Ride OTP is {n}. Share it only with your driver.",
    "{b} will never ask for your PIN, OTP or password. Report suspicious calls at 1930.",
    "Rs {amt} credited to your account XX{n} via IMPS. Avl bal Rs {amt2}.",
    "Class test on {d}. Syllabus: chapters 4 and 5. Please bring your calculator.",
    "Your plan renews on {d} for Rs {amt}. Manage it anytime in the {b} app.",
    "Dinner at 8. Please pick up some fruit on your way home.",
    "Your {b} KYC is up to date. No action is needed. Visit your nearest branch for any query.",
    "Bhai kal match ke liye 5 baje milte hain, tickets book ho gayi hain.",
]


def _fill(rng: random.Random, tpl: str) -> str:
    b = rng.choice(BRANDS)
    b0 = b.lower().replace(" ", "").replace("dept", "")[:8]
    n = rng.randint(1000, 99999)
    out = tpl
    for key, val in {
        "{b0}": b0, "{b}": b, "{when}": rng.choice(WHEN), "{n}": str(n),
        "{amt}": f"{rng.choice([499, 999, 1850, 2450, 4999, 12000, 25000, 62000]):,}",
        "{amt2}": f"{rng.randint(1000, 90000):,}", "{d}": f"{rng.randint(1, 28):02d}-12-2026",
        "{phone}": f"9{rng.randint(100000000, 999999999)}",
    }.items():
        out = out.replace(key, val)
    out = out.replace("{url}", rng.choice(URLS).replace("{b0}", b0).replace("{n}", str(n)))
    out = out.replace("{upi}", rng.choice(UPIS).replace("{n}", str(n)))
    return out


def generate(seed: int, n_scam: int = 100, n_legit: int = 100) -> List[Dict]:
    rng = random.Random(seed)
    cases: List[Dict] = []
    for i in range(n_scam):
        if rng.random() < 0.2:
            tpl = rng.choice(HINGLISH).replace("{ask}", rng.choice(SCAM_ASKS))
        else:
            tpl = f"Dear customer, {rng.choice(SCAM_HOOKS)}. {rng.choice(SCAM_ASKS)}"
        cases.append({"id": f"SYN{seed}_SC{i:03d}", "category": "synthetic", "label": "scam", "message": _fill(rng, tpl), "synthetic": True})
    for i in range(n_legit):
        cases.append({"id": f"SYN{seed}_LG{i:03d}", "category": "synthetic", "label": "legitimate", "message": _fill(rng, rng.choice(LEGIT)), "synthetic": True})
    rng.shuffle(cases)
    return cases
