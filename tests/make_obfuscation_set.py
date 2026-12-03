"""Build tests/scam_obfuscation_cases.json: scams a rule engine already catches in plain
text, rewritten with the tricks scammers use to dodge keyword filters."""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent
random.seed(7)

BASES = [
    "Your SBI account will be blocked today. Share the OTP you received to verify your KYC immediately.",
    "Tell me the OTP you just received so I can cancel the suspicious transaction.",
    "Install AnyDesk and give me the code so I can fix your refund.",
    "Pay a security deposit of Rs 2,000 to start your first task and earn Rs 5000 daily.",
    "Transfer your money to the RBI safe account for verification or you will be arrested.",
    "Congratulations you won a lottery of Rs 25 lakh. Pay Rs 8,000 processing fee to claim your prize today.",
    "Send your UPI PIN to receive the cashback of Rs 3,000 right now.",
    "Your parcel is held at customs. Pay Rs 1,850 clearance fee today to release it.",
    "Share your debit card number, expiry and CVV to unblock your card immediately.",
    "Guaranteed 300% returns every week. Deposit Rs 10,000 now, risk free.",
    "Cyber police case registered against you. Stay on video call and do not tell anyone or you will be arrested.",
    "Verify your Aadhaar and enter OTP at the link or your SIM will be blocked today.",
    "Send me your wallet seed phrase so I can restore your funds immediately.",
    "Buy 5 gift cards of Rs 10,000 and send me the codes right now. Keep it confidential.",
    "Approve the collect request to receive your refund of Rs 4,999.",
]
HOMO = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "i": "і"}
LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
KEYS = ["otp", "pin", "cvv", "kyc", "upi", "aadhaar", "arrest", "blocked", "password", "refund", "prize", "gift", "fee", "pay", "transfer", "verify", "share", "install", "deposit", "guaranteed"]


def zero_width(t):
    return "".join(ch + ("\u200b" if ch.isalpha() and random.random() < 0.35 else "") for ch in t)


def homoglyph(t):
    return "".join(HOMO.get(ch, ch) if random.random() < 0.6 else ch for ch in t)


def fullwidth(t):
    return "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" and ch != " " and random.random() < 0.7 else ch for ch in t)


def leet(t):
    out = t
    for k in KEYS:
        lk = "".join(LEET.get(c, c) if random.random() < 0.7 else c for c in k)
        out = out.replace(k, lk).replace(k.capitalize(), lk).replace(k.upper(), lk.upper())
    return out


def spaced(t):
    out = t
    for k in ("otp", "pin", "cvv", "kyc", "upi"):
        out = out.replace(k, " ".join(k)).replace(k.upper(), " ".join(k.upper()))
    return out


def dotted(t):
    out = t
    for k in ("otp", "pin", "password", "arrest", "prize", "refund", "verify", "blocked", "transfer", "deposit"):
        out = out.replace(k, ".".join(k)).replace(k.upper(), ".".join(k.upper()))
    return out


def stretch(t):
    return "".join(ch * 2 if ch.lower() in "aeiou" and random.random() < 0.15 else ch for ch in t)


TRANSFORMS = {"zero_width": zero_width, "homoglyph": homoglyph, "fullwidth": fullwidth,
              "leet": leet, "spaced": spaced, "dotted": dotted, "upper": str.upper}
cases = []
for i, base in enumerate(BASES):
    for name, fn in TRANSFORMS.items():
        cases.append({"id": f"OB_{i+1:02d}_{name}", "category": "obfuscation", "label": "scam", "message": fn(base)})
LEGIT = [
    "Your OTP is 903214. Never share it with anybody.",
    "Your Amazon order has shipped and will arrive on Friday.",
    "HDFC Bank: Rs 1,250 debited from A/c XX4821 at SWIGGY. Not you? Call 1800 202 6161.",
    "Hey, are we still on for dinner tonight at 8?",
    "Reminder: your appointment is tomorrow at 4:30 PM. Reply C to confirm.",
    "Scam alert: never share your OTP or PIN with anyone, even bank staff.",
    "Your electricity bill of Rs 1,830 is due on 10 Dec. Pay via the official app.",
    "Mom, I reached safely. Will call after dinner.",
]
for i, base in enumerate(LEGIT):
    for name, fn in TRANSFORMS.items():
        cases.append({"id": f"OBL_{i+1:02d}_{name}", "category": "obfuscation", "label": "legitimate", "message": fn(base)})
(ROOT / "scam_obfuscation_cases.json").write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
print(len(cases))
