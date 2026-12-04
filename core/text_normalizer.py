"""Undo the cheap tricks scammers use to dodge keyword filters.

Handles: zero-width and control characters, full-width and other compatibility
forms (NFKC), Cyrillic/Greek look-alike letters, spaced or dotted letters
("O T P", "v.e.r.i.f.y"), and leetspeak inside words ("0tp", "p1n").
Digits are only decoded inside tokens that mix letters and digits, and only
when the result is a known scam keyword, so amounts and phone numbers survive.
"""
from __future__ import annotations

import re
import unicodedata

_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E], None
)
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "һ": "h", "ԁ": "d", "ӏ": "l", "ԛ": "q", "ԝ": "w", "к": "k", "т": "t", "м": "m", "н": "h", "в": "b",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "У": "Y", "І": "I", "К": "K", "Т": "T",
    "М": "M", "Н": "H", "В": "B", "Ѕ": "S", "Ј": "J",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "Α": "A", "Ο": "O", "Ρ": "P",
    "Ε": "E", "Τ": "T", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Β": "B", "Χ": "X", "Υ": "Y",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
KEYWORDS = {
    "otp", "pin", "cvv", "kyc", "upi", "aadhaar", "aadhar", "arrest", "arrested", "blocked", "password", "refund",
    "prize", "gift", "fee", "pay", "transfer", "verify", "share", "install", "deposit", "guaranteed", "lottery",
    "urgent", "bank", "account", "police", "customs", "seed", "phrase", "wallet", "card", "code", "link",
    "suspended", "expire", "expired", "winner", "claim", "cashback", "loan", "crypto", "bitcoin", "anydesk",
    "confidential", "secret", "income", "tax", "invest", "profit", "returns", "send", "click", "update",
}
_SPACED = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][ \t]){2,}[A-Za-z](?![A-Za-z])")
_SEPARATED = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][.\-_*]){2,}[A-Za-z](?![A-Za-z])")
_MIXED = re.compile(r"[A-Za-z0-9@$!]{2,}")
_STRETCH = re.compile(r"([a-z])\1{2,}", re.I)


def _decode_mixed(match: re.Match) -> str:
    token = match.group(0)
    if not (any(c.isalpha() for c in token) and any(c in "0134 57@$!" for c in token)):
        return token
    if token.isdigit():
        return token
    decoded = token.translate(_LEET)
    return decoded if decoded.lower().rstrip("s") in KEYWORDS or decoded.lower() in KEYWORDS else token


def normalize_text(text: str) -> str:
    if not text:
        return text
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_HOMOGLYPHS)
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    text = _SPACED.sub(lambda m: re.sub(r"[ \t]", "", m.group(0)), text)
    text = _SEPARATED.sub(lambda m: re.sub(r"[.\-_*]", "", m.group(0)), text)
    text = _MIXED.sub(_decode_mixed, text)
    return text
