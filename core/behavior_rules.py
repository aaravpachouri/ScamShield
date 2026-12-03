"""Behaviour-level scam rules.

Each rule describes what the sender wants the reader to DO (hand over a code,
install remote-access software, pay a fee before receiving something, keep
quiet, move money to a "safe" account). Rules combine an action with an
object or a promise, so ordinary notices that merely mention an OTP, a
delivery, a bank or a fee do not fire. Input is expected to be lower-cased
text with protective ("never share your OTP") clauses already removed.
"""
from __future__ import annotations

import re
from typing import List, Tuple

Rule = Tuple[str, int, str]

_AMT = r"(?:rs\.?|inr|₹|\$|usd)\s*[\d,]+"
_GIVE = (r"(?:tell|say|forward|read(?:\s+out)?|share|send|give|provide|enter|submit|confirm|reply\s+with|"
         r"bhej(?:o|\s+do)?|batao|bata\s+do|dedo|de\s+do|share\s+karo)")

_SECRET_OBJ = (
    r"(?:otp|one[- ]time\s+password|(?:\d|six|four)[- ]?(?:digit\s+)?(?:verification\s+|security\s+)?code"
    r"|(?:verification|security|confirmation)\s+code|code\s+(?:sent|received|you\s+(?:got|received))|passbook|the\s+code\s+(?:you|we|just)|passcode|password|upi\s+pin|"
    r"atm\s+pin|card\s+pin|\bpin\b|cvv|card\s+number|debit\s+card|credit\s+card|expiry|"
    r"aadhaar|aadhar|\bpan\b|net\s*banking\s+(?:user|id|password)|login\s+details|"
    r"(?:recovery|seed)\s+phrase|secret\s+phrase|date\s+of\s+birth|mother'?s\s+maiden|credentials|card\s+details|bank\s+details|details)"
)

SENSITIVE_REQUEST = re.compile(
    r"\b" + _GIVE + r"\b.{0,70}\b" + _SECRET_OBJ, re.I)
SENSITIVE_REQUEST_REV = re.compile(
    r"\b" + _SECRET_OBJ + r"\b.{0,40}\b(?:bhej|batao|bata\s+do|dedo|share\s+karo|enter\s+kar\w*|dalo)", re.I)
SIGNIN_WITH_SECRET = re.compile(
    r"\b(?:sign\s*in|log\s*in|login)\s+(?:with|using)\s+your\s+(?:\w+\s+)?(?:password|credentials)\b", re.I)
CARD_PHOTO = re.compile(r"\bphoto\s+of\s+your\s+(?:debit|credit|atm)\s+card\b", re.I)

REMOTE_ACCESS = re.compile(
    r"\b(?:control|access)\s+your\s+(?:phone|device|computer|mobile)\b|"
    r"\binstall\b.{0,30}\b(?:support|security|helper|verification|cancel\w*|refund)\s+app\b|"
    r"\b(?:install\w*|download\w*|open|start|enable|turn\s+on|on\s+karo)\b.{0,60}\b(?:anydesk|teamviewer|quick\s*support|"
    r"screen[- ]?shar\w*|remote\s+(?:support|access|desktop)|\.apk|apk\b|rustdesk|airdroid)", re.I)
SCREEN_SHARE_ASK = re.compile(
    r"\b(?:share|show)\s+(?:your\s+)?screen\b|\bscreen[- ]?shar(?:e|ing)\s+(?:on|karo|app)\b|\bscreen\s+sharing\s+on\b", re.I)
DISABLE_PROTECT = re.compile(r"\bdisable\s+(?:play\s+protect|antivirus|security)\b", re.I)

FEE_VERB = r"(?:pay|deposit|transfer|send|bhej(?:o|\s+do)?|settle|clear)"
FEE_NOUN = (r"(?:licen[cs]e|membership|subscription|activation|security\s+deposit|deposit|charges?|tax(?:\s+amount)?|duty|gst|kit|insurance|"
            r"fee|penalty|shipping|customs|clearance|registration|processing|verification|training)")
PROMISE = (r"(?:begin|join|joining|receive|claim|release|unlock|disburs\w*|credited|offer\s+letter|appointment\s+letter|"
           r"start|first\s+task|gift|reward|refund|prize|loan|amount|money|returned|payout|winnings|"
           r"entry|enter|reserve|slot|activate|get)")
ADVANCE_FEE = re.compile(
    r"\b" + FEE_VERB + r"\b.{0,70}\b" + FEE_NOUN + r"\b.{0,160}\b" + PROMISE + r"\b"
    r"|\b" + FEE_VERB + r"\b.{0,25}" + _AMT + r".{0,80}\b" + FEE_NOUN + r"\b"
    r"|\b(?:before|first|pehle)\b.{0,60}\b(?:disburs\w*|credited|payout|release|gift|loan)\b.{0,60}\b(?:pay|deposit|transfer)\b"
    r"|\b(?:pay|send|transfer|deposit)\b.{0,25}" + _AMT + r".{0,15}\bfirst\b"
    r"|\bpay\b.{0,25}" + _AMT + r".{0,70}\b(?:joining\s+letter|offer\s+letter|job|loan|refund|prize|gift|reward)\b"
    r"|\bpay\w*\b.{0,40}\b(?:transfer|release|clearance|handling|processing)\s+(?:charges?|fees?)\b"
    r"|\bpay\b.{0,50}\b(?:bitcoin|btc|usdt|crypto)\b"
    r"|\bre-?delivery\s+(?:fee|charges?)\b.{0,60}" + _AMT +
    r"|\bfirst\s+(?:pay|send|transfer|deposit)\b.{0,40}\b(?:tax|fee|charges?|deposit|duty|" + _AMT + r")"
    r"|\bpay\b.{0,40}\b(?:re-?delivery|delivery|handling|release|expedite|customs)\s+(?:fee|charges?)\b"
    r"|\b(?:parcel|package|delivery|courier)\b.{0,100}\bpay\b.{0,30}" + _AMT +
    r"|\b(?:transfer|send|pay)\b.{0,30}\b(?:now|immediately)\b.{0,40}\b(?:unlock|avoid|release)\b"
    r"|\bpay\b.{0,60}\b(?:western\s+union|moneygram)\b"
    r"|\b(?:pay|transfer|deposit)\b.{0,50}\bfirst\b.{0,60}\b(?:then|and)\b.{0,50}\b(?:credited|received|released|money|amount)\b",
    re.I)
CUSTOMS_DUTY = re.compile(r"\b(?:customs|duty)\b.{0,60}\b(?:pay|clear|card)\b|\b(?:pay|clear)\b.{0,40}\b(?:customs|duty)\b", re.I)

AUTHORITY = re.compile(
    r"\b(?:court\s+case|case\s+against|cbi|fbi|interpol|ed\s+officer|narcotics|cyber\s+(?:cell|crime\s+(?:branch|police))|police\s+(?:officer|station)|"
    r"customs\s+officer|digital\s+arrest|arrest(?:ed)?|warrant)\b", re.I)
SAFE_ACCOUNT = re.compile(
    r"\b(?:safe|secure|rbi|escrow|verification)\s+account\b.{0,80}\b(?:transfer|move|send|deposit)\b"
    r"|\b(?:transfer|move|send|deposit)\b.{0,80}\b(?:safe|secure|rbi)\s+account\b", re.I)
VIDEO_HOLD = re.compile(r"\b(?:stay|remain)\s+on\s+(?:the\s+)?(?:video\s+)?(?:call|line)\b", re.I)
SECRECY = re.compile(
    r"\b(?:do\s*n[o']?t|don'?t|dont|never)\s+(?:tell|call|inform|discuss|contact|talk)\b.{0,40}"
    r"|\bkeep\s+(?:this|it)\s+(?:between\s+us|secret|confidential|quiet)\b|\bcall\s+mat\s+karna\b|\bkisi\s+ko\s+mat\b", re.I)

GIFT_CARD = re.compile(r"\b(?:gift\s+cards?|google\s+play\s+(?:cards?|codes?)|itunes\s+cards?|steam\s+cards?)\b", re.I)
GIFT_CARD_ACTION = re.compile(r"\b(?:buy|purchase|send|share)\b.{0,60}\b(?:gift\s+cards?|play\s+cards?|(?:gift|play|recharge|voucher)\s+codes?)\b", re.I)
WIRE_SECRECY = re.compile(r"\b(?:process|make|send|initiate)\b.{0,30}\b(?:wire|transfer|payment)\b.{0,100}\b(?:confidential|secret|do\s+not\s+discuss)\b", re.I)

LOTTERY = re.compile(r"\b(?:lucky\s+(?:winner|draw)|lottery|kbc|lucky\s+draw|you\s+(?:have\s+)?won)\b", re.I)
LOTTERY_ASK = re.compile(r"\b(?:pay|deposit|contact|whatsapp|send|claim)\b", re.I)

EARN_TASK = re.compile(
    r"\bearn\b.{0,15}" + _AMT + r".{0,25}\b(?:per\s+day|daily|a\s+day|weekly)\b"
    r"|\b(?:like|rate|review)\s+(?:youtube\s+)?(?:videos?|products?|reels?)\b.{0,60}\bearn\b"
    r"|\bearn\b.{0,60}\b(?:like|liking|rating|reviewing)\s+(?:youtube\s+)?(?:videos?|products?)\b", re.I)

INVEST_PROMISE = re.compile(
    r"\b100\s*%\s+safe\b|\bcapital\s+(?:is\s+)?safe\b|\b\d+\s*%\s+profit\s+every\s+day\b|\brisk[- ]free\b|\bno\s+possibility\s+of\s+loss\b|\bearn\s+\d+\s*%\s+(?:profit|returns?)\s+(?:daily|weekly)\b|\b\d+\s*(?:%|percent)\s+returns?\b|"
    r"\bassured\s+(?:profit|returns?|income)\b|\bguarantee[sd]?\b.{0,40}\b(?:profit|returns?|gains?|listing\s+gains?|payouts?|withdrawals?)\b"
    r"|\b(?:withdrawals?|payouts?)\s+(?:are\s+)?guaranteed\b|\bfixed\s+(?:daily\s+)?(?:profit|returns?)\b|\bdaily\s+fixed\s+profit\b"
    r"|\bloss\s+ka\s+koi\s+chance\s+nahi\b|\bno\s+loss\b|\b(?:earn|get)\b.{0,30}" + _AMT + r".{0,40}\bin\s+\d+\s+days?\b"
    r"|\bearn\s+\d+(?:\.\d+)?\s*%\s+(?:daily|per\s+day|weekly)\b|\b(?:\d+)\s*x\s+returns?\b|\bzero\s+risk\b|\b100\s*%\s+(?:profit|gains?|returns?)\b", re.I)
INVEST_ASK = re.compile(r"\b(?:invest\w*|platform|scheme|trading|deposit|send|join|register|registration|pay|bhej)\b", re.I)

LOAN_NO_CHECK = re.compile(r"\b(?:zero|no)\s+(?:cibil|credit)\s+(?:check|score)\b|\bno\s+paperwork\b|\binstant\s+loan\b", re.I)

EXTORTION = re.compile(
    r"\b(?:recorded|have)\b.{0,30}\b(?:your\s+)?(?:video|photos?|pictures?)\b.{0,100}\b(?:send|pay|transfer)\b.{0,60}\b(?:or|otherwise)\b"
    r"|\b(?:share|send|leak|post)\b.{0,40}\b(?:with\s+all\s+your\s+contacts|to\s+your\s+contacts|on\s+social\s+media)\b", re.I)

SIM_BLOCK = re.compile(
    r"\b(?:sim|number|connection|mobile\s+number|electricity|power|gas|broadband|wallet|account|card)\b.{0,70}"
    r"\b(?:will\s+be|is\s+being|ho\s+jayega|kat\s+jayega|band\s+ho|block\w*|deactivat\w+|disconnect\w*|suspend\w*|freeze|frozen|removed)\b", re.I)
HINGLISH_THREAT = re.compile(
    r"\b(?:warna|varna|nahi\s+to|nahin\s+to)\b.{0,50}\b(?:band|block|freeze|kat|access|account|arrest)\b"
    r"|\b(?:band|block|freeze|kat)\s+(?:ho\s+)?(?:jayega|jayegi|hone\s+wala|hone\s+wali|ho\s+jaega)\b", re.I)
TIME_PRESSURE = re.compile(
    r"\b(?:today|tonight|aaj|abhi|turant|jaldi|immediately|within\s+\d+\s*(?:minutes?|hours?)|in\s+\d+\s*(?:minutes?|hours?)|24\s+hours|expir\w+)\b", re.I)

MISTAKEN_TRANSFER = re.compile(
    r"\b(?:galti\s+se|by\s+mistake|mistakenly)\b.{0,80}\b(?:paise|payment|money|amount|account)\b.{0,100}\b(?:wapas|return|refund|send\s+back|collect)\b", re.I)
UPI_PIN_TO_RECEIVE = re.compile(
    r"\b(?:verify|confirm)\w*\s+(?:with|using)\s+(?:your\s+)?upi\s+pin\b|\bupi\s+pin\b.{0,60}\breceive\b|"
    r"\b(?:enter|share|give|dalo|enter\s+karo)\b.{0,30}\bupi\s+pin\b.{0,80}\b(?:receive|get|credit|claim|confirm)\b"
    r"|\bto\s+(?:receive|get)\b.{0,50}\b(?:enter|share)\b.{0,30}\bpin\b", re.I)
QR_CASHBACK = re.compile(r"\bscan\b.{0,60}\b(?:qr|code)\b.{0,100}\b(?:cashback|refund|prize|reward|receive|tax|pin)\b", re.I)
COLLECT_ACCEPT = re.compile(
    r"\bcollect\s+request\b.{0,80}\b(?:money\s+will|once\s+you\s+(?:approve|accept))\b|"
    r"\b(?:send|scan)\b.{0,30}\bcollect\s+request\b.{0,60}\b(?:approve|accept)\b|"
    r"\b(?:accept|approve)\b.{0,30}\b(?:collect|payment)\s+request\b.{0,100}\b(?:money|reach|receive|wapas|refund|send\s+back|return|back)\b", re.I)

SIGNIN_URL_THREAT = re.compile(
    r"\b(?:sign\s*in|log\s*in|verify|update|restore|renew)\b.{0,25}(?:https?://\S+)", re.I)
THREAT_WORD = re.compile(r"\b(?:disabled|blocked|suspend\w*|expire\w*|deactivat\w+|restricted|closed|removed|lose)\b", re.I)
ILLEGAL_ACTIVITY = re.compile(r"\b(?:illegal\s+activity|illegal\s+activities|money\s+laundering)\b.{0,120}\b(?:disconnect\w*|block\w*|arrest\w*|suspend\w*|press\s+1)\b", re.I)
SUSPICIOUS_TLD = re.compile(
    r"https?://[^\s/]*\.(?:xyz|top|cc|icu|club|work|link|buzz|click|live|site|online|info|cfd|sbs|shop|vip|rest)(?:[/:?\s]|$)", re.I)
BRAND_IN_HOST = re.compile(
    r"https?://[^\s/]*(?:sbi|hdfc|icici|axis|paytm|phonepe|google|netflix|amazon|flipkart|jio|airtel|indiapost|insta(?:gram)?|"
    r"bank-|verify|secure-|-secure|-login|-support|facebook|microsoft|apple|echallan|kyc|epfo|incometax)[^\s/]*\.[a-z.]+(?:[/:?\s]|$)", re.I)
OFFICIAL_HOST = re.compile(
    r"https?://(?:[a-z0-9-]+\.)*(?:sbi\.co\.in|hdfcbank\.com|icicibank\.com|axisbank\.com|paytm\.com|phonepe\.com|google\.com|"
    r"netflix\.com|amazon\.in|amazon\.com|flipkart\.com|jio\.com|airtel\.in|indiapost\.gov\.in|instagram\.com|facebook\.com|"
    r"microsoft\.com|apple\.com|incometax\.gov\.in|epfindia\.gov\.in|parivahan\.gov\.in)(?:[/:?\s]|$)", re.I)
LINK_ACTION = re.compile(
    r"\b(?:update|verify|sign\s*in|log\s*in|login|pay|appeal|billing|download|claim|restore|confirm|complete|renew|track|re-?delivery|offer)\b", re.I)
URL_ANY = re.compile(r"https?://[^\s]+", re.I)


def _any(pattern: re.Pattern, text: str) -> bool:
    return pattern.search(text) is not None


_AWARE_SENTENCE = re.compile(
    r"^(?:.*\b(?:scammers?|fraudsters?|awareness|beware|be\s+careful|be\s+cautious|warning)\b.*"
    r"|\s*(?:please\s+)?(?:do\s*n[o']?t|don'?t|never|avoid|decline)\b.*"
    r"|.*\b(?:will|would)\s+never\s+ask\b.*|.*\bdo\s+not\s+share\b.*"
    r"|.*\b(?:does|do)\s+not\s+guarantee\b.*|.*\bsubject\s+to\s+market\s+risks?\b.*"
    r"|.*\b(?:learn\s+how\s+to|how\s+to\s+(?:spot|identify|recogni[sz]e)|tips?\s+to\s+(?:spot|avoid))\b.*)$", re.I)


def _drop_awareness_sentences(text: str) -> str:
    """Remove warning/advice sentences so they cannot trigger a rule."""
    parts = re.split(r"(?<=[.!?])\s+|\n+", text)
    return " ".join(p for p in parts if p.strip() and not _AWARE_SENTENCE.match(p))


def behaviour_signals(text: str) -> List[Rule]:
    """Return (signal, points, reason) for every behaviour rule that fires."""
    out: List[Rule] = []
    full_text = text
    text = _drop_awareness_sentences(text)

    def add(name: str, points: int, reason: str) -> None:
        out.append((name, points, reason))

    secret = _any(SENSITIVE_REQUEST, text) or _any(SENSITIVE_REQUEST_REV, text) or _any(CARD_PHOTO, text)
    if secret:
        add("sensitive_data_request", 35,
            "The message asks you to hand over a code, PIN, password, card or identity detail.")
    if _any(SIGNIN_WITH_SECRET, text):
        add("credential_signin_request", 35, "The message asks you to sign in with your password or credentials through a message.")
    if _any(ILLEGAL_ACTIVITY, text):
        add("authority_impersonation_telecom", 35, "The message claims illegal activity on your number or account and threatens a cut-off. Regulators do not do this by message.")
    for _u in URL_ANY.findall(text):
        if not _any(OFFICIAL_HOST, _u + " ") and _any(SIGNIN_URL_THREAT, text) and _any(THREAT_WORD, text):
            add("signin_link_with_threat", 30, "The message pushes you to sign in or verify at an unfamiliar link, with a threat of losing access.")
            break
    if _any(REMOTE_ACCESS, text) or _any(SCREEN_SHARE_ASK, text) or _any(DISABLE_PROTECT, text):
        add("remote_access_or_app_install", 35,
            "The message asks you to install an app, enable remote access, or share your screen. Scammers use this to take over devices and bank apps.")
    if _any(ADVANCE_FEE, text) or _any(CUSTOMS_DUTY, text):
        add("advance_fee_demand", 32,
            "The message asks for a fee, deposit or tax up front before you receive a job, loan, prize, refund or parcel.")
    authority = _any(AUTHORITY, text)
    safe_account = _any(SAFE_ACCOUNT, text)
    if safe_account:
        add("safe_account_transfer", 40,
            "The message asks you to move money to a 'safe' or 'verification' account. No real agency does this.")
    if authority and (_any(VIDEO_HOLD, text) or _any(SECRECY, full_text) or "parcel" in text or "aadhaar" in text or "fine" in text or "illegal" in text
                      or "case" in text or "transfer" in text):
        add("authority_impersonation", 35,
            "The message uses police, agency or arrest language to scare you. Real agencies do not demand money or secrecy by message or call.")
    if _any(SECRECY, full_text) and (_any(GIFT_CARD, text) or _any(WIRE_SECRECY, text) or "upi" in text
                                or "send money" in text or "paise" in text or "send" in text or "wire" in text):
        add("secrecy_with_payment", 30,
            "The message asks you to keep a payment request secret or avoid verifying it by calling.")
    if _any(GIFT_CARD_ACTION, text):
        add("gift_card_request", 30,
            "The message asks you to buy or send gift-card codes, a common scam payment method.")
    if _any(WIRE_SECRECY, text):
        add("confidential_wire_request", 30,
            "The message asks for an urgent confidential transfer, a pattern used in business email fraud.")
    if _any(LOTTERY, text) and _any(LOTTERY_ASK, text) and ("claim" in text or "pay" in text or "deposit" in text or "contact" in text):
        add("lottery_lure", 25, "The message claims you won a draw or lottery you likely did not enter.")
    if _any(EARN_TASK, text):
        add("easy_earnings_offer", 22, "The message promises high daily earnings for simple tasks.")
    if _any(INVEST_PROMISE, text) and _any(INVEST_ASK, text):
        add("guaranteed_returns", 30, "The message promises assured or guaranteed investment returns.")
    if _any(LOAN_NO_CHECK, text) and ("pay" in text or "transfer" in text or "charges" in text):
        add("loan_fee_lure", 25, "The message offers a loan with no checks and asks for money first.")
    if _any(EXTORTION, text):
        add("extortion_threat", 40, "The message threatens to leak private material unless you pay.")
    if _any(MISTAKEN_TRANSFER, text):
        add("mistaken_transfer_claim", 30, "The message claims money was sent by mistake and asks you to send it back.")
    if _any(UPI_PIN_TO_RECEIVE, text):
        add("upi_pin_to_receive", 35, "A UPI PIN is only needed to send money, never to receive it.")
    if _any(QR_CASHBACK, text):
        add("qr_for_receiving", 30, "Scanning a QR code never receives money. It sends it.")
    if _any(COLLECT_ACCEPT, text):
        add("collect_request_trap", 30, "Approving a collect request sends money out of your account.")
    if _any(SIM_BLOCK, text) and _any(TIME_PRESSURE, text) and (
            _any(SENSITIVE_REQUEST, text) or "call" in text or "press 1" in text or "install" in text
            or "payment" in text or "pay" in text or "link" in text or "number par" in text):
        add("service_cutoff_threat", 30, "The message threatens an imminent service cut-off to rush you.")
    if _any(HINGLISH_THREAT, text):
        add("hinglish_threat", 20, "The message threatens to block or close your access unless you comply.")

    # Links: a brand name in a domain that is not that brand's, or a cheap TLD, plus an action.
    for url in URL_ANY.findall(text):
        official = _any(OFFICIAL_HOST, url + " ")
        if official:
            continue
        brand = _any(BRAND_IN_HOST, url + " ")
        tld = _any(SUSPICIOUS_TLD, url + " ")
        if (brand or tld) and _any(LINK_ACTION, text):
            add("lookalike_or_cheap_domain_link", 30 if brand and tld else 25,
                "The link uses a look-alike or low-cost domain and asks you to act on it.")
            break
    return out
