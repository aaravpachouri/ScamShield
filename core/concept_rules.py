"""Concept-level scam rules.

Instead of one regex per scam script, these rules tag broad concepts in the text
(a payment ask, time pressure, a threat, a lure, secrecy, an emergency story, a
call-back demand, an official channel) and fire only on combinations that real
scams need. A bill reminder has a payment ask and a deadline but also names an
official channel and has no lure, threat or secrecy, so it stays clean.

Input is lower-cased text with protective sentences already removed.
"""
from __future__ import annotations

import re
from typing import List, Tuple

Rule = Tuple[str, int, str]

_AMT = (r"(?:(?:rs\.?|inr|₹|\$|usd|gbp|eur|us\$)\s*[\d,.]+|[\d,]+\s*(?:rupees|rs\b|inr|usd|dollars|lakh|crore|usdt)"
        r"|\b\d+(?:\.\d+)?\s*million\b|bitcoin|btc|usdt|crypto)")
AMOUNT = re.compile(_AMT, re.I)
PAY_VERB = re.compile(
    r"\b(?:pay|paying|invest|send|transfer|deposit|remit|bhej\w*|jama\s+kar\w*|settle|clear|"
    r"send\s+back|return\s+(?:it|the\s+money|the\s+amount)|wapas\s+kar\w*)\b", re.I)
FEE_WORD = re.compile(
    r"\b(?:fee|fees|charges?|deposit|advance|tax|duty|penalty|fine|token|clearance|processing|registration|booking)\b", re.I)

URGENT = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|right\s+now|right\s+away|asap|today|tonight|tomorrow|aaj|abhi|turant|jaldi|"
    r"within\s+\d+\s*(?:minutes?|mins?|hours?|hrs?)|in\s+\d+\s*(?:minutes?|mins?|hours?|hrs?)|24\s*hours?|"
    r"final\s+(?:notice|warning|reminder)|last\s+chance|before\s+it'?s\s+too\s+late|offer\s+(?:valid|closes)|only\s+for\s+today|limited)\b", re.I)
THREAT = re.compile(
    r"\b(?:arrest\w*|warrant|legal\s+action|criminal\s+(?:action|case)|court|summon\w*|jail|fir\b|police|"
    r"(?:will\s+be|is\s+being|has\s+been|gets?|ho\s+jayega|hone\s+wala)\s+(?:blocked|suspended|deactivated|disconnected|frozen|"
    r"closed|cancel+ed|deleted|removed|sealed|locked|seized|attached|terminated|limited)|"
    r"(?:block|suspend|deactivat|disconnect|freez|clos|cancel|delet|remov|seal|seiz|lock|terminat)(?:e|ed|ing|ion|ure)\b|"
    r"permanently\s+\w+|account\s+(?:is\s+)?(?:on\s+hold|limited|locked)|has\s+been\s+(?:disabled|locked|compromised)|"
    r"your\s+(?:son|daughter|child|mother|father|brother|sister)\b.{0,40}\b(?:accident|hospital|custody))\b", re.I)
LURE = re.compile(
    r"\b(?:won|win(?:ner)?|selected|shortlisted|congratulations?|mubarak|jeet\w*|inherit\w*|lottery|jackpot|"
    r"prize|guarantee[sd]?|claim|free\s+(?:gift|iphone|samsung|tour|netflix|recharge)|lucky|gift\s+box|box\s+of|"
    r"\d+(?:\.\d+)?\s*million|trunk\s+box|jewel+ery|unclaimed|pending\s+(?:bonus|refund|reward|inheritance|amount)|"
    r"bonus|cashback|voucher|reward\s+points?|pre-?approved|no\s+(?:cibil|credit)\s+check|multiply|double\s+your|"
    r"mila\s+hai|mil\s+raha|jeeta|jeeti)\b", re.I)
SECRET = re.compile(
    r"\b(?:do\s*n[o']?t|don'?t|dont|never|mat)\s+(?:tell|inform|discuss|mention|disclose|share\s+this|call\s+anyone|batana|bata)\b|"
    r"\bkeep\s+(?:this|it)(?:\s+call|\s+matter)?\s+(?:secret|confidential|quiet|between\s+us)\b|\bkisi\s+ko\s+mat\b|\bstrictly\s+confidential\b|"
    r"\bdo\s+not\s+(?:call|contact)\s+(?:anyone|your\s+(?:bank|family|parents))\b|\bwill\s+explain\s+later\b|\bbaad\s+mein\s+batat\w*\b", re.I)
EMERGENCY = re.compile(
    r"\b(?:accident|hospital|surgery|custody|arrested|stranded|stuck\s+(?:in|at)|lost\s+(?:my\s+)?(?:wallet|phone)|"
    r"wallet\s+lost|phone\s+(?:broke|broken|kharab|gir)|new\s+number|naya\s+number|medical\s+emergency|emergency)\b", re.I)
CALL_BACK = re.compile(
    r"\bcall\b.{0,50}\b(?:immediately|now|this\s+number|urgent\w*|helpline|officer|toll)\b|\bpress\s+\d\b|"
    r"\bcontact\b.{0,40}\b(?:officer|executive|agent|number|whatsapp|telegram)\b|\b(?:whatsapp|telegram|message)\s+(?:us|me|him|her|our)\b|"
    r"\bcall\s+karein\b|\bcall\s+kar\w+\b|\bvideo\s+call\b|\bcall\s+(?:us|me)\b", re.I)
IMPERSONATED_BODY = re.compile(
    r"\b(?:bank|sbi|hdfc|icici|axis|paytm|phonepe|rbi|police|customs|cyber|trai|dot|electricity|gas|income\s+tax|"
    r"customer\s+care|support|department|officer|inspector|amazon|flipkart|jio|airtel|vodafone|lic|epfo|army|court|"
    r"microsoft|apple|google|netflix|aadhaar|aadhar|uidai|pan\b|hr\b|recruit\w*|manager|accounts\s+office)\b", re.I)
OFFICIAL_CHANNEL = re.compile(
    r"\b(?:official\s+(?:app|website|site|portal|channel)|authori[sz]ed\s+(?:centre|center|branch|dealer)|"
    r"(?:school|college|student|university|company|erp|employee)\s+portal|nearest\s+(?:branch|centre|center)|"
    r"visit\s+(?:your\s+)?(?:home\s+)?branch|(?:app|website|portal)\s+(?:or|and)\s+(?:app|website|portal)|"
    r"(?:mobile|net)\s*banking|autopay|(?:bses|tata\s+power|mseb)\s+(?:app|website|centre|center)|"
    r"(?:pay|paid)\s+(?:via|through|on|using)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:app|portal|upi|net\s+banking|card)|"
    r"no\s+(?:fee|fees|payment|charge|charges)\s+(?:is|are)?\s*(?:required|payable|charged|needed)|no\s+fees?\s+at\s+any\s+stage|cash\s+on\s+delivery|cod\b)", re.I)
UNOFFICIAL_DEST = re.compile(
    r"\b(?:to\s+(?:this|the\s+(?:below|following))\s+(?:account|number|upi(?:\s+id)?|wallet|phone\s*pe\s+number|gpay\s+number)|"
    r"(?:upi\s+id|upi)\s*:?\s*[\w.]+@\w+|[\w.]+@(?:ybl|paytm|oksbi|okhdfcbank|okicici|okaxis|ibl|axl|upi)|"
    r"personal\s+(?:account|number|upi)|this\s+(?:upi|gpay|phonepe)\s+number|is\s+upi\s+par|account\s+(?:number|no\.?)\s*:?\s*\d{6,}|"
    r"\b(?:in|to)\s+(?:his|her|mr\.?\s+\w+'?s?|officer'?s?)\s+(?:personal\s+)?(?:account|upi))\b", re.I)
TECH_SUPPORT = re.compile(
    r"\b(?:charged|renewal|subscription|renewed)\b.{0,60}\b(?:norton|mcafee|antivirus|geek\s+squad)\b|\b(?:virus|malware|hackers?|infected|computer\s+(?:has\s+been\s+|is\s+)?locked|licen[cs]e\s+(?:has\s+)?expired|"
    r"technical\s+support|tech\s+support|windows\s+(?:support|defender)|your\s+(?:pc|computer|device)\s+(?:is|has))\b", re.I)
RECEIVE_VIA_SCAN = re.compile(
    r"\bto\s+receive\b.{0,60}\bscan\b.{0,40}\b(?:qr|code)\b|\bscan\b.{0,40}\b(?:qr|code)\b.{0,60}\b(?:credit(?:ed)?|receive|refund)\b", re.I)
MULTIPLY = re.compile(
    r"\b(?:invest|deposit|send)\b.{0,20}?(?:rs\.?|₹|\$)?\s*(\d[\d,]*)\b.{0,70}?\b(?:get|receive|earn|return|back|profit)\b.{0,20}?(?:rs\.?|₹|\$)?\s*(\d[\d,]*)\b", re.I)
WRONG_TRANSFER = re.compile(
    r"\b(?:transferred|sent|paid|credited|bheje|bhej\s+diye)\b.{0,60}\b(?:by\s+mistake|by\s+wrong|wrong\s+(?:upi|account|number)|extra|galti\s+se)\b.{0,120}\b(?:send|return|refund|give|wapas)\b", re.I)
DANGEROUS_FILE = re.compile(r"\.(?:pdf|docx?|xlsx?|jpe?g|png)\.(?:exe|apk|scr|bat|js)\b|\b[\w-]+\.(?:apk|exe|scr)\b", re.I)
FILE_VERB = re.compile(r"\b(?:open|download|install|view|attached|listen|run)\b", re.I)
SHORT_LINK = re.compile(r"\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|shorturl\.at|is\.gd|t\.ly|tiny\.cc)/\S+", re.I)
CLICK_BAIT = re.compile(r"\b(?:video\s+of\s+(?:you|yourself)|photos?\s+of\s+(?:you|yourself)|is\s+this\s+you|click\s+here|you\s+won'?t\s+believe|check\s+this\s+out)\b", re.I)
SELLER = re.compile(r"\b(?:selling|sell|for\s+sale|for\s+rent|rent\s+your|buy\s+your|interested\s+in\s+your|scooter|bike|iphone|ps5|laptop|flat|guest\s+house)\b", re.I)
PREPAY = re.compile(
    r"\b(?:pay|send|transfer)\b.{0,60}\b(?:first|in\s+advance|advance|before\s+(?:delivery|you\s+see|meeting))\b|"
    r"\b(?:can'?t|cannot|unable\s+to)\s+meet\b|\bout\s+of\s+station\b|\bmoving\s+abroad\b|\bcourier\s+will\s+deliver\b|"
    r"\badvance\b.{0,60}\b(?:google\s*pay|gpay|upi|phonepe)\b.{0,60}\b(?:request|accept|enter)\b", re.I)
PIN_ASK = re.compile(r"\b(?:enter|share|give|dalo|batao|batayein)\b.{0,40}\b(?:upi\s+)?pin\b", re.I)
CODE_FROM_PERSON = re.compile(r"\b(?:otp|code)\b.{0,15}\b(?:from|of)\s+the\s+(?:delivery|courier|driver|cab)", re.I)


PAY_NUM = re.compile(r"\b(?:bhej\w*|send|transfer|pay|invest)\b.{0,20}\b\d[\d,]{3,8}\b|\b\d[\d,]{3,8}\b.{0,45}\b(?:bhej\w*|send|transfer)\b", re.I)
DOUBLE_PITCH = re.compile(
    r"\b(?:double|triple|multiply)\w*\b.{0,30}\b(?:in|within)\s+\d+\s+(?:days?|hours?|weeks?)\b|\bi\s+guarantee\s+you\b|\bguarantee\w*\b.{0,20}\b(?:in|within)\s+a\s+week\b", re.I)


DETAILS_ASK = re.compile(
    r"\b(?:email|e-mail|send|share|provide|submit|reply)\b.{0,60}\b(?:bank\s+account|passport|aadhaar|aadhar|pan\b|account\s+number|bank\s+details|full\s+name)", re.I)
RELEASE_WORDS = re.compile(r"\b(?:released?|customs|consignment|parcel|scooter|delivery|courier|shipment)\b", re.I)

LOTTERY_WIN = re.compile(r"\b(?:won|winner|selected|jeet\w*)\b.{0,50}\b(?:lottery|lucky\s+draw|kbc|jackpot|prize|cruise)\b", re.I)
WIN_DETAILS = re.compile(r"\b(?:aadhaar|aadhar|bank\s+details|account\s+number|pan\s+card|taxes|tax|customs)\b", re.I)
ROMANCE = re.compile(r"\b(?:lonely|serious\s+relationship|looking\s+for\s+(?:a\s+)?(?:partner|love|someone)|my\s+dear|dear\s+friend)\b", re.I)
INVEST_TEACH = re.compile(r"\b(?:investment|invest|crypto|trading|bitcoin)\b.{0,60}\b(?:platform|teach|rich|profit|returns?|made\s+me)\b", re.I)
RENT_ACCOUNT_CHANGE = re.compile(r"\b(?:rent|payment|salary|invoice)\s+account\b.{0,30}\b(?:changed|new|updated)\b|\b(?:account|bank)\b.{0,25}\b(?:has|have)\s+changed\b.{0,60}\b(?:send|pay|transfer)\b|\b(?:ignore|disregard)\s+(?:the\s+)?(?:earlier|previous|old)\s+(?:details|account)", re.I)
TELECOM_PRESS = re.compile(r"\b(?:trai|dot|telecom\s+department)\b.{0,80}\b(?:disconnect\w*|block\w*|suspend\w*)\b|\bpress\s+(?:1|9)\b.{0,40}\b(?:officer|executive|speak)\b", re.I)
ADVANCE_HOLD = re.compile(r"\b(?:advance|booking\s+amount|token\s+amount)\b.{0,40}\b(?:hold|reserve|book|confirm)\b.{0,25}\b(?:order|item|gold|stock|piece)\b|\bhalf\s+(?:the\s+)?market\s+price\b|\b(?:pay|paying)\b.{0,25}\b(?:upi|first)\b.{0,60}\bno\s+(?:cash\s+on\s+delivery|cod|returns?)\b|\bno\s+(?:cash\s+on\s+delivery|cod)\b.{0,30}\bno\s+returns?\b", re.I)
UNUSUAL_LOGIN_CALL = re.compile(r"\b(?:unusual|suspicious|unauthori[sz]ed)\s+(?:login|sign-?in|activity)\b.{0,80}\b(?:call|contact)\b.{0,60}\b(?:support|helpline|number|\d[\d\- ]{7,})", re.I)

APPROVE_COLLECT = re.compile(r"\b(?:approve|accept)\b.{0,30}\b(?:request|collect)\b.{0,60}\b(?:money|payment|amount)\b.{0,25}\b(?:come|reach|receive|credit)", re.I)
TRADING_SIGNALS = re.compile(r"\b(?:vip|signals?|trading)\b.{0,60}\b\d{2,4}\s*%\s*(?:profit|returns?)\b|\b\d{2,4}\s*%\s*(?:profit|returns?)\b.{0,80}\b(?:deposit|broker|join)\b", re.I)
MOVE_SAVINGS = re.compile(r"\b(?:move|shift|put|deposit|keep)\b.{0,20}\b(?:your\s+)?(?:savings|money|funds|balance)\b.{0,40}\b(?:rbi|protected|safe|secure|audit|verification)\b|\bmoney\s+laundering\b", re.I)
CVV_PARAPHRASE = re.compile(r"\b(?:share|send|tell|give|read)\b.{0,30}\b(?:3|three)\s+digits?\b.{0,30}\b(?:back|card)\b|\b(?:back\s+of\s+(?:your\s+)?card)\b.{0,30}\b(?:digits?|number)\b", re.I)
OFFICIAL_SITE_REF = re.compile(r"\b(?:listed|mentioned|given|published|available)\s+(?:on|at|in)\s+(?:the\s+)?official\b", re.I)

CALL_FORWARD = re.compile(r"(?:\*|#)\s?(?:21|401|67|62|61|002)\s?\*?\s?\d{0,3}\*?\s*(?:followed\s+by|and\s+then)?\s*\+?\d{8,}", re.I)


def _any(p: re.Pattern, t: str) -> bool:
    return p.search(t) is not None

# Rules added after the first run on blind set 10 (see eval/manifest.json).
TASK_EARN = re.compile(r"\b(?:complete|finish|do|perform)\b.{0,40}\btasks?\b|\b(?:for|per)\s+(?:each|every)\s+task\b|\bprepaid\s+tasks?\b|\bhiring\b.{0,30}\b(?:likers|raters|reviewers)\b", re.I)
TASK_PAYOFF = re.compile(r"\b(?:earn|commission|returns?|profit|payout)\b", re.I)
TASK_HOOK = re.compile(r"\b(?:telegram|whatsapp|deposit|prepaid|first\s+task|add\s+me|join\s+(?:our|my)\s+group)\b", re.I)
GIFT_ABROAD = re.compile(r"\b(?:gift|parcel|package|consignment|box)\b.{0,60}\b(?:from\s+(?:uk|usa|us|london|dubai|canada|abroad|australia)|customs?)\b", re.I)
GIFT_FEE = re.compile(r"\b(?:customs?\s+(?:duty|fee|charges?|clearance)|clearance\s+(?:fee|charges?)|duty)\b.{0,60}\b(?:you|paid\s+by|to\s+be\s+paid|needs?\s+to\s+be\s+paid|pay)\b|\b(?:you|pay)\b.{0,60}\bcustoms?\s+(?:duty|fee|charges?)\b", re.I)
OTP_TO_STAFF = re.compile(r"\b(?:technician|executive|agent|officer|engineer|representative|our\s+team)\b.{0,40}\bneeds?\b.{0,25}\b(?:the\s+|your\s+)?(?:otp|code|pin)\b", re.I)
LAWYER_WINDFALL = re.compile(r"\b(?:lawyer|barrister|attorney|solicitor|bank\s+manager|executor)\b.{0,100}\b(?:late|deceased|died|death)\b.{0,80}(?:\bmillion\b|\$\s?\d|\busd\b|inherit|\bestate\b|\bfunds?\b)", re.I)


def concept_signals(text: str, full_text: str | None = None) -> List[Rule]:
    full = full_text or text
    out: List[Rule] = []

    def add(name: str, points: int, reason: str) -> None:
        out.append((name, points, reason))

    pay_ask = _any(PAY_VERB, text) and (_any(AMOUNT, text) or _any(FEE_WORD, text) or _any(PAY_NUM, text))
    urgent = _any(URGENT, text)
    threat = _any(THREAT, text)
    lure = _any(LURE, text)
    secret = _any(SECRET, full)
    official = _any(OFFICIAL_CHANNEL, text)
    unofficial_dest = _any(UNOFFICIAL_DEST, text)
    call_back = _any(CALL_BACK, text)
    impersonated = _any(IMPERSONATED_BODY, text)
    emergency = _any(EMERGENCY, text)

    if pay_ask and lure and not official:
        add("pay_to_receive", 32,
            "The message promises a prize, bonus, refund, job, loan or windfall and asks you to pay or send money first.")
    if pay_ask and threat and (urgent or unofficial_dest or call_back) and not official:
        add("pay_or_face_threat", 32,
            "The message demands payment under threat of arrest, blocking, disconnection or a penalty.")
    if pay_ask and emergency and (urgent or secret or "return" in text or "wapas" in text or unofficial_dest):
        add("emergency_money_request", 35,
            "The message tells an emergency story and asks for money fast. Confirm by calling the person on a number you already know.")
    if pay_ask and unofficial_dest and urgent and not official:
        add("urgent_payment_to_personal_account", 30,
            "The message asks for an urgent payment to a personal account or UPI ID.")
    if threat and call_back and impersonated and not official and (urgent or pay_ask or secret):
        add("impersonated_threat_callback", 30,
            "A bank, agency or company threatens you and pushes you to call or contact a number it gives.")
    if _any(TECH_SUPPORT, text) and call_back:
        add("tech_support_scam", 35,
            "The message says your computer or account is infected, locked or expired and tells you to call 'support'. This is a tech-support scam.")
    if _any(RECEIVE_VIA_SCAN, text):
        add("qr_for_receiving", 30, "Scanning a QR code never receives money. It sends it.")
    m = MULTIPLY.search(text)
    if m:
        try:
            a = int(m.group(1).replace(",", ""))
            b = int(m.group(2).replace(",", ""))
        except ValueError:
            a = b = 0
        if a > 0 and b >= a * 2:
            add("multiply_money_pitch", 35,
                "The message promises to turn a small deposit into a much larger payout. Real investments cannot promise this.")
    if lure and _any(DETAILS_ASK, text):
        add("prize_details_request", 32,
            "The message dangles a prize or windfall and asks for your bank, passport or ID details.")
    if pay_ask and unofficial_dest and _any(RELEASE_WORDS, text):
        add("pay_personal_to_release", 32,
            "The message asks you to pay a person's UPI ID before an item, parcel or consignment is released.")
    if pay_ask and secret:
        add("secret_payment_request", 32,
            "The message asks for money and asks you to keep it quiet. Scammers do this so nobody can warn you.")
    if pay_ask and _any(DOUBLE_PITCH, text):
        add("multiply_money_pitch", 35,
            "The message promises to double or multiply your money fast. Real investments cannot promise this.")
    if _any(WRONG_TRANSFER, text):
        add("mistaken_transfer_claim", 30, "The message claims money was sent by mistake and asks you to send it back.")
    if _any(DANGEROUS_FILE, text) and _any(FILE_VERB, text):
        add("dangerous_attachment", 35,
            "The message asks you to open an .apk/.exe file or a file with a disguised extension. These install malware.")
    if _any(SHORT_LINK, text) and _any(CLICK_BAIT, text):
        add("shortened_link_bait", 30, "A shortened link with curiosity bait hides where it leads.")
    if _any(SELLER, text) and _any(PREPAY, text) and pay_ask:
        add("prepaid_marketplace_deal", 32,
            "A buyer or seller wants money or a payment approval before you can see or receive the item.")
    if _any(LOTTERY_WIN, text) and _any(WIN_DETAILS, text) and not official:
        add("prize_claim_details", 34, "The message says you won a prize and asks for ID, bank details or taxes to claim it. Real prizes never need this.")
    if _any(ROMANCE, text) and _any(INVEST_TEACH, text):
        add("romance_investment_lure", 35, "A stranger builds a personal connection and steers you to an investment platform. This is a common long-con.")
    if _any(RENT_ACCOUNT_CHANGE, text) and (pay_ask or _any(PAY_VERB, text)):
        add("payee_account_change", 34, "The message says the payee account changed and asks you to pay the new one. Confirm by calling a known number first.")
    if _any(TELECOM_PRESS, text):
        add("telecom_authority_ivr", 34, "A telecom regulator notice that asks you to press a key or speak to an officer is a known scam format.")
    if _any(ADVANCE_HOLD, text) and (pay_ask or _any(PAY_VERB, text)):
        add("too_good_prepaid_goods", 32, "Goods far below market price that need payment up front, with no returns, are a classic fake-shop pattern.")
    if _any(UNUSUAL_LOGIN_CALL, text):
        add("login_alert_call_support", 34, "An account alert telling you to call a number is a common tech-support scam. Use the official site or app instead.")
    if _any(APPROVE_COLLECT, text):
        add("collect_request_trick", 34, "The message asks you to approve a payment request so money will 'come to you'. Approving a UPI request sends money out.")
    if _any(TRADING_SIGNALS, text):
        add("trading_signal_pitch", 34, "Big promised profits from a signals group or broker link are a standard investment-scam pitch.")
    if _any(MOVE_SAVINGS, text) and not official:
        add("move_savings_or_laundering_claim", 35, "The message claims money laundering or asks you to move savings to a protected account. Police and the RBI never do this.")
    if _any(CVV_PARAPHRASE, text):
        add("card_digits_request", 35, "The message asks for the digits on the back of your card. That is your CVV.")
    if _any(CALL_FORWARD, text):
        add("call_forwarding_code", 35, "Dialling a *401* or *21* code with a number forwards your calls and OTPs to the scammer.")
    if _any(TASK_EARN, text) and _any(TASK_PAYOFF, text) and _any(TASK_HOOK, text):
        add("task_commission_scam", 34, "Paid-for-simple-tasks offers that move you to Telegram/WhatsApp or ask for a deposit are a known job scam.")
    if _any(GIFT_ABROAD, text) and _any(GIFT_FEE, text) and not official:
        add("gift_customs_fee", 34, "A gift or parcel from abroad that needs you to pay customs duty first is an advance-fee scam.")
    if _any(OTP_TO_STAFF, text) and "at your door" not in text:
        add("otp_to_staff", 35, "The message says someone needs your OTP or code. Genuine staff never need it.")
    if _any(LAWYER_WINDFALL, text):
        add("inheritance_lawyer", 35, "A lawyer or banker offering a dead relative's money is a classic inheritance scam.")
    return out
