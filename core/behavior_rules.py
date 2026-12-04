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
_GIVE = (r"(?:tell|say|forward|read(?:\s+out)?|share|sharing|send|give|provide|providing|enter|entering|submit|submitting|confirm|"
         r"reply(?:ing)?(?:\s+to\s+this\s+(?:message|email|sms|mail))?\s+with|e-?mail|upload|"
         r"bhej(?:o|\s+do|ein|iye)?|batao|bata\s+do|batayein|bataiye|dedo|de\s+do|dijiye|dein|daal(?:ein|o|iye)|dalein|bataen|share\s+kar(?:o|ein|iye)|bharein|bhariye)")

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
    r"\b" + _SECRET_OBJ + r"\b.{0,40}\b(?:bhej\w*|batao|bata\s+do|batayein|bataiye|bataen|dedo|dijiye|daal\w*|dalein|share\s+kar\w*|enter\s+kar\w*|dalo|bata\s+de\w*|bata\s+dena)", re.I)
SECRET_VIA_CHANNEL = re.compile(
    r"\b(?:sending|share|sharing|send)\b.{0,40}\b(?:password|otp|pin|cvv|uan)\b.{0,40}\b(?:whatsapp|sms|message|email|mail|call)\b", re.I)
SIGNIN_WITH_SECRET = re.compile(
    r"\b(?:sign\s*in|log\s*in|login)\s+(?:with|using)\s+your\s+(?:\w+\s+)?(?:password|credentials)\b", re.I)
CARD_PHOTO = re.compile(r"\bphoto\s+of\s+your\s+(?:debit|credit|atm)\s+card\b", re.I)

REMOTE_ACCESS = re.compile(
    r"\b(?:control|access)\s+your\s+(?:phone|device|computer|mobile)\b|"
    r"\b(?:allow|give|grant)\s+(?:me\s+)?(?:remote\s+)?(?:access|control)\b.{0,40}\b(?:computer|phone|device|pc|laptop|anydesk|teamviewer|remote)\b|"
    r"\bremote\s+access\b.{0,40}\b(?:anydesk|teamviewer|quick\s*support)\b|\b(?:anydesk|teamviewer|quick\s*support)\b.{0,60}\b(?:allow|give|tell|share|read|id|code|number)\b|"
    r"\b(?:install|download)\b.{0,40}\b(?:support|security|helper|verification|cancel\w*|refund|protection)\s+(?:app|tool|software|application|apk)\b|"
    r"\b(?:install\w*|download\w*|open|start|enable|turn\s+on|on\s+karo)\b.{0,60}\b(?:anydesk|teamviewer|quick\s*support|"
    r"screen[- ]?shar\w*|remote\s+(?:support|access|desktop)|\.apk|apk\b|rustdesk|airdroid)", re.I)
SCREEN_SHARE_ASK = re.compile(
    r"\b(?:share|show)\s+(?:your\s+)?screen\b|\bscreen[- ]?shar(?:e|ing)\s+(?:on|karo|app)\b|\bscreen\s+sharing\s+on\b", re.I)
DISABLE_PROTECT = re.compile(r"\bdisable\s+(?:play\s+protect|antivirus|security)\b", re.I)

FEE_VERB = r"(?:pay|(?:after|upon|on|before|against|with|requires?)\s+payment\s+of|deposit|transfer|send|bhej(?:o|\s+do|ein|iye)?|settle|clear|jama\s+kar(?:ein|o))"
FEE_NOUN = (r"(?:token(?:\s+amount)?|advance|booking(?:\s+amount)?|stamp\s+duty|storage|handling|packers?|transport|licen[cs]e|membership|subscription|activation|security\s+deposit|deposit|charges?|tax(?:\s+amount)?|duty|gst|kit|insurance|"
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
    r"customs\s+officer|digital\s+arrest|arrest(?:ed)?|warrant|cyber\s+police|(?:delhi|mumbai|noida|ghaziabad|traffic)\s+police|(?:parcel|package|courier)\b.{0,60}\b(?:drugs|passports?|contraband|illegal\s+items?))\b", re.I)
SAFE_ACCOUNT = re.compile(
    r"\b(?:safe|secure|rbi|escrow|verification)\s+account\b.{0,80}\b(?:transfer|move|send|deposit)\b"
    r"|\b(?:transfer|move|send|deposit)\b.{0,80}\b(?:safe|secure|rbi)\s+account\b", re.I)
VIDEO_HOLD = re.compile(r"\b(?:stay|remain)\s+on\s+(?:the\s+)?(?:video\s+)?(?:call|line)\b", re.I)
SECRECY = re.compile(
    r"\b(?:do\s*n[o']?t|don'?t|dont|never)\s+(?:tell|call|inform|discuss|contact|talk|mention|disclose|let)\b.{0,40}"
    r"|\bstrictly\s+confidential\b|\b(?:confidential|secret)\s+until\b"
    r"|\bkeep\s+(?:this|it)\s+(?:between\s+us|secret|confidential|quiet)\b|\bcall\s+mat\s+karna\b|\bkisi\s+ko\s+mat\b", re.I)

GIFT_CARD = re.compile(r"\b(?:gift\s+cards?|google\s+play\s+(?:cards?|codes?)|itunes\s+cards?|steam\s+cards?)\b", re.I)
GIFT_CARD_ACTION = re.compile(r"\b(?:buy|purchase|send|share|pick\s+up|get|grab|need|want|order)\b.{0,60}\b(?:gift\s+cards?|play\s+cards?|(?:gift|play|recharge|voucher)\s+codes?)\b", re.I)
WIRE_SECRECY = re.compile(r"\b(?:process|make|send|initiate|need|require|want|release|arrange)\b.{0,30}\b(?:wire|transfer|payment)\b.{0,100}\b(?:confidential|secret|do\s+not\s+discuss)\b", re.I)

LOTTERY = re.compile(r"\b(?:lucky\s+(?:winner|draw)|lottery|kbc|lucky\s+draw|you\s+(?:have\s+)?won)\b", re.I)
LOTTERY_ASK = re.compile(r"\b(?:pay|deposit|contact|whatsapp|send|claim)\b", re.I)

EARN_TASK = re.compile(
    r"\bearn\b.{0,15}" + _AMT + r"(?:\s*(?:-|to)\s*[\d,]+)?.{0,25}\b(?:per\s+day|per\s+hour|an\s+hour|daily|a\s+day|weekly)\b"
    r"|\b(?:withdraw\w*|commission|earnings?)\b.{0,80}\b(?:must\s+)?(?:first\s+)?(?:recharge|deposit|pay|upgrade)\b.{0,30}" + _AMT +
    r"|\bprepaid\s+task\b|\bearn\b.{0,25}\b(?:for|per)\s+(?:each|every)\s+(?:task|video|like|review)\b"
    r"|\b(?:deposit|recharge|pay)\b.{0,40}\bunlock\b.{0,40}\b(?:tasks?|higher|level)\b|\b(?:upgrade|unlock)\s+(?:your\s+)?(?:account|level|tasks?)\b.{0,60}\b(?:deposit|recharge|pay)"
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
    r"|\b(?:share|send|leak|post)\b.{0,40}\b(?:with\s+all\s+your\s+contacts|to\s+your\s+contacts|on\s+social\s+media)\b"
    r"|\b(?:call|message|inform|contact|text)\s+(?:all\s+)?your\s+(?:contacts|family|relatives|colleagues|friends)\b.{0,80}\b(?:pay|today|unless|if\s+you\s+don)"
    r"|\bwe\s+have\s+your\s+contact\s+list\b", re.I)

SIM_BLOCK = re.compile(
    r"\b(?:sim|number|connection|mobile\s+number|electricity|power|gas|broadband|wallet|account|card)\b.{0,70}"
    r"\b(?:will\s+be|is\s+being|ho\s+jayega|kat\s+jayega|band\s+ho|block\w*|deactivat\w+|disconnect\w*|suspend\w*|freeze|frozen|removed)\b", re.I)
HINGLISH_THREAT = re.compile(
    r"\b(?:warna|varna|nahi\s+to|nahin\s+to)\b.{0,50}\b(?:band|block|freeze|kat|access|account|arrest|fine|penalty|jurmana|jail)\b"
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

_TLDS = (r"com|in|net|org|co|xyz|top|cc|icu|club|work|link|buzz|click|live|site|online|info|cfd|sbs|shop|vip|rest|"
         r"app|me|io|biz|store|tech|fun|pro|cyou|ink|today|help|support|apk|pw|tk|ml|ga|cf|gq")
SIGNIN_URL_THREAT = re.compile(
    r"\b(?:sign\s*in|log\s*in|login|verify|update|restore|renew|appeal|submit|confirm)\b.{0,40}(?:https?://\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:" + _TLDS + r")\b)", re.I)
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
    r"\b(?:update|verify|sign\s*in|log\s*in|login|pay|appeal|billing|download|claim|restore|confirm|complete|renew|track|re-?delivery|offer|"
    r"redeem|submit|reactivate|unlock|click|open|visit|apply|redelivery|reschedule|register|install|link)\b", re.I)
URL_ANY = re.compile(r"https?://[^\s]+", re.I)

# Bare domains such as "fastag-kyc-update.top/verify" count as links too.
LINK_ANY = re.compile(
    r"(?:https?://|www\.)[^\s<>\"')]+|(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:" + _TLDS + r")\b(?:/[^\s<>\"')]*)?", re.I)
HYPHEN_PHISH = re.compile(
    r"(?:^|[-.])(?:update|verify|verification|login|secure|security|support|kyc|refund|claim|reward\w*|redeem|appeal|reactivate|unlock|"
    r"payment|billing|recovery|helpdesk|renewal|renew|restore|mailbox|storage|customs|redeliver\w*|fine|challan|echallan|subsidy|netbanking|copyright|winner|gift|survey|voucher)(?=[-.])", re.I)
GENERIC_OFFICIAL = re.compile(r"\.(?:gov\.in|nic\.in|ac\.in|edu\.in|edu|gov)(?:[/:?\s]|$)", re.I)
BRAND_TOKENS = re.compile(
    r"(?:^|[-.])(?:sbi|hdfc|icici|axis|paytm|phonepe|google|gpay|netflix|amazon|flipkart|jio|airtel|indiapost|insta(?:gram)?|"
    r"facebook|microsoft|apple|echallan|kyc|epfo|incometax|income-?tax|fastag|parivahan|uidai|aadhaar|pan-|usps|dhl|fedex|bluedart|"
    r"paypal|paypa1|coinbase|binance|whatsapp|telegram|bharatgas|indane|hpcl|lic|gst|rbi|bank|barclays|bob\b|pnb|canara|kotak)", re.I)
OFFICIAL_BARE = re.compile(
    r"^(?:[a-z0-9-]+\.)*(?:sbi\.co\.in|hdfcbank\.com|icicibank\.com|axisbank\.com|paytm\.com|phonepe\.com|google\.com|"
    r"netflix\.com|amazon\.in|amazon\.com|flipkart\.com|jio\.com|airtel\.in|instagram\.com|facebook\.com|"
    r"microsoft\.com|apple\.com|incometax\.gov\.in|rbi\.org\.in|licindia\.in|bsnl\.co\.in|kotak\.com|"
    r"bajajfinserv\.in|paypal\.com|whatsapp\.com|telegram\.org|usps\.com|dhl\.com|fedex\.com|bluedart\.com|delhivery\.com|"
    r"coinbase\.com|binance\.com)$", re.I)
CHEAP_TLD = re.compile(r"\.(?:xyz|top|cc|icu|club|work|link|buzz|click|live|site|online|info|cfd|sbs|shop|vip|rest|cyou|ink|fun|apk|pw|tk|ml|ga|cf|gq)$", re.I)


def _host(link: str) -> str:
    link = re.sub(r"^(?:https?://)", "", link, flags=re.I)
    return re.split(r"[/:?#\s]", link, 1)[0].lower().removeprefix("www.")


def _links(text: str) -> List[str]:
    return [m.group(0).rstrip(".,!?;:") for m in LINK_ANY.finditer(text)]


def _suspicious_link(link: str):
    """Return (brandish, cheap_tld) for a non-official link, or None for an official one."""
    host = _host(link)
    if not host or OFFICIAL_BARE.match(host) or GENERIC_OFFICIAL.search(host + " "):
        return None
    brandish = bool(BRAND_TOKENS.search(host)) or bool(HYPHEN_PHISH.search(host))
    return brandish, bool(CHEAP_TLD.search(host))


# Short, benign hand-overs: a one-time code the sender already shows (ride/delivery OTPs) and
# ordinary device or group passwords. These are not requests for a secret.
BENIGN_CONTEXT = re.compile(
    r"\b(?:otp|code|pin)\s*(?:is\s*)?\d{3,8}\s+(?:batayein|batao|bataiye|bataen|share\s+kar\w*|dein|dijiye)\b"
    r"|\b(?:share|sharing|give|giving|tell|say)\s+(?:the\s+)?(?:your\s+)?(?:\d[- ]digit\s+)?(?:ride\s+|delivery\s+)?(?:otp|code|pin)\s*(?:is\s*)?\d{3,8}\b"
    r"|\b(?:share|give|tell|say|batayein|batao)\b.{0,30}\b(?:otp|code)\b.{0,25}\bwith\s+(?:your\s+|the\s+)?(?:delivery|captain|driver|rider|technician|agent|partner)\b.{0,30}"
    r"|\b(?:wi-?fi|router|hotspot)\s+password\b|\bpassword\s+(?:of|for)\s+(?:the\s+)?(?:wi-?fi|lab|router|hotspot|group|class|whatsapp|projector)\b"
    r"|\b(?:log\s*in|login|sign\s+in)\s+(?:with|using)\s+your\s+(?:office|company|work|college|school|student|employee)\s+(?:credentials|password|id)\b"
    r"|\b(?:otp|code)\s+(?:from|of)\s+the\s+(?:delivery|courier|driver|cab)\b"
    r"|\b(?:bank\s+transfer\s+|bank\s+|account\s+)?details\s+(?:mentioned|given|provided|listed|shown)\s+(?:on|in)\s+(?:it|the\s+(?:invoice|email|mail|bill|letter))\b"
    r"|\b(?:listed|mentioned|given|published|available)\s+(?:on|at|in)\s+the\s+official\s+[\w ]{0,25}(?:website|site|portal|app)\b"
    r"|\btell\s+(?:him|her|them)\s+the\s+(?:otp|code)\s+when\s+(?:he|she|they)\s+ask\w*"
    r"|\b(?:share|send|give)\b.{0,40}\bpassword\b.{0,50}\b(?:password\s+manager|vault|1password|bitwarden)\b"
    r"|\b(?:password\s+manager|1password|bitwarden)\b"
    r"|\bpay\b.{0,30}\bto\s+the\s+(?:delivery\s+(?:person|boy|executive|partner)|plumber|electrician|driver)\b.{0,30}\bonly\s+after\s+(?:receiving|delivery|the\s+work)"
    r"|\bpay\s+(?:in\s+)?cash\s+on\s+delivery\b.{0,40}\bto\s+the\s+delivery\s+(?:person|boy|executive|partner)\b(?:\s+only\s+against\s+(?:a\s+)?receipt)?"
    r"|\b(?:whatsapp\s+)?group\s+(?:link\s+)?password\b|\bpassword\s+for\s+the\s+(?:class\s+)?(?:whatsapp\s+)?group\b", re.I)


def neutralize_benign(text: str) -> str:
    return BENIGN_CONTEXT.sub(" ", text)


DONT_REPLY = re.compile(r"\b(?:do\s*n[o']?t|don'?t)\s+(?:reply|respond|forward)\b.{0,40}\b(?:old|previous|earlier|email)|\bcall\s+me\s+only\b", re.I)
CODE_BACK = re.compile(
    r"\b(?:accidentally|by\s+mistake|galti\s+se|mistakenly|wrongly)\b.{0,80}\b(?:code|otp)\b.{0,80}\b(?:send|forward|share|return|read)\b.{0,15}\b(?:back|it|again|me)\b"
    r"|\b(?:code|otp)\b.{0,40}\b(?:by\s+mistake|accidentally)\b.{0,60}\b(?:send|forward|share)\b", re.I)
JOB_FEE = re.compile(
    r"\b(?:deposit|fee)\s+(?:of\s+)?(?:rs\.?\s*)?[\d,]{3,}\b.{0,40}\b(?:activate|unlock|start|confirm|verify|reviewer|account|slot)\b"
    r"|\b(?:deposit|fee)\b.{0,15}" + _AMT + r".{0,40}\b(?:activate|unlock|start|confirm|verify|reviewer|account|slot)\b"
    r"|\b(?:initial|activation)\s+(?:deposit|fee)\b"
    r"|\b(?:registration|joining|training|security|processing|onboarding|refundable)\b.{0,30}\b(?:fee|deposit|charges?|kit)\b.{0,30}" + _AMT +
    r"|" + _AMT + r".{0,30}\b(?:registration|joining|training|onboarding|id\s+card|work\s+kit|kit|security)\b.{0,20}\b(?:fee|deposit|charges?|amount)?\b", re.I)
JOB_CONTEXT = re.compile(r"\b(?:job|hiring|hr\b|selected|shortlisted|work\s+from\s+home|part[- ]time|tasks?|offer\s+letter|joining\s+letter|delivery\s+partner|recruit\w*)\b", re.I)
BANK_CHANGE_PAY = re.compile(
    r"\b(?:bank(?:ing)?\s+(?:account|details)|account\s+details)\b.{0,40}\b(?:(?:has|have)\s+(?:been\s+)?(?:changed|updated)|updated|changed|new)\b.{0,100}\b(?:pay|use|transfer|send|payment|beneficiary|attached)\b"
    r"|\b(?:bank\s+account|account\s+details|bank\s+details)\b.{0,40}\b(?:has\s+changed|have\s+changed|changed|new)\b.{0,100}\b(?:pay|transfer|send|payment|attached)\b"
    r"|\b(?:pay|transfer|send|use)\b.{0,50}\bnew\s+(?:bank\s+)?(?:account|iban)\b|\bbank\s+(?:has|have)\s+changed\b", re.I)


def _any(pattern: re.Pattern, text: str) -> bool:
    return pattern.search(text) is not None


_AWARE_SENTENCE = re.compile(
    r"^(?:.*\b(?:scammers?|fraudsters?|awareness|beware|be\s+careful|be\s+cautious|warning)\b.*"
    r"|\s*(?:please\s+)?(?:do\s*n[o']?t|don'?t|never|avoid|decline)\b.*"
    r"|^\s*(?:always|make\s+sure|ensure|remember\s+to|check)\b.*|.*\b(?:will|would)\s+never\s+ask\b.*|.*\bdo\s+not\s+share\b.*"
    r"|.*\b(?:does|do)\s+not\s+guarantee\b.*|.*\bsubject\s+to\s+market\s+risks?\b.*"
    r"|.*\b(?:learn\s+how\s+to|how\s+to\s+(?:spot|identify|recogni[sz]e)|tips?\s+to\s+(?:spot|avoid))\b.*"
    r"|(?!.*\b(?:not|no|isn'?t)\s+(?:a\s+)?scam)(?=.*\b(?:scams?|fraudsters?|phishing)\b)(?!.*\b(?:pay|send|transfer)\b.{0,30}" + _AMT + r").*"
    r"|.*\b(?:is|are)\s+(?:a\s+)?scams?\b.*|^\s*(?:security\s+)?tip\b.*|.*\b(?:pretending\s+to\s+be|impersonat\w+|fraudulent)\b.*|.*\bif\s+(?:someone|anyone|a\s+caller|a\s+stranger)\s+asks\b.*)$", re.I)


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

    secret = (_any(SENSITIVE_REQUEST, text) or _any(SENSITIVE_REQUEST_REV, text) or _any(CARD_PHOTO, text)
              or _any(SECRET_VIA_CHANNEL, text))
    if secret:
        add("sensitive_data_request", 35,
            "The message asks you to hand over a code, PIN, password, card or identity detail.")
    if _any(SIGNIN_WITH_SECRET, text):
        add("credential_signin_request", 35, "The message asks you to sign in with your password or credentials through a message.")
    if _any(ILLEGAL_ACTIVITY, text):
        add("authority_impersonation_telecom", 35, "The message claims illegal activity on your number or account and threatens a cut-off. Regulators do not do this by message.")
    if _any(SIGNIN_URL_THREAT, text) and _any(THREAT_WORD, text):
        for _u in _links(text):
            _v = _suspicious_link(_u)
            if _v is not None and (_v[0] or _v[1]):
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
                                or "send money" in text or "paise" in text or "send" in text or "wire" in text
                                or "payment" in text or "transfer" in text or "beneficiary" in text):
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
    for url in _links(text):
        verdict = _suspicious_link(url)
        if verdict is None:
            continue
        brand, tld = verdict
        if (brand or tld) and _any(LINK_ACTION, text):
            add("lookalike_or_cheap_domain_link", 30 if brand and tld else 25,
                "The link uses a look-alike or low-cost domain and asks you to act on it.")
            break

    # Accidental-code trick: "I sent you a code by mistake, send it back".
    if _any(CODE_BACK, text):
        add("code_back_trick", 35, "The message asks you to send back a verification code 'sent by mistake'. That code lets the sender take over an account.")
    # Pay-to-work: a fee, deposit or kit price for a job or tasks.
    if _any(JOB_FEE, text) and _any(JOB_CONTEXT, text):
        add("job_fee_demand", 32, "The message asks for a registration fee or deposit for a job or tasks. Real employers do not charge to hire you.")
    # Invoice/bank change pushed with secrecy.
    if _any(BANK_CHANGE_PAY, text) and (_any(SECRECY, full_text) or _any(DONT_REPLY, full_text)):
        add("payment_redirect_secrecy", 35, "The message redirects a payment to new account details and asks you not to discuss it. This is a common business-email fraud.")
    return out
