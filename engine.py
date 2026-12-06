"""Email Threat Analyzer (SIH26106) - OO engine. Each class = one box on the UML class diagram."""
import html as _html
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from email import message_from_string
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

OFFICIAL = {"paypal": ["paypal.com", "paypalobjects.com"], "sbi": ["sbi.co.in", "onlinesbi.com", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"],
            "hdfc": ["hdfcbank.com", "hdfcbank.net"], "icici": ["icicibank.com"], "axis": ["axisbank.com"],
            "paytm": ["paytm.com"], "phonepe": ["phonepe.com"], "google": ["google.com", "google.co.in", "gmail.com", "googlemail.com", "googleusercontent.com", "gstatic.com"],
            "microsoft": ["microsoft.com", "outlook.com", "live.com", "microsoftonline.com"], "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "media-amazon.com", "amazonpay.in", "amazon.co.in"],
            "netflix": ["netflix.com"], "apple": ["apple.com", "icloud.com"], "irctc": ["irctc.co.in"]}
BRANDS = list(OFFICIAL)


def is_official(domain: str, brand: str) -> bool:
    return any(domain == o or domain.endswith("." + o) for o in OFFICIAL[brand])
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
BAD_EXT = (".exe", ".scr", ".bat", ".js", ".vbs", ".docm", ".xlsm", ".zip", ".apk", ".iso", ".html", ".htm", ".lnk",
           ".msi", ".rar", ".7z", ".hta", ".jar", ".ps1", ".img", ".one", ".cmd", ".wsf")
TLDS = {"com", "in", "org", "net", "edu", "gov", "co", "io", "xyz", "top", "click", "info", "tk", "ru", "icu", "sbi", "uk",
        "app", "online", "site", "live", "shop", "me", "ly", "cc", "vip", "club", "link", "work", "buzz", "ink"}
CHAT_LINKS = {"wa.me", "t.me", "telegram.me", "api.whatsapp.com", "chat.whatsapp.com"}
FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "rediffmail.com", "proton.me"}
BAIT = r"(kyc|verify|verification|update|login|secure|refund|claim|redeem|reward|rewardz|billing|pay|payment|track|redelivery|vip|trade|support|care|loan|bonus|offer|free|account|gov|itr|prize|winner)"
BAD_TLD = (".xyz", ".top", ".click", ".info", ".tk", ".ru", ".icu")
URGENT = ["urgent", "immediately", "within 24 hours", "suspended", "blocked", "last warning", "act now", "verify now",
          "expires today", "expire today", "final notice", "will be closed", "disconnected", "disconnection", "deactivated",
          "terminated", "on hold", "tonight", "within 2 hours", "within 24 hrs", "declined"]
LURE = ["you have won", "you won", "lottery", "jackpot", "claim your prize", "claim your", "inheritance", "unclaimed",
        "lucky draw", "free gift", "you are the winner", "lucky winner", "reward points", "pre-approved", "instant loan",
        "gift parcel", "next of kin", "barrister"]
AUTHORITY = ["income tax", "cbi", "arrest", "legal action", "warrant", "narcotics", "customs duty", "customs charges",
             "held at customs", "seized", "mumbai customs", "customs", "delivery failed", "undelivered", "illegal activity",
             "illegal usage", "money laundering", "trai", "cyber crime", "digital arrest", "fedex", "india post",
             "electricity officer", "security alert", "microsoft security", "customer care"]
PAYMENT = ["transfer funds", "send money", "western union", "wire transfer", "gift card", "pay a fee", "pay the fee",
           "pay pending", "pay customs", "pay a bill", "pay my", "send bitcoin", "pay in bitcoin", "crypto wallet", "usdt",
           "clearance fee", "verification fee", "document verification", "minimum deposit", "deposit usdt", "pay now"]
PRESSURE = ["click here", "click the link", "click below", "call now", "reply with", "limited time", "hurry", "do not tell",
            "keep this confidential", "immediate action", "respond within", "act fast", "don't tell anyone", "press 1",
            "share the code", "share the 6-digit", "approve the request", "download the app", "install the app",
            "new number", "save this number", "call immediately", "share the otp", "share otp", "send the otp", "tell us the otp", "forward it to me", "forward the code", "sent my otp", "sent you an otp", "sent to your number"]
INVEST = ["work from home", "earn per day", "guaranteed returns", "double your", "investment opportunity", "part-time job",
          "daily income", "easy money", "no experience", "risk free", "high returns", "monthly profit", "trading bot",
          "guarantees", "liking youtube", "rate hotels", "like videos", "task", "3x your money"]
GREETING = ["dear customer", "dear user", "dear account holder", "dear beneficiary", "dear sir/madam", "dear valued", "dear winner"]
SENSITIVE = ["password", "otp", "upi pin", "pin", "cvv", "6-digit code", "verification code", "one time password", "card number", "net banking", "kyc", "aadhaar",
             "pan card", "bank details", "login credentials", "verify your account", "account number",
             "ifsc", "upi pin", "verify your identity", "confirm your details", "update your details", "update kyc", "update your kyc"]


def domain_of(addr_or_url: str) -> str:
    s = addr_or_url.strip().lower()
    if s.startswith("mailto:"):
        s = s[7:].split("?")[0]
    host = urlparse(s).hostname if "://" in s else ("" if s.startswith("/") else s.rsplit("@", 1)[-1])
    return (host or "").strip(">.").removeprefix("www.")


def root(domain: str) -> str:
    p = domain.split(".")
    n = 3 if len(p) >= 3 and p[-2] in ("co", "com", "org", "gov", "ac", "net", "bank") and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])


def _dec(v) -> str:
    try:
        return str(make_header(decode_header(str(v))))
    except Exception:
        return str(v)


def _safe_decode(b: bytes, charset) -> str:
    try:
        return b.decode(charset or "utf-8", "replace")
    except LookupError:
        return b.decode("utf-8", "replace")


@dataclass
class Link:
    text: str
    href: str

    @property
    def domain(self) -> str:
        return domain_of(self.href)


@dataclass
class Email:
    sender: str = ""
    display_name: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)

    @property
    def sender_domain(self):
        return domain_of(self.sender)

    @classmethod
    def parse(cls, raw: str) -> "Email":
        msg = message_from_string(raw)
        if not {"from", "subject", "reply-to", "mime-version", "content-type", "to"} & {k.lower() for k in msg.keys()}:
            msg = message_from_string("\n" + raw)  # no real headers: whole paste is the body
        name, addr = parseaddr(_dec(msg.get("From", "")))
        body, files = "", []
        for part in msg.walk():
            if part.get_filename():
                files.append(part.get_filename())
            elif part.get_content_type() in ("text/plain", "text/html"):
                raw_bytes = part.get_payload(decode=True) or b""
                body += _safe_decode(raw_bytes, part.get_content_charset()) + "\n"
        e = cls(addr, name, parseaddr(msg.get("Reply-To", ""))[1], _dec(msg.get("Subject", "")), body)
        e.attachments = files + re.findall(r"^Attachment:\s*(\S+)", raw, re.M | re.I)
        p = _LinkParser()
        p.feed(body)
        e.links = p.links
        e.links = [Link(l.text, _html.unescape(l.href)) for l in e.links]
        seen = {l.href for l in e.links}
        e.links += [Link(u, u) for u in (x.rstrip(".,;:!?") for x in re.findall(r"https?://[^\s<>\"')]+", _html.unescape(body))) if u not in seen]
        for d in re.findall(r"(?<![@\w./-])((?:[a-z0-9-]+\.)+(?:" + "|".join(sorted(TLDS)) + r")(?:/[^\s<>\"')]*)?)(?![\w@-])", _html.unescape(body), re.I):
            href = "https://" + d.rstrip(".,;:!?").lower()
            if not any(domain_of(href) == l.domain for l in e.links):
                e.links.append(Link(href, href))
        return e


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href", ""), ""

    def handle_data(self, data):
        if self._href is not None:
            self._text += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(Link(self._text.strip(), self._href))
            self._href = None


@dataclass
class Finding:
    rule: str
    severity: str
    weight: int
    evidence: str


class ThreatRule(ABC):
    """Strategy: each subclass is one detection technique."""
    name = "rule"

    @abstractmethod
    def check(self, email: Email) -> list: ...


class SenderMismatchRule(ThreatRule):
    name = "Sender mismatch"

    def check(self, e):
        out = []
        if e.reply_to and root(domain_of(e.reply_to)) != root(e.sender_domain):
            out.append(Finding(self.name, "High", 25, f"Reply-To {e.reply_to} differs from sender {e.sender}"))
        local = e.sender.split("@")[0].lower()
        if e.sender_domain in FREE_MAIL and any(b in local for b in BRANDS + ["infosys", "tcs", "wipro", "careers"]):
            out.append(Finding(self.name, "High", 20, f"Company name in a free email address: {e.sender}"))
        for b in BRANDS:
            if re.search(r"\b" + b + r"\b", e.display_name.lower()) and not is_official(e.sender_domain, b):
                out.append(Finding(self.name, "High", 25, f"Name '{e.display_name}' claims {b} but domain is {e.sender_domain}"))
                break
        return out


def _same_site(a: str, b: str) -> bool:
    return root(a) == root(b) or any(is_official(a, k) and is_official(b, k) for k in OFFICIAL)


class LinkMismatchRule(ThreatRule):
    name = "Deceptive link"

    def check(self, e):
        out = []
        for l in e.links:
            t = l.text.strip().lower()
            m = len(t) < 200 and re.fullmatch(r"(https?://)?(www\.)?([a-z0-9-]+\.)+([a-z]{2,})(/\S*)?", t)
            if m and l.domain and m.group(4) in TLDS and not _same_site(domain_of(t), l.domain):
                out.append(Finding(self.name, "High", 30, f"Link shows '{l.text}' but goes to {l.domain}"))
        return out


class SuspiciousUrlRule(ThreatRule):
    name = "Suspicious URL"

    def check(self, e):
        out, http = [], False
        for l in e.links:
            d = l.domain
            if re.fullmatch(r"\d+(\.\d+){3}", d):
                out.append(Finding(self.name, "High", 25, f"IP address link: {l.href}"))
            elif d in SHORTENERS:
                out.append(Finding(self.name, "Medium", 15, f"URL shortener hides destination: {d}"))
            elif d.endswith(BAD_TLD):
                out.append(Finding(self.name, "Medium", 15, f"Risky domain ending: {d}"))
            if d in CHAT_LINKS:
                out.append(Finding(self.name, "Medium", 15, f"Chat-app link used to move the conversation: {d}"))
            lab = d.split(".")[-2] if "." in d else d
            if "-" in lab and re.search(BAIT, lab) and not any(is_official(d, b) for b in BRANDS):
                out.append(Finding(self.name, "High", 20, f"Hyphenated look-alike style domain: {d}"))
            if "xn--" in d:
                out.append(Finding(self.name, "Medium", 20, f"Punycode (disguised characters) domain: {d}"))
            if l.href.lower().startswith("http://") and not http:
                http = True
                out.append(Finding(self.name, "Low", 5, f"Unencrypted (http) link: {l.href}"))
        return out


class LookalikeDomainRule(ThreatRule):
    name = "Lookalike domain"

    def check(self, e):
        out = []
        for d in sorted({e.sender_domain, *[l.domain for l in e.links]} - {""}):
            plain = d.replace("0", "o").replace("1", "l").replace("3", "e")
            for b in BRANDS:
                if b in plain and not is_official(d, b):
                    out.append(Finding(self.name, "High", 30, f"{d} imitates '{b}'"))
                    break
        return out


class KeywordRule(ThreatRule):
    def __init__(self, name, words, weight, severity, once=False, cap=30):
        self.name, self.words, self.weight, self.severity, self.once, self.cap = name, words, weight, severity, once, cap
        self.skip_negated = True  # "never share your OTP" is a warning, not a request

    def check(self, e):
        text = (e.subject + " " + e.body).lower()
        if self.skip_negated:  # "never share your OTP" is a warning, not a request
            text = " ".join(x for x in re.split(r"[.!?\n]", text) if not re.search(
                r"\b(never|do not|don't|dont|should not|will not|won't)\s+(?:\w+\s+){0,1}(share|disclose|give|reveal|provide|tell|click|send|enter)\b|\bnever\s+ask", x))
        hits = [w for w in self.words if re.search(r"\b" + re.escape(w) + r"\b", text)]
        return [Finding(self.name, self.severity, self.weight if self.once else min(self.weight * len(hits), self.cap), "Found: " + ", ".join(hits))] if hits else []


class PatternRule(ThreatRule):
    def __init__(self, name, regex, weight, severity, flags=re.I):
        self.name, self.rx, self.weight, self.severity = name, re.compile(regex, flags), weight, severity

    def check(self, e):
        m = self.rx.search(e.subject + "\n" + e.body)
        return [Finding(self.name, self.severity, self.weight, "Found: " + m.group(0).strip()[:70])] if m else []


class DeceptiveSubjectRule(ThreatRule):
    """'Congratulations, you were selected' subject on what is really a promotion."""
    name = "Deceptive subject line"
    BAIT = re.compile(r"\bcongratulations\b|\b(?:you(?:'ve| have| are)(?: been)? selected|you(?:'ve| have)? won)\b", re.I)
    PROMO = re.compile(r"\b(webinar|workshop|free|register|registration form|enrol+|join our|course|bootcamp|limited seats|"
                       r"referral|discount|sign up|subscribe|early bird|masterclass)\b", re.I)
    GENUINE = re.compile(r"\b(offer letter|interview|joining date|date of joining|appointment|application (?:no|number|id)|"
                         r"hr team|compensation|ctc|stipend)\b", re.I)

    def check(self, e):
        subject = e.subject or next((l for l in e.body.splitlines() if l.strip()), "")
        if not self.BAIT.search(subject) or self.GENUINE.search(e.body):
            return []
        promo = {m.lower() for m in self.PROMO.findall(e.body)}
        if len(promo) < 2:
            return []
        return [Finding(self.name, "Medium", 20, f"Subject promises a selection/prize but the body is a promotion ({', '.join(sorted(promo)[:4])})")]


class InformalStyleRule(ThreatRule):
    """Formal letters use developed paragraphs; scams/promos use many one-line paragraphs, emoji and hype."""
    name = "Informal, non-official writing style"
    EMOJI = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF]")

    def check(self, e):
        paras = [p.strip() for p in re.split(r"\n\s*\n", re.sub(r"https?://\S+", "", e.body)) if p.strip()]
        if len(paras) < 7:  # short messages (SMS-length) say nothing about style
            return []
        one_liners = sum(1 for p in paras if "\n" not in p and len(p.split()) <= 18)
        reasons = []
        if one_liners / len(paras) >= 0.7:
            reasons.append(f"{one_liners} of {len(paras)} paragraphs are a single short line")
        if len(self.EMOJI.findall(e.body)) >= 2:
            reasons.append("emoji in the body")
        if e.body.count("!") >= 4:
            reasons.append(f"{e.body.count('!')} exclamation marks")
        return [Finding(self.name, "Low", 8, "; ".join(reasons))] if len(reasons) >= 1 and one_liners / len(paras) >= 0.7 else []


class AttachmentRule(ThreatRule):
    name = "Risky attachment"

    def check(self, e):
        return [Finding(self.name, "High", 25, f"Dangerous file type: {a}") for a in e.attachments if a.lower().endswith(BAD_EXT)]


@dataclass
class ThreatReport:
    score: int
    verdict: str
    findings: list

    def to_dict(self):
        return {"score": self.score, "verdict": self.verdict, "findings": [vars(f) for f in self.findings]}


class ThreatAnalyzer:
    def __init__(self, rules=None):
        self.rules = rules or [
            SenderMismatchRule(), LinkMismatchRule(), SuspiciousUrlRule(), LookalikeDomainRule(),
            KeywordRule("Urgency language", URGENT, 10, "Medium"),
            KeywordRule("Sensitive info request", SENSITIVE, 10, "High", cap=20),
            AttachmentRule(),
            DeceptiveSubjectRule(),
            InformalStyleRule(),
            KeywordRule("Prize or money lure", LURE, 20, "High", once=True),
            KeywordRule("Authority or delivery impersonation", AUTHORITY, 15, "High", once=True),
            KeywordRule("Payment demand", PAYMENT, 15, "High", once=True),
            KeywordRule("Pressure to respond", PRESSURE, 8, "Medium", once=True),
            KeywordRule("Job or investment scam", INVEST, 15, "High", once=True),
            KeywordRule("Generic greeting", GREETING, 6, "Low", once=True),
            PatternRule("Contact via phone or chat app", r"(whatsapp|telegram)\W[^.\n]{0,40}\+?\d[\d\s-]{8,13}\d|(call|contact|sms|text|dial|reach)\W[^.\n]{0,60}((\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}|(\+1[\s-]?|1-)8\d\d[\s-]\d{3}[\s-]\d{4})", 20, "High"),
            PatternRule("Get-rich claim", r"earn[^.\n]{0,40}(per|a|each|every)\s(day|week|hour)|\b\d+%\s*(monthly|weekly|daily)\s*(profit|returns?)|\bdaily\b[^.\n]{0,20}\bearn", 20, "High"),
            PatternRule("Fee demand", r"\b(registration|processing|clearance|verification|customs|document)\s(fees?|charges?)\b(?:(?!paid|received|confirmed)[^.\n]){0,25}(rs\.?|inr|\u20b9|\$)\s?\d", 20, "High"),
            PatternRule("App download request", r"\b(download|install)\b[^.\n]{0,30}\b(app|apk)\b|\.apk\b", 20, "High"),
            PatternRule("Receive-money trick", r"\b(approve|accept|confirm)\b[^.\n]{0,30}(request|collect)[^.\n]{0,30}\breceive", 25, "High"),
            PatternRule("Advance-fee story", r"\b(next of kin|late mr|beneficiary of|share the fund|unclaimed fund)\b", 25, "High"),
            PatternRule("Large money amount", r"(rs\.?|inr|\u20b9|\$|usd)\s?\d{1,3}(,\d{2,3}){2,}|\b\d+(\.\d+)?\s?(lakh|crore|million|billion)\b", 4, "Low"),
            PatternRule("Shouting / excessive punctuation", r"!{3,}|\b[A-Z]{4,}(\s+[A-Z]{4,}){3,}", 6, "Low", 0),
        ]
        self.history = []  # in-memory scan history

    def analyze(self, raw: str) -> ThreatReport:
        email = Email.parse(raw)
        findings = [f for r in self.rules for f in r.check(email)]
        weight_by_rule = {}
        for f in findings:
            if f.severity != "Low":
                weight_by_rule[f.rule] = weight_by_rule.get(f.rule, 0) + f.weight
        kinds = {r for r, w in weight_by_rule.items() if w >= 8} if any(w >= 15 for w in weight_by_rule.values()) else set()
        # combination bonus needs at least one strong signal, so a few weak words in a real email don't stack up
        if len(kinds) >= 2:  # independent red flags together are much stronger than any one alone
            findings.append(Finding("Multiple red flags", "High", min(15 * (len(kinds) - 1), 40), f"{len(kinds)} different warning signs found together"))
        score = min(100, sum(f.weight for f in findings))
        technical = {"Sender mismatch", "Deceptive link", "Suspicious URL", "Lookalike domain", "Risky attachment"}
        if any(is_official(email.sender_domain, b) for b in BRANDS) and not technical & kinds:
            score = min(score, 20)  # shortcut: cannot verify SPF/DKIM, so a spoofed From can still slip through; upgrade with header auth checks
        verdict = "Dangerous" if score >= 45 else "Suspicious" if score >= 25 else "Safe"
        report = ThreatReport(score, verdict, findings)
        self.history.append({"subject": email.subject or "(no subject)", "score": score, "verdict": verdict})
        return report
