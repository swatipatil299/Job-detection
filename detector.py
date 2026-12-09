"""
Core detection engine for the Fake Job and Internship Detector.

Pure Python standard library - no external packages required.
The engine combines:
  1. Pattern rules (fees, free-email senders, messaging-app-only contact,
     urgency, selection without interview, document / OTP demands, and more)
  2. Entity extraction (emails, URLs, phone numbers, salary figures)
  3. Positive signals (a real selection process, an official company domain,
     a company registration number, a realistic stipend, a no-fee statement)

Every finding carries the exact line from the message that triggered it,
so the result can always be explained to the user.
"""

import re

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "hotmail.com", "outlook.com",
    "rediffmail.com", "protonmail.com", "gmx.com", "aol.com",
}

SHORTENERS = {"bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "t.co", "shorturl.at"}

# Each rule: (id, title, weight, [regex patterns], explanation)
RED_RULES = [
    ("fee_demand", "Asks for money before joining", 30,
     [r"registration fee", r"training fee", r"security deposit", r"refundable deposit",
      r"pay\s*(rs\.?|inr|₹)?\s*\d+.*(fee|deposit|charge)", r"fee of\s*(rs\.?|inr|₹)?\s*\d+",
      r"laptop (fee|charge|security)", r"processing fee", r"pay.*via upi", r"send (the )?money"],
     "A genuine employer never charges a candidate for registration, training, a laptop, or a security deposit."),
    ("upi_payment", "Payment asked through UPI or a personal account", 20,
     [r"\bupi\b", r"paytm", r"phonepe", r"google pay", r"gpay", r"personal account"],
     "Companies collect no money from candidates at all, and certainly never through a personal UPI ID."),
    ("free_email_sender", "Sent from a free email address", 15,
     [r"[\w.+-]+@(gmail|yahoo|hotmail|outlook|rediffmail)\.com"],
     "Recruiters write from the company domain, for example hr@company.com, not from a free Gmail or Yahoo account."),
    ("messaging_only", "Contact only through WhatsApp or Telegram", 15,
     [r"whatsapp (only|pe|par|us|me)", r"contact.*(whatsapp|telegram) only",
      r"message (us|me) on (whatsapp|telegram)", r"join.*telegram (group|channel)"],
     "When every conversation is pushed to a chat app and there is no official email thread, there is no record and no accountability."),
    ("no_interview", "Selected without any interview or test", 20,
     [r"no interview", r"without (any )?interview", r"direct (selection|joining|offer)",
      r"you are (selected|shortlisted).*no (test|interview)", r"no exam.*direct"],
     "Real hiring always has at least one screening step. A direct offer with no process is the most common scam pattern."),
    ("unrealistic_pay", "Pay that is far above market for the role", 15,
     [r"(rs\.?|inr|₹)\s*(60|70|80|90|\d{3,})[,\d]*\s*(per month|/month|monthly).*(fresher|intern|no experience|data entry|part.?time)",
      r"(part.?time|intern(ship)?).{0,60}(rs\.?|inr|₹)\s*[3-9]\d,?\d{3}",
      r"earn\s*(rs\.?|inr|₹)?\s*\d{4,}.*(per day|daily|per week)"],
     "The figure is far above what freshers or interns are paid for this kind of work. Inflated pay is used as bait."),
    ("urgency", "Pressure to act immediately", 10,
     [r"only \d+ seats? (left|remaining)", r"join (today|immediately|now)",
      r"last chance", r"offer expires (today|in \d+ hours)", r"reply (immediately|within \d+)",
      r"hurry", r"do not miss"],
     "Scammers create urgency so the candidate pays before stopping to verify. Real deadlines are stated calmly, in writing, with dates."),
    ("document_demand", "Asks for sensitive documents or OTP up front", 20,
     [r"send.*(aadhaar|aadhar|pan card|bank (passbook|statement|details))",
      r"(aadhaar|aadhar|pan) (card )?(photo|copy|number).*send", r"share.*otp",
      r"send.*otp", r"original certificates.*(submit|deposit)"],
     "Original documents, bank details, Aadhaar copies, and OTPs are never needed before a verified offer and joining formalities."),
    ("suspicious_link", "Suspicious or shortened link", 15,
     [r"(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|shorturl\.at)/", r"https?://[^\s]*-(careers|jobs|hiring)-?[^\s]*\.(xyz|top|click|site|online)"],
     "The link is shortened or sits on a look-alike domain instead of the company's real website."),
    ("vague_company", "No verifiable company details", 10,
     [r"a (leading|reputed|well-known) (mnc|company)", r"our company.*(cannot|can not) (disclose|reveal)"],
     "The message avoids naming the company properly, or gives no address, website, or registration detail that could be checked."),
    ("work_from_phone", "Unrealistic work-from-phone data entry pattern", 10,
     [r"data entry.*(mobile|phone|smartphone)", r"work from (home|phone).*earn",
      r"copy.?paste (job|work)", r"form filling job"],
     "Simple phone-based data entry or copy-paste work advertised at high pay is a standard fake-job format."),
    ("bad_writing", "Very poor spelling and formatting for an official letter", 5,
     [r"(congratulation|congrats) dear", r"u r selected", r"kindly do the needful.*urgent"],
     "Official offer letters from real companies are carefully written. This is a weak signal on its own, so it carries a low weight."),
]

GREEN_RULES = [
    ("process", "A clear selection process is described", 15,
     [r"interview (round|process|schedule)", r"(written|aptitude|technical) (test|round|assessment)",
      r"shortlisted candidates will", r"hr (round|interview)"],
     "The message describes screening steps instead of offering the role directly."),
    ("official_domain", "Uses an official company email domain", 15,
     [r"[\w.+-]+@(?!gmail|yahoo|hotmail|outlook)[\w-]+\.(com|in|co\.in|org)"],
     "Contact is through a company domain, which can be matched against the company's real website."),
    ("company_identity", "Company identity details are given (CIN / address / website)", 10,
     [r"\bcin\b\s*:?\s*[lu]\d{5}[a-z]{2}\d{4}[a-z]{3}\d{6}", r"registered office",
      r"www\.[a-z0-9-]+\.(com|in|co\.in)"],
     "A registration number, registered office address, or the official website makes the sender verifiable."),
    ("realistic_pay", "Pay is in a realistic range", 10,
     [r"(rs\.?|inr|₹)\s*([5-9],?\d{3}|1\d,?\d{3}|2[0-5],?\d{3})\s*(per month|/month|monthly|stipend)"],
     "The stipend or salary mentioned is in the normal range for an internship or an entry-level role."),
    ("no_fee_statement", "States clearly that no fee is charged", 10,
     [r"no (fee|charge|payment) (is )?(charged|required|taken)", r"we (do not|never) charge",
      r"free of (cost|charge)"],
     "The sender states in writing that the process is free, which is how genuine employers operate."),
    ("formal_structure", "Formal offer structure (role, dates, terms)", 10,
     [r"offer letter", r"date of joining", r"reporting (to|manager)", r"terms (and|&) conditions",
      r"probation period", r"work location"],
     "The document has the structure of a real offer: role, joining date, reporting line, and terms."),
]


def _find(patterns, text):
    for p in patterns:
        m = re.search(p, text, flags=re.IGNORECASE)
        if m:
            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 40)
            quote = " ".join(text[start:end].split())
            return quote
    return None


def _find_span(patterns, text):
    """Return (start, end, matched_text) of the exact phrase that matched."""
    for p in patterns:
        m = re.search(p, text, flags=re.IGNORECASE)
        if m:
            return m.start(), m.end(), m.group(0)
    return None


SCAM_TYPES = {
    "fee_demand": "Fee Collection Scam",
    "upi_payment": "Fee Collection Scam",
    "work_from_phone": "Fake Data-Entry / Work-From-Home Scam",
    "messaging_only": "Chat-App Recruitment Scam",
    "document_demand": "Identity Theft / Document Scam",
    "no_interview": "Direct Selection Scam",
    "suspicious_link": "Phishing Link Scam",
    "unrealistic_pay": "High-Pay Bait Scam",
    "free_email_sender": "Impersonation of a Real Company",
}


def analyse(text: str) -> dict:
    """Analyse one message or offer letter. Returns score, verdict and findings."""
    if not text or len(text.strip()) < 40:
        return {"error": "Text is too short to analyse. Paste the full message or letter.",
                "risk_score": None, "verdict": None}

    red, green, highlights = [], [], []
    score = 0
    for rid, title, weight, patterns, why in RED_RULES:
        quote = _find(patterns, text)
        if quote:
            score += weight
            red.append({"id": rid, "title": title, "weight": weight,
                        "evidence": quote, "why_it_matters": why})
            span = _find_span(patterns, text)
            if span:
                highlights.append({"start": span[0], "end": span[1], "text": span[2],
                                   "label": title, "kind": "warning"})
    green_weight = 0
    for gid, title, weight, patterns, why in GREEN_RULES:
        quote = _find(patterns, text)
        if quote:
            green_weight += weight
            green.append({"id": gid, "title": title, "weight": weight,
                          "evidence": quote, "why_it_matters": why})
            span = _find_span(patterns, text)
            if span:
                highlights.append({"start": span[0], "end": span[1], "text": span[2],
                                   "label": title, "kind": "positive"})

    score = max(0, min(100, score - green_weight))

    if score >= 60:
        verdict = "Likely Fake"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Likely Real"

    emails = sorted({e.rstrip(".,;:") for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text)})
    urls = sorted(set(re.findall(r"https?://[^\s)]+", text)))
    phones = sorted(set(re.findall(r"(?:\+91[\s-]?)?[6-9]\d{9}", text)))

    steps = []
    if any(f["id"] in ("fee_demand", "upi_payment") for f in red):
        steps.append("Do not pay anything. No genuine employer charges a candidate.")
    if any(f["id"] == "document_demand" for f in red):
        steps.append("Do not send Aadhaar, PAN, bank details, originals, or any OTP.")
    steps.append("Find the company's official website yourself (do not use the link in the message) and check whether this opening is listed there.")
    steps.append("Write to the HR address shown on the official website and ask them to confirm this offer.")
    if verdict != "Likely Real":
        steps.append("If money was already paid, report it on the National Cyber Crime portal (cybercrime.gov.in) or call 1930.")

    scam_types = []
    for f in red:
        label = SCAM_TYPES.get(f["id"])
        if label and label not in scam_types:
            scam_types.append(label)
    findings = len(red) + len(green)
    confidence = "High" if findings >= 4 else "Medium" if findings >= 2 else "Low"

    one_line = {
        "Likely Fake": "Do not pay, do not share documents, and do not reply until you have verified this independently.",
        "Suspicious": "Pause. Verify this offer on the company's official website before you share anything or reply further.",
        "Likely Real": "This follows the pattern of a genuine offer. Still confirm it once on the company's official website.",
    }[verdict]

    return {
        "risk_score": score,
        "trust_score": 100 - score,
        "verdict": verdict,
        "confidence": confidence,
        "scam_types": scam_types,
        "one_line_advice": one_line,
        "summary": f"{len(red)} warning sign(s) and {len(green)} reassuring sign(s) found. "
                   f"Trust score {100 - score}/100.",
        "highlights": sorted(highlights, key=lambda h: h["start"]),
        "red_flags": red,
        "green_signals": green,
        "entities": {"emails": emails, "urls": urls, "phone_numbers": phones},
        "next_steps": steps,
        "disclaimer": "This is an automated assessment based on common scam patterns. "
                      "Always confirm an offer through the company's official website before acting on it.",
    }
