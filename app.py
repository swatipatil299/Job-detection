"""
Fake Job and Internship Detector - SINGLE FILE VERSION
Run:  python3 app.py   then open http://127.0.0.1:8000
No installation needed. Python 3 standard library only.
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

# ---------------- Web server (standard library only) ----------------
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fake Job and Internship Detector — Trust Report</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: Georgia, 'Times New Roman', serif; background:#faf7f1; color:#26221e; margin:0; }
  main { max-width: 820px; margin:0 auto; padding:32px 20px 64px; }
  h1 { font-size:34px; line-height:1.2; margin:8px 0; }
  .lead { font-size:17px; line-height:1.6; color:#4a443c; }
  .small { font-size:13px; color:#6b6459; }
  textarea { width:100%; min-height:170px; padding:14px; font-size:15px; border:1px solid #d8cfbf; border-radius:6px; background:#fff; font-family:inherit; }
  button { background:#1e6b52; color:#fff; border:0; padding:12px 22px; font-size:16px; border-radius:6px; cursor:pointer; margin:12px 8px 0 0; font-family:inherit; }
  button.secondary { background:#fff; color:#26221e; border:1px solid #d8cfbf; }
  #result { display:none; margin-top:30px; }
  /* Trust Report Card - the unique output of this tool */
  .card { background:#fff; border:2px solid #26221e; border-radius:10px; padding:24px; box-shadow:8px 8px 0 #e7dfd3; }
  .card-head { display:flex; gap:24px; align-items:center; flex-wrap:wrap; }
  .gauge-wrap { text-align:center; }
  .gauge { transform: rotate(-90deg); }
  .gauge .track { stroke:#eee5d5; }
  .gauge .value { transition: stroke-dashoffset 1s ease; }
  .verdict { font-size:30px; margin:0 0 4px; }
  .advice { font-size:17px; line-height:1.55; background:#fbf3df; border-left:4px solid #d98e1b; padding:10px 14px; }
  .meta { display:flex; gap:10px; flex-wrap:wrap; margin-top:14px; }
  .chip { border:1px solid #d8cfbf; border-radius:20px; padding:5px 12px; font-size:13px; background:#faf7f1; }
  .chip strong { font-weight:bold; }
  h3 { margin:26px 0 8px; }
  li { line-height:1.55; margin-bottom:8px; }
  #highlighted { background:#fff; border:1px solid #e0d7c6; padding:18px 20px; line-height:1.7; white-space:pre-wrap; word-break:break-word; }
  mark.warn { background:#f8d7d2; padding:1px 3px; border-radius:3px; }
  mark.good { background:#d3ecdd; padding:1px 3px; border-radius:3px; }
  @media print { button, textarea, .no-print { display:none !important; } #result { display:block !important; } }
</style>
</head>
<body>
<main>
  <p class="small">A small tool built after a classmate lost money to a fake internship offer.</p>
  <h1>Is this job or internship offer genuine?</h1>
  <p class="lead">Paste the message, email, or offer letter you received. You will get a
  <strong>Trust Report</strong> — a trust score, the type of scam it matches, and your own message
  back with every suspicious and reassuring phrase highlighted.</p>

  <textarea id="text" placeholder="Paste the full message or offer letter here..."></textarea>
  <div class="no-print">
    <button onclick="analyse()">Get my Trust Report</button>
    <button class="secondary" onclick="loadSample('fake')">Try a fake offer</button>
    <button class="secondary" onclick="loadSample('real')">Try a genuine offer</button>
    <button class="secondary" onclick="loadSample('suspicious')">Try a doubtful one</button>
  </div>

  <div id="result">
    <div class="card" id="reportCard">
      <div class="card-head">
        <div class="gauge-wrap">
          <svg class="gauge" width="130" height="130" viewBox="0 0 130 130">
            <circle class="track" cx="65" cy="65" r="56" fill="none" stroke-width="12"/>
            <circle class="value" id="gaugeArc" cx="65" cy="65" r="56" fill="none" stroke-width="12"
                    stroke="#1e6b52" stroke-linecap="round" stroke-dasharray="351.8" stroke-dashoffset="351.8"/>
          </svg>
          <div><span id="trustScore" style="font-size:26px;font-weight:bold"></span><br>
          <span class="small">Trust Score</span></div>
        </div>
        <div style="flex:1;min-width:240px">
          <p class="small" style="margin:0">TRUST REPORT</p>
          <h2 class="verdict" id="verdict"></h2>
          <p id="summary" style="margin:0 0 10px"></p>
          <p class="advice" id="advice"></p>
        </div>
      </div>
      <div class="meta" id="meta"></div>
    </div>

    <div class="no-print" style="margin-top:14px">
      <button class="secondary" onclick="window.print()">Download / Print this report</button>
      <button class="secondary" onclick="copyReport()">Copy report as text</button>
    </div>

    <h3>Your message, highlighted</h3>
    <p class="small"><span style="background:#f8d7d2;padding:1px 6px">Red</span> = warning phrase &nbsp;
    <span style="background:#d3ecdd;padding:1px 6px">Green</span> = reassuring phrase</p>
    <div id="highlighted"></div>

    <h3>Warning signs</h3>
    <ul id="red"></ul>
    <h3>Reassuring signs</h3>
    <ul id="green"></ul>
    <h3>What to do next</h3>
    <ol id="steps"></ol>
    <p class="small" id="disclaimer"></p>
  </div>

  <p class="small" style="margin-top:36px">Served by server.py. Every check runs through the /api/analyse endpoint. Nothing you paste is stored.</p>
</main>
<script>
let samples = {}, lastReport = null, lastText = '';
fetch('/api/samples').then(r => r.json()).then(d => samples = d);
function loadSample(k){ document.getElementById('text').value = samples[k] || ''; analyse(); }
function esc(s){ return s.replace(/&/g,'&amp;').replace(/</g,'&lt;'); }
async function analyse(){
  const text = document.getElementById('text').value; lastText = text;
  const res = await fetch('/api/analyse', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({text})});
  const d = await res.json(); lastReport = d;
  const box = document.getElementById('result'); box.style.display = 'block';
  if (d.error){ document.getElementById('verdict').textContent = d.error; return; }

  const colour = d.verdict === 'Likely Fake' ? '#b93a2e' : d.verdict === 'Suspicious' ? '#d98e1b' : '#1e6b52';
  const arc = document.getElementById('gaugeArc');
  arc.style.stroke = colour;
  arc.style.strokeDashoffset = 351.8 * (1 - d.trust_score / 100);
  document.getElementById('trustScore').textContent = d.trust_score + '/100';
  document.getElementById('trustScore').style.color = colour;
  document.getElementById('verdict').textContent = d.verdict;
  document.getElementById('verdict').style.color = colour;
  document.getElementById('summary').textContent = d.summary;
  document.getElementById('advice').textContent = d.one_line_advice;
  document.getElementById('meta').innerHTML =
    '<span class="chip">Risk Score: <strong>' + d.risk_score + '/100</strong></span>' +
    '<span class="chip">Confidence: <strong>' + d.confidence + '</strong></span>' +
    (d.scam_types.length ? d.scam_types.map(t => '<span class="chip">Scam type: <strong>' + t + '</strong></span>').join('') : '<span class="chip">Scam type: <strong>None matched</strong></span>') +
    '<span class="chip">Emails found: <strong>' + (d.entities.emails.join(', ') || 'none') + '</strong></span>';

  // Highlighted message: rebuild the original text with marked spans, longest first to avoid overlap
  let spans = [...d.highlights].sort((a,b) => a.start - b.start || (b.end-b.start)-(a.end-a.start));
  let out = '', pos = 0;
  for (const h of spans){ if (h.start < pos) continue;
    out += esc(text.slice(pos, h.start)) + '<mark class="' + (h.kind === 'warning' ? 'warn' : 'good') + '" title="' + esc(h.label) + '">' + esc(text.slice(h.start, h.end)) + '</mark>';
    pos = h.end; }
  out += esc(text.slice(pos));
  document.getElementById('highlighted').innerHTML = out || esc(text);

  const fill = (id, items) => document.getElementById(id).innerHTML =
    items.length ? items.map(f => '<li><strong>' + f.title + '</strong> — ' + f.why_it_matters + '<br><em>“' + f.evidence + '”</em></li>').join('') : '<li>None found.</li>';
  fill('red', d.red_flags); fill('green', d.green_signals);
  document.getElementById('steps').innerHTML = d.next_steps.map(s => '<li>' + s + '</li>').join('');
  document.getElementById('disclaimer').textContent = d.disclaimer;
  box.scrollIntoView({behavior:'smooth'});
}
function copyReport(){
  if (!lastReport || lastReport.error) return;
  const t = ['TRUST REPORT — Fake Job and Internship Detector',
    'Verdict: ' + lastReport.verdict, 'Trust Score: ' + lastReport.trust_score + '/100  |  Risk Score: ' + lastReport.risk_score + '/100',
    'Confidence: ' + lastReport.confidence,
    'Scam type: ' + (lastReport.scam_types.join('; ') || 'None matched'),
    'Advice: ' + lastReport.one_line_advice, '',
    'Warning signs:', ...lastReport.red_flags.map(f => '- ' + f.title),
    'Reassuring signs:', ...lastReport.green_signals.map(f => '- ' + f.title)].join('\n');
  navigator.clipboard.writeText(t).then(() => alert('Report copied. You can paste it anywhere to share it.'));
}
</script>
</body>
</html>
"""

SAMPLES = {
    "fake": "Congratulations dear candidate! You are selected for Data Entry job in a leading MNC. No interview required, direct joining. Earn Rs. 85,000 per month as fresher, work from phone. Pay registration fee of Rs. 2,500 via UPI to confirm your seat. Only 2 seats left, join today. Contact us on WhatsApp only and send Aadhaar card photo and bank details.",
    "real": "Dear Candidate, Thank you for applying for the Software Intern position listed on our careers page at www.exampletech.com. Shortlisted candidates will attend a technical test followed by an interview round with our engineering team and an HR round. The stipend is Rs. 15,000 per month for six months. Please note that we do not charge any fee at any stage of the process. Write to us at careers@exampletech.com. Registered office: Example Technologies Pvt. Ltd., Bengaluru. CIN: U72900KA2015PTC123456. This offer letter includes your date of joining, reporting manager, work location and terms and conditions.",
    "suspicious": "Hello, we liked your profile for a part-time internship. Stipend Rs. 40,000 monthly. Reply immediately within 2 hours to confirm, seats are filling fast. Message us on Telegram to proceed further.",
}

class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/api/health": return self._json({"status":"ok"})
        if self.path == "/api/samples": return self._json(SAMPLES)
        if self.path in ("/",""):
            body = HTML_PAGE.encode()
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
        else: self._json({"error":"not found"},404)
    def do_POST(self):
        if self.path != "/api/analyse": return self._json({"error":"not found"},404)
        length = int(self.headers.get("Content-Length",0))
        try: data = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError: return self._json({"error":"Request body must be JSON."},400)
        result = analyse(str(data.get("text","")))
        return self._json(result, 400 if "error" in result else 200)
    def log_message(self, *args): pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT","8000"))
    print(f"Fake Job and Internship Detector running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
