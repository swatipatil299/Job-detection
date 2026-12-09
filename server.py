"""
Working web server for the Fake Job and Internship Detector.

Runs on the Python standard library alone - no pip install needed.
    python3 server.py
Then open http://127.0.0.1:8000

API
  GET  /api/health    -> {"status": "ok"}
  GET  /api/samples   -> built-in sample messages
  POST /api/analyse   -> body: {"text": "..."}  returns the full analysis as JSON
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from detector import analyse

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")

SAMPLES = {
    "fake": (
        "Congratulations dear candidate! You are selected for Data Entry job in a leading MNC. "
        "No interview required, direct joining. Earn Rs. 85,000 per month as fresher, work from phone. "
        "Pay registration fee of Rs. 2,500 via UPI to confirm your seat. Only 2 seats left, join today. "
        "Contact us on WhatsApp only and send Aadhaar card photo and bank details."
    ),
    "real": (
        "Dear Candidate, Thank you for applying for the Software Intern position listed on our careers page at www.exampletech.com. "
        "Shortlisted candidates will attend a technical test followed by an interview round with our engineering team and an HR round. "
        "The stipend is Rs. 15,000 per month for six months. Please note that we do not charge any fee at any stage of the process. "
        "Write to us at careers@exampletech.com. Registered office: Example Technologies Pvt. Ltd., Bengaluru. CIN: U72900KA2015PTC123456. "
        "This offer letter includes your date of joining, reporting manager, work location and terms and conditions."
    ),
    "suspicious": (
        "Hello, we liked your profile for a part-time internship. Stipend Rs. 40,000 monthly. "
        "Reply immediately within 2 hours to confirm, seats are filling fast. Message us on Telegram to proceed further."
    ),
}


class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/health":
            return self._json({"status": "ok"})
        if self.path == "/api/samples":
            return self._json(SAMPLES)
        path = "index.html" if self.path in ("/", "") else self.path.lstrip("/")
        full = os.path.join(STATIC, path)
        if os.path.isfile(full):
            ctype = "text/html" if full.endswith(".html") else "text/plain"
            with open(full, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path != "/api/analyse":
            return self._json({"error": "not found"}, 404)
        length = int(self.headers.get("Content-Length", 0))
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._json({"error": "Request body must be JSON."}, 400)
        result = analyse(str(data.get("text", "")))
        return self._json(result, 400 if "error" in result else 200)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Fake Job and Internship Detector running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
