# Fake Job and Internship Detector — Working Software

A working software implementation, not a presentation. A user pastes a job or
internship message, email, or offer letter, and the system analyses it and
returns a verdict — Likely Real, Suspicious, or Likely Fake — with a risk
score, the exact evidence behind every finding, and the steps the user
should take next.

## Run it (no installation needed)

Requires only Python 3.

```bash
python3 server.py
```

Open http://127.0.0.1:8000 in a browser.

Other ways to use the same engine:

```bash
python3 cli.py message.txt              # analyse a file, prints JSON
python3 -m unittest discover -s tests -v   # run the test suite
```

## The unique output: the Trust Report

Most detectors give a single word — fake or real. This system gives the user
a **Trust Report Card**, which is what makes people actually use it and
share it:

- An animated **Trust Score gauge** (0–100) next to the Risk Score
- The **type of scam** the message matches (Fee Collection Scam, Chat-App
  Recruitment Scam, Identity Theft / Document Scam, and more)
- A **confidence level** and a one-line piece of advice
- The user's **own message returned with every warning phrase highlighted
  in red and every reassuring phrase highlighted in green**
- Buttons to **print / download the report** or **copy it as text** to
  share with friends and family

The API returns all of this: `trust_score`, `scam_types`, `confidence`,
`one_line_advice`, `summary`, and `highlights` (exact start/end positions
of every matched phrase in the original text).

## How it is built

| File | What it does |
|---|---|
| `detector.py` | The detection engine. 12 weighted warning rules and 6 positive-signal rules, entity extraction (emails, URLs, phone numbers), risk scoring (0–100), verdict bands, and next-step guidance. Every finding quotes the line that triggered it. |
| `server.py` | Web server and REST API, written on the Python standard library (`http.server`). Serves the frontend and the API from one process. |
| `static/index.html` | The user interface. Plain editorial design, proper English, no framework. |
| `cli.py` | Command-line front end for the same engine. |
| `ml/train_model.py` | Optional second layer: a TF-IDF + Logistic Regression text classifier trained on `data/dataset.csv`. |
| `data/dataset.csv` | Small labelled starter dataset (fake = 1, genuine = 0). Add real examples to improve the model. |
| `tests/test_detector.py` | Unit tests covering the fake, genuine, and suspicious samples, short-input handling, and entity extraction. |

## API

```
GET  /api/health     {"status": "ok"}
GET  /api/samples    the three built-in sample messages
POST /api/analyse    {"text": "..."}  ->  {
                       "risk_score": 0-100,
                       "verdict": "Likely Real | Suspicious | Likely Fake",
                       "red_flags":    [{"id", "title", "weight", "evidence", "why_it_matters"}],
                       "green_signals":[{"id", "title", "weight", "evidence", "why_it_matters"}],
                       "entities": {"emails": [], "urls": [], "phone_numbers": []},
                       "next_steps": [],
                       "disclaimer": "..."
                     }
```

## Detection logic

Warning signs include: any demand for money (registration / training /
security deposit / laptop fee), payment through UPI or a personal account,
a sender using a free email service, contact restricted to WhatsApp or
Telegram, selection with no interview or test, pay far above the market
rate, pressure to act immediately, demands for Aadhaar / PAN / bank details
or an OTP, shortened or look-alike links, and a company that cannot be
identified.

Positive signals include: a described selection process, an official
company email domain, a CIN / registered office / official website, a
realistic stipend, an explicit statement that no fee is charged, and the
formal structure of a genuine offer letter.

Positive signals reduce the score; warning signs raise it.
Score 0–29 = Likely Real, 30–59 = Suspicious, 60–100 = Likely Fake.

## Optional ML model

```bash
pip install -r requirements.txt
python3 ml/train_model.py
```

This trains the classifier and reports cross-validation accuracy. The
bundled dataset is deliberately small and is labelled as a starter set in
the script output — accuracy claims should only be made after training on
a larger, real dataset.

## Honest limitations

- The system flags patterns; it cannot certify that a specific offer is
  genuine. Final confirmation must come from the company's official website
  or HR address, and the product says so in every result.
- A well-written scam with none of the common patterns can score low.
  That is why every result ends with verification steps, not just a verdict.

## Extending it

- Add a rule: append one entry to `RED_RULES` or `GREEN_RULES` in
  `detector.py` — id, title, weight, patterns, explanation.
- Add training data: append labelled rows to `data/dataset.csv` and retrain.
- Verify a company domain live: add a check in `detector.py` that compares
  the sender domain with the domain found on the company's official site.


## Live website (GitHub Pages)

After GitHub Pages is enabled for this repository (Settings > Pages > Deploy from branch: main, folder: / root), the detector runs live at:

https://swatipatil299.github.io/Job-detection/

The live page (index.html) runs the same detection rules fully in the browser - no server needed. The Python version (app.py / server.py + detector.py) is the full code for running it locally: `python3 app.py`
