# SCAMX

**Detect. Investigate. Explain. Prevent.**

An AI-powered fraud intelligence platform that checks phishing URLs, scam SMS,
suspicious emails and screenshot-based scams — and shows you the evidence
behind every verdict.

```
┌─ what makes this different ──────────────────────────────────────────────┐
│                                                                          │
│  Every verdict itemises the signals behind it, each labelled as an       │
│  observed fact or an inference, with the signed weight it contributed.   │
│  No machine-learning model can escalate a verdict on its own. And the    │
│  app tells you, on every scan, what it could not determine.              │
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Quick start

Two terminals, about two minutes. No Docker, no PostgreSQL needed.

```bash
git clone https://github.com/manvithh06/SCAMX.git
cd SCAMX
cp .env.example .env            # works as-is for local development
```

**Terminal 1 — backend**

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
./scripts/setup_ocr.sh                      # downloads OCR language data
(cd backend && ../.venv/bin/alembic upgrade head)
./scripts/devserver.sh start                # http://localhost:8000
```

**Terminal 2 — frontend**

```bash
cd frontend
npm install
npm run dev                                 # http://localhost:5173
```

Then optionally load the demo corpus and open the app:

```bash
.venv/bin/python scripts/seed_demo.py       # 24 labelled fictional scans
```

Open **http://localhost:5173**. API docs are at **http://localhost:8000/docs**.

<details>
<summary><b>Or run the whole stack in Docker (PostgreSQL included)</b></summary>

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD and FINGERPRINT_SALT — compose refuses to start without them
docker compose up --build
```

Everything is served from **http://localhost:8080**. The backend is not
published to the host: nginx proxies `/api` to it on the internal network, so
there is one entry point and no CORS. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

</details>

---

## Turning on the AI analyst (optional)

Everything works without a key. To add the AI write-up on each investigation,
put a key in `.env` and restart the backend:

```bash
LLM_PROVIDER=gemini          # or anthropic / openai
LLM_API_KEY=your-key-here    # Google AI Studio key for Gemini
LLM_MODEL=gemini-3.8-flash   # optional; the provider default is used if empty
```

With a key set, a short excerpt of each scan you open is sent to that
provider; the Settings page says so. The verdict and score never depend on it.

---

## What it does

| Feature | What you get |
|---|---|
| **Universal scanner** | One interface for URL, SMS, email (paste or `.eml`), screenshot and website modes |
| **URL phishing detection** | 29 structural features + a trained classifier, plus transparent heuristics |
| **Website DNA** | Brand-lookalike, homoglyph and punycode analysis against a 36-brand reference |
| **SMS / email scam detection** | 14-category taxonomy weighted to Indian fraud patterns, with negation-aware matching |
| **Hindi & Kannada** | Cue sets for Hindi (Devanagari), Kannada and romanised Hindi, with script-aware negation; the English model is not applied to native script |
| **Email authenticity** | Display-name spoofing, reply-to mismatch, claimed SPF/DKIM/DMARC, link-text decoys |
| **Screenshot intelligence** | OCR in English, Hindi and Kannada, with a review step — you confirm the text before it is judged |
| **AI analyst** | Optional Gemini / Claude / OpenAI write-up of each scan: tactics, red flags, next steps, a Hindi or Kannada summary for local-language messages. Grounded in SCAMX's evidence, advisory only - it never changes a verdict |
| **AI scam investigator** | Evidence-grounded explanations; deterministic by default, optional LLM |
| **Risk engine** | Documented, testable scoring with family caps and corroboration gates |
| **Intelligence graph** | Indicators linked by evidence-typed edges, every one explained in words |
| **Scam simulator** | Six-stage walkthroughs of how three major scams actually work |
| **Community reports** | Report any indicator from an investigation; deduplicated, token-gated operator moderation, and only verified reports count — capped at 10 points |
| **Chrome extension** | Optional "before you click" warning, off by default |

---

## The design commitments

These are the decisions that shape the whole codebase. Each one is enforced in
code and covered by tests.

### A model cannot overrule the evidence

The risk score is a **signed sum of capped evidence families**, not an average
of model probabilities. Averaging unrelated probabilities measures nothing and
hides which signal actually drove the verdict.

The machine-learning family is capped at **40** against a DANGEROUS threshold of
**60** — so a classifier is *arithmetically unable* to escalate a verdict alone.
Escalation additionally requires evidence from two independent families
including at least one directly observed fact.

```
test_model_alone_cannot_reach_dangerous          backend/tests/test_risk_engine.py
test_model_cap_is_below_the_dangerous_band
test_inference_only_evidence_cannot_escalate
```

### Benign evidence is weighted, not ignored

A transaction receipt, an opt-out footer or a "do not share this OTP" warning
can pull a score **down**. This is why a legitimate OTP message stays SAFE even
though it contains the words *OTP*, *share* and *do not tell anyone* — the
exact false positive that makes naive scam detectors untrustworthy.

### "Not enough evidence" is a real answer

`INSUFFICIENT_EVIDENCE` is a first-class verdict, used when input cannot be
parsed or carries too little signal. The UI draws **no gauge arc at all** for
it — a zero-length arc on a green-to-red scale reads as "safe", which is the
opposite of the truth.

### Analysis is passive

SCAMX **never fetches a submitted URL**. No WHOIS, no DNS, no certificate
lookup, no threat-feed query. Findings describe the address and its domain name,
never the contents of a page that was never loaded. Every report says so.

### HTTPS is not a safety signal

Certificates are free and most phishing sites have one. Scheme is reported as
context with a weight of **exactly zero**, and the evidence card says why.

### Spam is not fraud

The text model is trained on spam/ham labels, so it predicts
**P(unsolicited bulk message)** — not P(fraud). The distinction is enforced:
a high spam score *without* fraud cues is weighted low and labelled
"reads as bulk messaging, but no fraud cues were found". Marketing SMS stays
SAFE.

### Measured, never asserted

Every metric in the app is read from training metadata produced on held-out
test data. An untrained model reports `metrics: null` and the UI says
**"not trained"** — never a placeholder accuracy figure.

---

## Model performance (measured, held-out)

| | URL phishing | Text scam |
|---|---|---|
| Algorithm | HistGradientBoosting over 29 features | TF-IDF + calibrated logistic regression |
| Predicts | URL *structure* resembles malicious URLs | **P(spam)**, not P(fraud) |
| Training data | 167,514 real labelled URLs | UCI SMS Spam Collection (5,158 msgs) |
| Test rows | 32,639 | 1,032 |
| Split | **by registered domain** | stratified, duplicates removed |
| Precision | 0.842 | 0.975 |
| Recall | 0.655 | 0.914 |
| F1 | 0.737 | 0.944 |
| ROC-AUC | 0.877 | 0.998 |
| False-positive rate | 0.097 | 0.003 |

**On the URL numbers.** Published phishing-detector accuracies are routinely
95%+. Those are almost always measured on a *random URL split*, where the same
domain appears in both train and test — the model memorises
`paypal-secure-login.tk` from 40 training rows and is then scored on its 41st
path. SCAMX splits by **registered domain**, so no domain is ever in both sides.
That removes the memorisation and gives an honest 0.877 AUC. The recall of
0.655 means **roughly a third of malicious URLs are missed**, which is exactly
why the model is capped and cannot escalate alone.

Full methodology, error analysis and limitations: **[docs/MODELS.md](docs/MODELS.md)**.

---

## Repository layout

```
SCAMX/
├── backend/            FastAPI service
│   ├── app/
│   │   ├── analyzers/  URL features, domain DNA, text rules, email, OCR
│   │   ├── services/   risk engine, explainer, scan orchestration, graph
│   │   ├── api/v1/     endpoints
│   │   └── db/         SQLAlchemy models (portable SQLite ↔ PostgreSQL)
│   ├── alembic/        migrations
│   └── tests/          285 tests
├── frontend/           React + TypeScript + Vite + Tailwind
│   └── src/            8 routes, 64 tests
├── ml/
│   ├── training/       reproducible training scripts
│   ├── features/       feature matrix (imports the backend's extractor)
│   ├── evaluation/     metrics and error analysis
│   ├── artifacts/      trained models, committed (1.7 MiB)
│   └── scripts/        dataset acquisition
├── extension/          Chrome MV3 extension, 12 tests
├── docs/               architecture, models, API, demo, deployment, security
└── scripts/            dev server, OCR setup, demo seeder
```

One detail worth knowing: **`ml/` imports from `backend/`, never the reverse.**
The URL feature extractor and the text normaliser live in `backend/app/analyzers/`
and the training scripts import them, so the features used to *fit* a model are
byte-for-byte the features used at *inference*. There is no second
implementation to drift.

---

## Documentation

| Document | Contents |
|---|---|
| **[ARCHITECTURE.md](ARCHITECTURE.md)** | System design, the risk engine algorithm in full, data flow |
| **[docs/MODELS.md](docs/MODELS.md)** | Training, evaluation, error analysis, leakage controls, limitations |
| **[docs/DATASETS.md](docs/DATASETS.md)** | Every dataset, its source, licence and caveats |
| **[docs/API.md](docs/API.md)** | Endpoint reference with request/response examples |
| **[docs/DEMO.md](docs/DEMO.md)** | 5-minute presentation script with exact steps |
| **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** | Docker, PostgreSQL, environment variables, hardening |
| **[docs/SECURITY.md](docs/SECURITY.md)** | Threat model and the controls for each threat |
| **[extension/README.md](extension/README.md)** | Extension install, what it sends, limitations |
| **[TASKS.md](TASKS.md)** | Feature completion checklist |

---

## Testing

```bash
.venv/bin/python -m pytest          # 285 backend tests
cd frontend && npm test             #  64 frontend tests
node --test extension/test/         #  12 extension tests
```

Actual output and what each suite covers: **[docs/TESTING.md](docs/TESTING.md)**.

---

## Training the models yourself

The artifacts are committed, so this is optional.

```bash
.venv/bin/python ml/scripts/download_datasets.py    # ~110 MiB from public sources
.venv/bin/python ml/training/train_url_model.py     # ~40s
.venv/bin/python ml/training/train_text_model.py    # ~2s
```

Both scripts print their held-out metrics and write a metadata JSON alongside
the artifact. The API reads its reported figures from that file, so the numbers
in the UI always describe the model actually loaded.

---

## Known limitations

Stated plainly, because a security tool that overstates its reach is worse than
no tool — people act on the reassurance.

- **It does not detect every scam.** URL recall is ~0.655 on held-out data.
  A SAFE verdict means "nothing matched", not "this is safe".
- **It never loads a page**, so it cannot tell you what a site contains, whether
  a form is harvesting credentials, or where it is hosted.
- **No external enrichment.** No WHOIS, DNS, certificate, blocklist or
  reputation lookup, so no claim about domain age or prior reports.
- **Risk scores are not calibrated.** 70 does not mean "70% chance of fraud".
  The score is an ordinal ranking aid from expert-assigned weights.
- **The text model is English and ~2011-era UK/Singapore SMS.** It contains no
  UPI, KYC or digital-arrest lures. Those are covered by the rule engine, whose
  coverage is *not* measured by the model's metrics.
- **Hindi and Kannada are rule-based, not measured.** The cue sets are checked
  against a hand-written corpus of 27 fictional messages
  (`backend/tests/test_multilingual.py`), which is a regression test, not an
  accuracy figure. They have not had a native-speaker review. The English text
  model is not applied to Devanagari or Kannada text, so a native-script scam
  that uses only threats and urgency (no link, payment, OTP request or secrecy
  instruction) tops out at SUSPICIOUS rather than DANGEROUS.
- **The rate limiter is per-process.** Behind multiple replicas it limits per
  replica; use the proxy's rate limiting instead.
- **Community reports are unverified until an operator verifies them**, and
  moderation is off unless `MODERATION_TOKEN` is set. A verified report adds at
  most 10 points to future scans and never rewrites an existing verdict.

---

## Licence

MIT. See [LICENSE](LICENSE).

Datasets retain their own licences — see [docs/DATASETS.md](docs/DATASETS.md).
