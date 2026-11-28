# SCAMX — 5-minute demo script

Everything below is **fictional demo data**. No real victim, campaign or
organisation is involved. Lookalike domains (`sbi-kyc-verify.tk`,
`hdfcbamk-netbanking.xyz`) are non-resolving strings used to exercise detection;
the scam-simulator pages use only RFC 2606 reserved domains.

---

## Setup (2 minutes, before you present)

```bash
# 1. Backend
./scripts/devserver.sh start

# 2. Seed the labelled demo corpus — 24 scans through the real pipeline
.venv/bin/python scripts/seed_demo.py --reseed

# 3. Frontend
cd frontend && npm run dev
```

Open **http://localhost:5173**. Have these two tabs ready:

- `http://localhost:5173/dashboard`
- `http://localhost:8000/docs`

**Verify before you start.** The seeder prints a verdict table. It must read:

```
url         DANGEROUS               97    Lookalike bank URL
url         SAFE                     0    Legitimate bank URL
url         SAFE                     0    Ordinary legitimate URL
url         DANGEROUS               98    The '@' trick
url         SUSPICIOUS              30    Typosquat
url         INSUFFICIENT_EVIDENCE    n/a  Unparseable input
website     DANGEROUS               79    Typosquatted bank domain
sms         DANGEROUS              100    Bank impersonation SMS
sms         DANGEROUS              100    Same template, different phone
sms         DANGEROUS               79    UPI collect-request fraud
sms         DANGEROUS               81    Fake courier / customs-fee
sms         DANGEROUS               70    Digital arrest impersonation
sms         DANGEROUS               75    Electricity disconnection
sms         SAFE                     0    LEGITIMATE OTP
sms         SAFE                     0    LEGITIMATE transaction receipt
sms         SAFE                     0    MARKETING
sms         DANGEROUS              100    HINDI KYC lure
sms         DANGEROUS               70    KANNADA digital arrest
sms         DANGEROUS               93    HINGLISH courier fee
sms         SAFE                     0    LEGITIMATE Hindi OTP
sms         SAFE                     0    LEGITIMATE Kannada OTP
email       DANGEROUS              100    Phishing email
email       SAFE                     0    LEGITIMATE email
screenshot  DANGEROUS              100    Fictional phishing screenshot
```

---

## The script

### 0:00 — The problem (20 seconds)

> "Scam detectors give you a number and no reasoning. You can't tell whether the
> verdict is sound, and you can't tell what it missed. SCAMX is built the other
> way round: every verdict comes with the evidence, and it tells you what it
> could not determine."

Land on `/` — the landing page.

---

### 0:20 — A real scan, on the landing page (40 seconds)

Paste into the hero input:

```
http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33
```

Click **Scan it**.

> "That's a live call to the API, not a mockup. **DANGEROUS, 97 out of 100.**"

Point at the three evidence lines:

> "The hostname borrows the State Bank of India name — but the domain that
> actually owns it is `sbi-kyc-verify.tk`, not the bank. That's an *observation*:
> a fact you can check yourself. The `.tk` finding is an *inference* — our
> interpretation. SCAMX labels which is which."

Click **Full investigation**.

---

### 1:00 — The investigation report (60 seconds)

Scroll slowly. Three things to name:

**1. Two numbers, kept separate.**

> "Risk score 97. Model confidence 100%. These are different quantities and
> SCAMX never merges them. The score is our composite from a documented
> weighting. The confidence is one classifier's probability about its own narrow
> question. Hover either label and it tells you exactly that."

**2. The score breakdown.**

> "Here's the arithmetic. Each evidence family is capped so six views of one
> fact can't compound. And look at the machine-learning cap: **40**, against a
> danger threshold of **60**. The model is *arithmetically unable* to escalate a
> verdict on its own. Escalation always needs independent corroboration."

**3. Limitations.**

> "And this panel. 'SCAMX does not visit links, look up domain registration, or
> consult external threat feeds.' It never fetched that page. It won't claim the
> domain is newly registered, because it didn't check. Most tools quietly imply
> knowledge they don't have."

---

### 2:00 — False positives: the part that matters (60 seconds)

Go to `/reports`. Filter **Verdict → safe**.

> "A detector that flags everything is useless. Three cases:"

**Open the legitimate OTP scan.**

> "*'Your OTP for login is 483920. Do not share this OTP with anyone.'*
> That contains 'OTP', 'share', and 'do not tell anyone'. Naive keyword matching
> flags it. **SAFE.** The rules are negation-aware: 'do not share' is the warning
> that *genuine* OTP messages carry, and that benign evidence is weighted — it
> pulls the score down."

**Open the marketing SMS.**

> "Myntra sale, 50% off. The text model scores this **96% spam** — correctly, it
> is unsolicited bulk. But spam is not fraud. SCAMX keeps those separate: a high
> spam score with no fraud cues is weighted low and labelled 'reads as bulk
> messaging, but no fraud cues were found'. **SAFE.**"

**Open the unparseable URL scan.**

> "And this one is **INSUFFICIENT_EVIDENCE** — not SAFE. Notice the gauge draws
> no arc at all. A zero-length arc on a green-to-red scale reads as 'clean',
> which is the opposite of 'we couldn't tell'."

---

### 3:00 — The phishing email (45 seconds)

Open the phishing email investigation from `/reports`.

> "**DANGEROUS, 100.** Four independent header findings:"

- display name says `alerts@sbi.co.in`, sender is `noreply@sbi-secure-verify.tk`
- replies go to a third domain entirely
- SPF, DKIM and DMARC all failed
- the link **displays** `https://onlinesbi.sbi/login` but **points** at `sbi-secure-verify.tk`

> "That last one is worth dwelling on. Early in development that decoy actually
> **weakened** the verdict — the displayed text is a real bank domain, so it
> earned trusted-domain credit, which tripped the conflict gate and softened
> DANGEROUS to SUSPICIOUS. An attacker could neutralise the scan by typing a real
> URL as link text. Anchor display text is now treated as decoration, not a
> destination — excluded from scoring *and* from the graph, so the real bank's
> domain never appears as something a phishing email contained."

---

### 3:45 — Screenshot and the OCR review step (30 seconds)

Go to `/scan` → **Screenshot** tab. Upload `docs/assets/demo-screenshot.png`.

> "OCR reads it at 95% confidence. But notice: the extracted text is shown
> **editable, for review**, before the verdict is treated as final. A misread
> link changes the analysis completely — so you confirm what was read rather than
> getting a confident answer about text you never saw."

Click **Confirm text and re-analyse**. → DANGEROUS, 100.

---

### 4:15 — The intelligence graph (30 seconds)

Go to `/intelligence`.

> "Every node and edge is a database row from a real scan. Each edge says *why*
> it exists — hover one."

Tick **Repeated only**.

> "These indicators appear in more than one scan. Here's the interesting one: the
> two KYC messages differ only in phone number, but they share a **template
> fingerprint** — digit runs are folded before hashing, so campaign reuse links
> up automatically."

Point at the legend.

> "And note what's *missing*: there is no 'same attacker' edge. Shared templates
> are a measurable string fact. Who operates them is an attribution claim this
> evidence cannot support, so the graph doesn't make it. The legend says so in
> words."

---

### 4:45 — Measured accuracy (15 seconds)

Go to `/settings`.

> "Finally — honesty about performance. Precision 84%, recall 66%, false-positive
> rate 9.7%. Measured on 32,639 held-out URLs.
>
> Published phishing detectors claim 95%+. Those are measured on random URL
> splits, where the same domain is in train *and* test — the model memorises the
> domain and gets scored on a different path. **We split by registered domain**,
> so no domain is ever on both sides. 0.877 AUC is the honest number.
>
> Recall 66% means **a third of malicious URLs are missed**. That's stated in the
> app, on this page, next to the metric. It's also *why* the model is capped and
> can't escalate alone."

---

### 5:00 — Close (10 seconds)

> "Detect, investigate, explain, prevent. 175 backend tests, 48 frontend, 12 for
> the extension. Runs on SQLite with no setup, or PostgreSQL in Docker. And it
> works fully offline — no API key needed, because the default explainer is
> deterministic."

---

## Optional extras

### The Chrome extension (+45 s)

```
chrome://extensions → Developer mode → Load unpacked → extension/
```

Click the SCAMX icon → **Settings** → set backend to `http://127.0.0.1:8000`,
switch protection **on**. Visit a page, then re-scan from the popup.

> "Off by default. It sends the URL only — never page content, never history —
> and only to your own backend. And it fails open: if the backend is down, your
> browsing is never blocked."

### The AI analyst (+45 s)

Needs `LLM_PROVIDER=gemini` and `LLM_API_KEY` in `.env`, then a backend
restart. Open any investigation: the **AI analyst** panel sits under the
verdict and fills in a few seconds later.

> "This is Gemini's written read of the scan: what it is, how the scam works,
> the tactics it uses. It is given only our recorded evidence and a fenced
> excerpt, it cannot look anything up, and an answer that claims a WHOIS date or
> a threat-feed hit is thrown away. It is labelled advisory: it cannot change
> the verdict or the score. If it disagrees, you see that as a second opinion."

Open the Hindi scan: the panel adds a **हिन्दी में सारांश** summary for the person
who received the message.

### Hindi and Kannada (+45 s)

`/scan` → **SMS** tab. Click **हिन्दी**, then **Scan**. → DANGEROUS, 100.

> "Same KYC scam, in Hindi. Notice the evidence card 'Written in Hindi' with
> weight zero: language decides which patterns apply, never the score. And the
> limitations panel says the English model was *not* used, because it cannot
> read Devanagari."

Click **हिन्दी OTP (genuine)** → SAFE.

> "In Hindi the 'not' comes after the verb: *साझा न करें*. A keyword matcher
> sees 'OTP' and 'share' and flags it. SCAMX handles post-verb negation, so the
> genuine warning stays safe. Kannada works the same way with *-ಬೇಡಿ*."

Then **ಕನ್ನಡ** → DANGEROUS (digital arrest in Kannada).

### The scam simulator (+45 s)

`/learn` → **Digital arrest impersonation** → step through.

> "Six stages: the lure, the pressure, the demand, the harm, and at each step the
> psychological lever plus how to break it. Every scenario is labelled
> illustrative, uses only reserved example domains, and teaches recognition — no
> operational attack mechanics."

### The API (+30 s)

`http://localhost:8000/docs`

> "Fully documented OpenAPI. Note the description: passive analysis, no external
> feeds, risk score and confidence are different things, community reports are
> never verdicts."

---

## If something goes wrong

| Symptom | Fix |
|---|---|
| Dashboard empty | `.venv/bin/python scripts/seed_demo.py --reseed` |
| "Cannot reach the SCAMX API" | `./scripts/devserver.sh status`, then `start` |
| OCR unavailable | `./scripts/setup_ocr.sh`; needs the `tesseract` binary |
| Port 8000 taken | `SCAMX_PORT=8077 ./scripts/devserver.sh start`, then `VITE_API_PROXY_TARGET=http://127.0.0.1:8077 npm run dev` |
| Models show "not trained" | `.venv/bin/python ml/training/train_url_model.py` (artifacts are committed, so this should not happen) |
| Rate limited mid-demo | Wait ~60 s, or raise `RATE_LIMIT_SCAN` in `.env` and restart |

## Reset between runs

```bash
.venv/bin/python scripts/seed_demo.py --clear   # removes demo rows only
rm -f scamx.db && (cd backend && ../.venv/bin/alembic upgrade head)   # full reset
```
