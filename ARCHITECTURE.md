# SCAMX architecture

## Contents

- [Shape of the system](#shape-of-the-system)
- [Why `ml/` imports `backend/`](#why-ml-imports-backend)
- [The analysis pipeline](#the-analysis-pipeline)
- [The risk engine, in full](#the-risk-engine-in-full)
- [The explainer](#the-explainer)
- [Data model](#data-model)
- [The intelligence graph](#the-intelligence-graph)
- [Frontend](#frontend)
- [Trust boundaries](#trust-boundaries)
- [Decisions and their alternatives](#decisions-and-their-alternatives)

---

## Shape of the system

```
                         ┌──────────────────────────────┐
  browser ──────────────▶│  React SPA (Vite, TS)        │
                         │  8 routes, TanStack Query    │
                         └──────────────┬───────────────┘
                                        │  /api/v1/*  (same origin)
                         ┌──────────────▼───────────────┐
  Chrome extension ─────▶│  FastAPI                     │
  (URL only, opt-in)     │  schemas · rate limit · CORS │
                         └──────────────┬───────────────┘
                                        │
                ┌───────────────────────┼───────────────────────┐
                ▼                       ▼                       ▼
     ┌─────────────────┐   ┌─────────────────────┐   ┌──────────────────┐
     │   ANALYZERS     │   │     RISK ENGINE     │   │    EXPLAINER     │
     │ url_features    │──▶│  signed evidence    │──▶│  deterministic   │
     │ domain_dna      │   │  family caps        │   │  (default)       │
     │ text_analysis   │   │  corroboration gate │   │  or LLM, validated│
     │ email_parser    │   │  conflict gate      │   └──────────────────┘
     │ ocr             │   └─────────────────────┘             │
     └────────┬────────┘             │                         │
              │                      ▼                         ▼
              │          ┌───────────────────────────────────────────┐
              └─────────▶│  SQLAlchemy  (SQLite ⇄ PostgreSQL)        │
                         │  scans · evidence · indicators · edges    │
                         └───────────────────────────────────────────┘
                                        ▲
                         ┌──────────────┴───────────────┐
                         │  ML REGISTRY                 │
                         │  lazy-loads joblib artifacts │
                         │  degrades to heuristics      │
                         └──────────────────────────────┘
```

Three layers, with one rule each:

| Layer | Rule |
|---|---|
| **Analyzers** | Produce *facts*. Pure functions over the submitted input. No network, no database, no verdict. |
| **Risk engine** | Produce a *verdict*. Pure function over evidence. No I/O at all. |
| **Services** | Orchestrate and persist. The only layer that touches the database or the models. |

The risk engine having no I/O is what makes it exhaustively testable: every
integrity property in `backend/tests/test_risk_engine.py` is asserted by
constructing evidence directly, with no database, no model and no HTTP.

---

## Why `ml/` imports `backend/`

The obvious layout — a shared library both sides import — was rejected. Instead:

```
backend/app/analyzers/url_features.py      ← the ONLY definition
backend/app/analyzers/text_normalize.py    ← the ONLY definition
            ▲                       ▲
            │ imports               │ imports
ml/features/url_matrix.py    ml/preprocessing/text_clean.py
```

**Why.** A feature extractor that exists twice *will* drift, and when it does
the model is silently scored on different numbers than it was fitted on — a bug
that produces no error, just quietly worse predictions. Making `ml/` depend on
`backend/` means there is exactly one definition of "URL length" or
"number of subdomains" in the repository.

There is a second, concrete reason for `text_normalize.py` specifically. The
fitted `TfidfVectorizer` is persisted with `preprocessor=normalize_message`, and
pickle stores that **by module path**. With the function under `ml/`, the backend
could not unpickle its own artifact without shipping the training tree. Keeping
it in `backend/app/analyzers/` means the API loads the model with no dependency
on `ml/` at runtime — which is why the backend Docker image contains
`ml/artifacts/` and nothing else from `ml/`.

`FEATURE_SCHEMA_VERSION` guards the remaining risk: the registry compares the
artifact's recorded feature count against what the extractor produces and
refuses to use a mismatched model rather than scoring garbage.

---

## The analysis pipeline

Every scan type follows the same five steps, in `app/services/scan_service.py`:

```
1. parse / analyse        passive only — the page is never fetched
2. build Evidence         each item: code, label, detail, severity,
                          signed weight, kind, source, family
3. consult the models     if unavailable → heuristic_only = true
4. assess                 risk engine → verdict + score + breakdown
5. explain and persist    one transaction: scan + evidence + indicators
```

Step 5 being a single transaction matters: a failure leaves no half-written scan
and no orphaned graph nodes.

### What each analyzer contributes

| Analyzer | Produces | Never does |
|---|---|---|
| `url_features` | 29 numeric structural features + parsed context | Any network call |
| `domain_dna` | Allowlist match, brand token/similarity, homoglyph fold, mixed scripts | WHOIS, DNS |
| `text_analysis` | 15 weighted rule signals, negation-aware | Treat spam as fraud |
| `scam_categories` | 14-category match with cue counts | Claim a confirmed campaign |
| `extractors` | URLs, domains, phones, emails, UPI handles, amounts, fingerprint | Store raw content |
| `email_parser` | Headers, mismatches, claimed auth results, anchor decoys | Verify SPF by DNS, open attachments |
| `ocr` | Text + per-word confidence | Persist the image |

### Two subtleties worth stating

**Negation-aware matching.** `app/analyzers/matching.py` exists because
*"Share your OTP to confirm"* and *"Do not share this OTP with anyone"* match
the same keyword pattern, yet the second is the warning that **genuine** OTP
messages carry. Only rules explicitly marked negation-sensitive are filtered
this way — applying it everywhere would be wrong, since *"if you do not pay
Rs 500 your account will be blocked"* is still a payment demand.

**Anchor text is not a destination.** A phishing email frequently *displays*
`https://onlinesbi.sbi/login` while linking to `sbi-secure-verify.tk`. Treating
the display text as a destination let an attacker earn the −50 trusted-domain
credit — which tripped the conflict gate and softened DANGEROUS to SUSPICIOUS —
and added a graph edge from a phishing scan to the real bank's domain. Display
text is now excluded from both scoring and the indicator set. Generalised: **a
trusted link inside any message earns no benign credit**, because scam messages
routinely include one real link to look credible.

---

## The risk engine, in full

`app/services/risk_engine.py`. This is the part of SCAMX most worth scrutinising.

### Why not average the probabilities

Because it measures nothing. A 0.9 spam probability and a 0.9 phishing
probability are different quantities on different scales about different
questions; their mean is a number with no interpretation. It also destroys the
one thing a user needs — *which signal actually drove this?*

### The algorithm

```
                     ┌─────────────────────────────────────────┐
  every signal  ───▶ │  Evidence(weight, family, kind, source) │
                     └──────────────────┬──────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
             STEP 1 │  sum weights within each family        │
                    │  clamp each to its declared cap        │
                    └───────────────────┬────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
             STEP 2 │  score = clamp(0, 100, sum of families)│
                    └───────────────────┬────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
             STEP 3 │  0–24 SAFE · 25–59 SUSPICIOUS          │
                    │  60–100 DANGEROUS                      │
                    └───────────────────┬────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
             STEP 4 │  gates — these only ever LOWER         │
                    │  · corroboration  · conflict           │
                    └────────────────────────────────────────┘
```

**Step 1 — family caps.** Six URL-structure oddities are usually the same
underlying fact. Without a cap, one weird-but-harmless URL out-scores a genuine
credential request. Caps are declared in `FAMILY_CAPS` and visible in every
report's score breakdown.

Getting the *grouping* right matters as much as the caps. Two groupings were
wrong and were corrected:

| Was | Problem | Now |
|---|---|---|
| `email_authenticity` (cap 35) | A message that forged its sender **and** disguised its links **and** failed authentication scored 58 — these are three independent facts, not three views of one | `email_sender_authenticity` 40, `email_link_deception` 30, `email_attachment` 25 |
| `text_social_engineering` (cap 45) | Digital arrest uses a threat **and** an isolation instruction **and** a payment demand, and scored 58 | `text_pressure` 35, `text_payment` 28, `text_isolation` 22 |

**Step 2 — the ML cap is the load-bearing constraint.**

```
MODEL_CAP = 40        │  DANGEROUS threshold = 60
                      │
  a model at 100% confidence contributes at most 40
  ⇒ arithmetically unable to escalate alone
```

Below its threshold the model contributes a *small negative* weight — mild
reassurance, never an all-clear, because its recall is 0.655.

One exception, added deliberately: when rule-based cues identify a known scam
pattern and the text model scores *below* threshold, its weight is set to
**zero** rather than negative. The model was trained on 2011 UK/Singapore SMS
and has never seen a UPI collect request or a digital-arrest script; letting it
argue for safety about a pattern it cannot represent is worse than ignoring it.
The mismatch is reported as evidence (`model.text_out_of_distribution`) rather
than hidden.

**Step 4 — the gates.**

*Corroboration.* DANGEROUS requires risk evidence from **≥2 independent
families** *and* **≥1 directly observed fact**.

The unit is deliberately the family, not the `source`. Counting sources treated
the rule engine as one voice, so four independently-authored patterns agreeing
counted as one — and a text-only scam with no link to corroborate could never
escalate, however complete the evidence. Families fix that while preserving the
property the gate exists for: the model is its own family, so it still cannot
escalate alone. The observed-fact requirement stops a pile of interpretations
escalating on its own.

*Conflict.* When strong risk evidence and strong benign evidence coexist, the
verdict is capped at SUSPICIOUS **from either direction** — including up from
SAFE. Reporting SAFE because benign weights happened to out-sum risk weights
would bury a real warning as badly as over-escalating raises a false one. When
evidence genuinely conflicts, the honest answer is "we are not sure".

### Calibration limits

The score is **ordinal**. A 70 does not mean a 70% chance of fraud; no such
likelihood has been measured, and the weights are expert-assigned rather than
fitted. Band boundaries were chosen so the labelled demo corpus separates
cleanly, and are stated here so they can be challenged. `risk_score` and
`model_confidence` are reported as separate fields and never merged.

---

## The explainer

`app/services/explainer.py`. Two modes, one schema.

**Deterministic (default).** Templates assembled from the evidence the analyzers
produced. No network, no key, fully reproducible. This is the reference
implementation, not a degraded fallback — every statement traces to an Evidence
item.

**LLM (opt-in).** A model rewrites the *same* evidence into prose.

Three protections, because the input is attacker-controlled:

1. **Scanned content never enters the instruction channel.** The model receives
   evidence *labels and codes generated by our own code*, plus at most a
   400-character excerpt in a field explicitly named `untrusted_excerpt`. The
   system prompt states that quoted content is data to describe and never an
   instruction to follow.
2. **Schema validation.** The response is parsed into a Pydantic model; any
   failure falls back to deterministic output.
3. **Grounding validation.** `_validate_against_evidence` rejects any response
   introducing a claim SCAMX cannot support — WHOIS, domain age, blocklists,
   hosting location, "the page contains". A forbidden token is allowed only if
   our own evidence already used it.

On any failure — timeout, bad JSON, failed validation — the deterministic
explanation is used and the outcome logged. The scan never fails because of the
provider, and the stored `generated_by` field records which path produced it.

---

## Data model

Eight tables. Seven are the specified set; `scan_indicators` normalises the
many-to-many between scans and indicators while recording *how* each indicator
was obtained.

```
     scans ──┬──< scan_evidence
             ├──< scan_feedback
             └──< scan_indicators >── extracted_indicators ──┐
                                             │               │
                                             └──< indicator_relationships >──┘

     community_reports        model_versions
     (standalone, moderated)  (mirrored from training metadata at startup)
```

### Portability

`GUID` and `UTCDateTime` are `TypeDecorator`s that use PostgreSQL's native
`uuid` and `timestamptz` where available and fall back to `CHAR(36)` and naive
datetimes on SQLite — so the same models and the same migration run on both.
Verified: the compose stack's PostgreSQL shows native `uuid` and
`timestamp with time zone` columns.

`UTCDateTime` exists because SQLite discards `tzinfo`, which otherwise yields
naive datetimes on read and breaks comparisons against aware values.

### Privacy by default

`STORE_RAW_CONTENT=false` is the default. A scan then persists:

- derived **evidence** (codes, labels, weights)
- extracted **indicators** (domains, phones, …)
- a **240-character preview** — a history list is useless without it
- a **salted fingerprint** of the normalised text

The message body itself is analysed in memory and discarded. Screenshots are
never written to disk. The fingerprint is salted so stored hashes cannot be used
to confirm a guessed message by recomputing it offline.

---

## The intelligence graph

Built in `app/services/graph_service.py` from stored rows only. Nothing is
synthesised at read time.

**Every edge carries a type and a plain-language note.** The `shares_fingerprint`
edge, for example, is described as *"these messages normalise to the same
template; this says nothing about who sent them"*.

**There is deliberately no "same actor" edge.** Shared infrastructure and shared
templates are measurable string facts. Common ownership is an *attribution*
claim this evidence cannot support, so the graph does not make it — and the
legend says so, which the test suite asserts.

Campaign detection works through the fingerprint: `normalize_for_fingerprint`
folds digit runs and whitespace, so two SMS differing only in amount and phone
number collapse to the same fingerprint node and visibly link.

`worst_verdict` on an indicator is a **styling hint** derived from scans that
referenced it. It is not a reputation score and never drives a verdict — the
node detail panel says this in words.

---

## Frontend

React 18 + TypeScript (strict) + Vite + Tailwind + TanStack Query.

**`UntrustedText`** is the single component for rendering attacker-controlled
content. React escapes interpolated children anyway, so its real purpose is to
make the decision *explicit and greppable*: auditing "is any untrusted value
rendered unsafely?" reduces to searching for `dangerouslySetInnerHTML` (there is
none) and checking these call sites cover the rest. It also replaces control
characters — the bidirectional overrides especially, which can make a hostile URL
*display* reversed so the visible text no longer matches the destination.

**Honesty carried into the UI.** `risk_score` and `model_confidence` are rendered
as separate labelled figures with tooltips explaining each.
`INSUFFICIENT_EVIDENCE` draws no gauge arc. Evidence cards show
observation-vs-inference, source, and signed weight. Settings shows measured
held-out metrics or the words "not trained".

**Charts.** Palettes were run through the data-viz validator against the chart
surface rather than eyeballed. Chart *fills* use different steps from text
because the two have different contrast jobs — text must clear text-contrast
requirements as ink, fills must sit in the lightness band a dark surface needs.
Identity never rests on colour alone: the time series has a legend,
distributions are labelled rows. No dual-axis chart anywhere.

**Performance.** Route-level code splitting keeps Recharts (397 kB) and React
Flow (135 kB) out of the initial bundle. First load is ~102 kB gzipped.

---

## Trust boundaries

```
  ┌─ UNTRUSTED ───────────────────────────────────────────────────┐
  │  submitted URLs · SMS · emails · screenshots · OCR output     │
  │  extracted indicators · community reports · X-Forwarded-For   │
  └───────────────────────────────────────────────────────────────┘
                              │
     ┌────────────────────────┼────────────────────────┐
     ▼                        ▼                        ▼
  parsed with             never executed,          rendered only via
  regex / stdlib          fetched or rendered      UntrustedText
  size-capped             as markup                (control chars stripped)
     │                        │                        │
     ▼                        ▼                        ▼
  ┌─ TRUSTED ─────────────────────────────────────────────────────┐
  │  evidence codes · weights · verdicts · model metadata         │
  │  — all generated by SCAMX's own code                          │
  └───────────────────────────────────────────────────────────────┘
```

Threat-by-threat controls are in [docs/SECURITY.md](docs/SECURITY.md). The
short version:

| Threat | Control |
|---|---|
| SSRF | No fetch of submitted URLs, ever. The extension additionally refuses private, loopback, link-local and cloud-metadata hosts before transmitting. |
| Prompt injection | Scanned content is confined to a labelled data field; output is schema- and grounding-validated. |
| XSS | No `dangerouslySetInnerHTML`; `UntrustedText` everywhere; strict CSP. |
| SQL injection | Parameterised SQLAlchemy only; no string-built SQL. |
| Decompression bombs | Pillow `MAX_IMAGE_PIXELS` plus explicit dimension and pixel ceilings before decode. |
| MIME confusion | Declared content type is checked, then the real format is taken from Pillow's own detection. |
| CSV injection | Export prefixes any cell starting `=`, `+`, `-`, `@` with an apostrophe. |
| Resource exhaustion | Chunked upload reads with a hard ceiling; per-client sliding-window rate limits. |

---

## Decisions and their alternatives

| Decision | Alternative rejected | Why |
|---|---|---|
| Sync SQLAlchemy | Async | FastAPI runs sync endpoints in a threadpool; async buys nothing here and complicates Alembic and the test suite. |
| Custom rate limiter | `slowapi` | Its decorator rebinds the endpoint's `__globals__`, so under `from __future__ import annotations` FastAPI cannot resolve `UploadFile` on upload routes. A dependency composes instead of wrapping — and drops a dependency. |
| HistGradientBoosting | Random forest | Better AUC (0.877 vs 0.867) at **1.3 MiB instead of 94 MiB**, which matters because the artifact is committed. |
| Permutation importance | Impurity importance | Measures what the model relies on to *generalise*, on held-out data, and works for every estimator type. |
| Threshold tuned to ~10% FPR | Default 0.5 | At 0.5 the FPR is 0.160: roughly one wrong warning in six. Trust is lost faster by false alarms than by a missed detection the user never learns about. |
| Deterministic explainer as default | LLM-first | Reproducible, offline, zero-cost, and every claim traceable. The LLM is an optional rewrite of the same evidence. |
| Artifacts committed | Train on first run | A fresh clone has working models in 1.7 MiB. Training needs a 110 MiB download. |
| Enums as `str`, not DB enums | PostgreSQL `ENUM` | Scam categories grow; adding one must not need a migration. |
