# Models: training, evaluation and limits

Every figure here was produced by the scripts in `ml/training/` on held-out test
data and is stored in `ml/artifacts/*.metadata.json`. The API reads its reported
numbers from those files, so the metrics in the UI always describe the model
actually loaded. Nothing in this document is estimated.

## Contents

- [Reproducing everything](#reproducing-everything)
- [Model 1 — URL phishing](#model-1--url-phishing)
- [Model 2 — Text scam likelihood](#model-2--text-scam-likelihood)
- [The rule engine is not a model](#the-rule-engine-is-not-a-model)
- [What is not measured](#what-is-not-measured)

---

## Reproducing everything

```bash
.venv/bin/python ml/scripts/download_datasets.py    # ~110 MiB, public sources
.venv/bin/python ml/training/train_url_model.py     # ~40 s
.venv/bin/python ml/training/train_text_model.py    # ~2 s
```

Both scripts are seeded (`--seed`, default 42) and deterministic. Each writes
three files:

| File | Purpose |
|---|---|
| `<kind>_v<version>.joblib` | the fitted pipeline, scaler/vectoriser included |
| `<kind>_v<version>.metadata.json` | metrics, splits, importances, error analysis, limitations |
| `<kind>_active.json` | pointer the API loads, so a rollback is a one-line change |

At startup the backend mirrors every `.metadata.json` into the `model_versions`
table (metrics copied verbatim) and marks the version it is actually serving.
`GET /api/v1/models/history` and the Settings page's *Version history* table
read it, so earlier versions stay on record after a retrain or rollback — even
once their artifact files are deleted.

The scaler and vectoriser live **inside** the persisted `Pipeline`, so
preprocessing cannot drift away from the model it was fitted with.

---

## Model 1 — URL phishing

### What it predicts

**P(this URL's *structure* resembles known-malicious URLs).**

Structural only. The page is never fetched, so the model has no knowledge of
content, forms, certificates or hosting. A structurally unremarkable URL on a
compromised legitimate site is invisible to it — see the false negatives below.

### Data

`url_data_mega_deep_learning.csv` — 194,798 URLs labelled benign/malicious,
class-balanced. After de-duplication and parse validation: **167,514 rows**.

Two properties make it usable:

1. **Both classes contain full paths** (98.3% and 94.2%). A corpus pairing
   full phishing URLs against bare benign *domains* would teach the model
   "has a path ⇒ malicious" — an artefact, not a signal.
2. **It is balanced**, so accuracy is meaningful without reweighting.

One property constrains it: **the URLs carry no scheme.** `has_https` is
therefore constant in training and the model learns nothing from it. This
happens to align with a design rule — HTTPS is not a safety signal — so the risk
engine handles scheme as transparent context with weight exactly zero.

2,994 rows (1.8%) were dropped as unparseable. Inspecting them showed genuinely
malformed entries (`comdisneyana/novelty`, `vegasinsider.com../nfl/...`), so
rejecting them is correct rather than lossy.

### Leakage controls

**This is the part that makes the numbers differ from published figures.**

```
                  ┌──────────────────────────────────────────┐
                  │  63,224 distinct registered domains      │
                  └──────────────────┬───────────────────────┘
                                     │ GroupShuffleSplit
          ┌──────────────────────────┼──────────────────────────┐
          ▼                          ▼                          ▼
    train 113,627              val 21,248                test 32,639
          └──────── no registered domain appears in two splits ─────────┘
```

Asserted in the training script, not merely intended:

```python
overlap = set(groups[train_idx]) & set(groups[test_idx])
assert not overlap, f"domain leakage between train and test: {list(overlap)[:5]}"
```

A **random URL split** — the usual approach — puts `paypal-secure-login.tk` in
train 40 times and then scores the model on its 41st path. The model memorises
the hostname and reports 95%+ accuracy that does not survive a domain it has
never seen. Grouping by registered domain removes that entirely.

Also controlled: the scaler is fitted on the training split only (it lives in the
Pipeline), and every feature is a property of the URL string with no
target-derived values.

### Algorithm

`HistGradientBoostingClassifier` (400 iterations, 63 leaves, L2 = 1.0) over 29
features, inside a `StandardScaler` pipeline.

Chosen by comparison on the same domain-disjoint split:

| Candidate | Test AUC | Artifact size |
|---|---|---|
| **HistGradientBoosting** | **0.877** | **1.3 MiB** |
| Random forest (120 × depth 14) | 0.867 | 7.9 MiB |
| Random forest (300 × depth 24) | 0.870 | 94.2 MiB |
| Logistic regression | 0.797 | 1 KiB |

Size mattered: the artifact is committed so a fresh clone has working models.
94 MiB for 0.007 less AUC was not a trade worth making.

### Operating point

At the default 0.5 threshold the false-positive rate is **0.160** — roughly one
wrong warning in six. Trust is lost faster by false alarms than by a missed
detection the user never learns about, so the flagging threshold is selected on
the **validation** split to hold FPR near 10%, and test metrics are reported
there.

| | @ 0.50 | @ 0.623 (shipped) |
|---|---|---|
| Precision | 0.787 | **0.842** |
| Recall | 0.745 | **0.655** |
| F1 | 0.765 | **0.737** |
| FPR | 0.160 | **0.097** |

ROC-AUC is **0.877** (threshold-independent). Accuracy at the shipped threshold
is 0.794.

The API consumes the **continuous probability**, not the binary decision; the
threshold only gates whether the "model flagged this URL" evidence item is
emitted.

### Confusion matrix (32,639 held-out URLs, threshold 0.623)

|  | predicted benign | predicted malicious |
|---|---|---|
| **actually benign** | 16,463 | 1,769 |
| **actually malicious** | 4,968 | 9,439 |

### What the model relies on

Permutation importance — the drop in ROC-AUC when a feature is shuffled —
measured on held-out validation data, which is what the model needs to
*generalise* rather than what it memorised in training.

| Feature | AUC drop |
|---|---|
| `num_path_segments` | 0.0765 ± 0.0015 |
| `path_length` | 0.0578 ± 0.0017 |
| `url_length` | 0.0541 ± 0.0021 |
| `tld_length` | 0.0422 ± 0.0020 |
| `registered_domain_length` | 0.0337 ± 0.0020 |
| `query_length` | 0.0316 ± 0.0011 |
| `num_suspicious_chars` | 0.0299 ± 0.0006 |
| `num_suspicious_keywords` | 0.0284 ± 0.0013 |

Length and path complexity dominate. This is worth being sceptical about: those
are *weak, generic* signals, and their dominance is part of why recall is only
0.655.

### Error analysis

**False positives** — benign URLs the model flagged, most confident first:

```
p=0.998   59.67.75.205/video
p=0.998   163.26.1.47/deputy
p=0.998   homelandsecuritynewswire.com/ad/redirect/51271/t359
p=0.996   yourcialis.top/purchase-cialis
p=0.995   54.153.106.92/topic/India
```

A clear pattern: **bare-IP hosts**. The model learned that IP-hosted URLs are
usually malicious, which is a reasonable prior and the same signal our heuristic
uses — but legitimate IP-hosted content exists, and the model is extremely
confident when wrong. The redirect URL and the pharmacy-on-`.top` are arguably
mislabelled in the corpus rather than model errors.

**False negatives** — malicious URLs the model missed:

```
p=0.002   amw.com/family/ask-john-walsh-how-can-i-tell-if-a-child-has-been-abused
p=0.002   hmi.edu/shrinkingly/search.php?keywords=91601&fid0=8528011
p=0.006   www1.biz/latest/xxx-porn-movie.avi.exe
p=0.008   llel.com/plugins/u7S2Ghu9010313/.../www.santandernet.com.br/
p=0.009   imc.org/atom-protocol/mail-archive/msg01158.html
```

This is the structural ceiling. `amw.com` and `hmi.edu` are ordinary domains
with ordinary paths — these are almost certainly **compromised legitimate sites**,
and no amount of URL-string analysis can detect that. The `.avi.exe`
double-extension and the embedded `santandernet.com.br` are cases our *rules*
catch while the model does not, which is precisely why the risk engine runs both.

### Limitations (as recorded in the artifact)

- Training URLs carry no scheme, so HTTPS presence contributes nothing.
- The corpus skews non-Indian and toward older campaigns; performance on current
  India-specific lures is **unmeasured**.
- Probabilities are **not calibrated**. Treat the output as a ranking signal.
- Metrics are measured on domain-disjoint URLs from the *same corpus*, which is
  still optimistic relative to live traffic.
- Accuracy is materially lower than commonly quoted figures because those use
  random URL splits. Grouping by domain removes the memorisation; 0.877 is the
  honest number.

---

## Model 2 — Text scam likelihood

### What it predicts — read this before using the output

**P(unsolicited bulk message), i.e. P(spam). NOT P(fraud).**

It is trained on the UCI SMS Spam Collection, whose labels are `ham` and `spam`.
Marketing blasts and fraud attempts both count as `spam` there. A high score
means "looks like unsolicited bulk sending", which includes an entirely
legitimate sale announcement.

SCAMX never presents this as a fraud score. The risk engine requires
**fraud-category cues** from the rule engine before any text verdict escalates:

| Model score | Fraud cues? | Evidence emitted | Weight |
|---|---|---|---|
| ≥ 0.5 | yes | `model.text_bulk_with_fraud_cues` | +10 … +30 |
| ≥ 0.5 | no | `model.text_bulk_only` | **+6 only** |
| < 0.5 | no | `model.text_below_threshold` | −6 … 0 |
| < 0.5 | **yes** | `model.text_out_of_distribution` | **0** |

That last row was added deliberately. On the digital-arrest demo message the
model scores **0.28** and was pulling the risk score *down*. Its training corpus
contains no law-enforcement-impersonation script, so letting it argue for safety
about a pattern it cannot represent is worse than ignoring it. The weight is
zeroed and the mismatch is surfaced as evidence rather than hidden.

### Data and splits

UCI SMS Spam Collection: 5,574 English SMS. After removing 414 exact duplicates
(which would otherwise leak across the split): **5,158 messages**
(4,516 ham / 642 spam).

Stratified split: train 3,507 · validation 619 · test 1,032. Duplicates are
removed *before* splitting; the vectoriser is fitted on the training split only.

### Algorithm

```
TfidfVectorizer(preprocessor=normalize_message, ngram_range=(1,2),
                min_df=2, max_df=0.9, sublinear_tf=True, max_features=50_000)
  → CalibratedClassifierCV(LogisticRegression(C=4.0, class_weight='balanced'),
                           method='sigmoid', cv=5)
```

Vocabulary: 8,624 terms.

`normalize_message` replaces high-cardinality tokens with class placeholders —
`__url__`, `__phone__`, `__money__`, `__num__`, `__email__`. Without it, TF-IDF
spends capacity on one-off phone numbers and learns specific strings instead of
the *shape* of a scam ("a link plus an amount plus a deadline").

### Results (1,032 held-out messages)

| Metric | Value |
|---|---|
| Accuracy | 0.986 |
| Precision | 0.975 |
| Recall | 0.914 |
| F1 | 0.944 |
| ROC-AUC | 0.998 |
| **False-positive rate** | **0.003** |
| False-negative rate | 0.086 |

|  | predicted ham | predicted spam |
|---|---|---|
| **actually ham** | 901 | 3 |
| **actually spam** | 11 | 117 |

Three false positives out of 904 ham messages. That low FPR is what lets the
model contribute at all to a consumer-facing verdict.

### Most informative terms

| Spam-indicative | Ham-indicative |
|---|---|
| `__num__`, `__phone__`, `to __num__`, `__url__` | `my`, `me`, `but`, `gt`, `lt` |
| `text`, `call`, `call __phone__`, `free`, `txt` | `ok`, `got`, `can`, `then`, `at` |
| `reply`, `your` | `that`, `lt gt` |

Exactly what you would hope: spam is characterised by *instructions and
contact details* (call, text, reply, a number, a link), ham by *first-person
conversation* (my, me, but, ok). The model learned structure, not vocabulary
trivia. (`lt`/`gt` are artefacts of HTML-escaped `<>` in the corpus.)

### Error analysis

**False positives** — ham scored as spam (all three):

```
p=0.950   , ow u dey.i paid 60,400thousad.i told  u would call .
p=0.795   HEY DAS COOL... IKNOW ALL 2 WELLDA PERIL OF STUDENTFINANCIAL CRISIS!SPK 2 U L8R.
p=0.617   Your bill at 3 is £33.65 so thats not bad!
```

All three are heavily abbreviated, shouty, or mention an amount — the surface
features of bulk messaging. Reasonable confusions, and only three of them.

**False negatives** — spam scored as ham:

```
p=0.033   Hi this is Amy, we will be sending you a free phone number in a couple of days...
p=0.039   dating:i have had two of these. Only started after i sent a text to talk sport radio...
p=0.158   Babe: U want me dont u baby! Im nasty and have a thing 4 filthyguys...
```

These are written in a deliberately conversational, first-person register —
precisely the signal the model uses to recognise ham. That is a genuine blind
spot for a bag-of-words model and the strongest argument for the DistilBERT swap
the pipeline is structured to accept.

### Limitations (as recorded in the artifact)

- Labels are spam/ham, **not** fraud/legitimate.
- The corpus is ~2011-era UK/Singapore SMS. It contains **no** UPI, KYC,
  digital-arrest or Indian-courier lures. Those are covered by the rule engine,
  whose coverage is **not** measured by these metrics.
- **No Hindi or Kannada training data.** The pipeline accepts other languages but
  accuracy on them is unmeasured and assumed poor.
- Messages under ~25 characters carry little signal; the risk engine returns
  INSUFFICIENT_EVIDENCE rather than guessing.

---

## The rule engine is not a model

The 14-category taxonomy and 15 weighted text rules in
`backend/app/analyzers/` are **expert-written patterns**, not learned. They carry
no accuracy figure because none has been measured against a labelled Indian
scam corpus — no such public corpus was available.

This is the most significant gap in the project, and it is deliberate that it is
stated rather than papered over with a number.

What *is* verified: 175 backend tests assert the behaviour of each rule,
including the false-positive cases that matter most (a legitimate OTP, a
transaction receipt, a marketing SMS), and the 19-case demo corpus in
`scripts/seed_demo.py` exercises all 14 categories with known-correct expected
verdicts. That is behavioural verification on a hand-built set — useful, and
**not** the same thing as a measured precision/recall.

To close it properly: collect and label a corpus of real Indian scam SMS, then
report precision and recall per category the same way the two models do.

---

## What is not measured

Stated so no reader infers coverage that does not exist.

| Not measured | Why | What would fix it |
|---|---|---|
| Rule-engine precision/recall | No labelled Indian scam corpus available | Collect and label one; report per category |
| Hindi / Kannada performance | No training or test data | Add per-language cue sets and a labelled test set |
| Live-traffic performance | Metrics are same-corpus held-out | Prospective evaluation on real incoming reports |
| Risk-score calibration | Weights are expert-assigned, not fitted | Fit weights against labelled outcomes; report a reliability curve |
| Email header analysis | Rule-based; no labelled email corpus used | Evaluate against a labelled phishing-email set |
| OCR accuracy | Tesseract's own confidence is reported per scan, not aggregated | Measure character error rate on a labelled screenshot set |
| End-to-end verdict accuracy | Would need labelled multi-modal scans | Build a labelled evaluation set across all five input types |
