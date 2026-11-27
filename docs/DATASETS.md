# Datasets

Every dataset used to train a shipped model is downloaded from a public source by
`ml/scripts/download_datasets.py`. Nothing is synthetic, and no file is modified
on the way in — preprocessing happens later in `ml/preprocessing` so the raw
inputs stay auditable.

```bash
.venv/bin/python ml/scripts/download_datasets.py              # all
.venv/bin/python ml/scripts/download_datasets.py --only url_labeled
.venv/bin/python ml/scripts/download_datasets.py --force      # re-download
```

Downloads land in `ml/datasets/raw/`, which is git-ignored (~110 MiB).

---

## 1. Labelled URL corpus — **used for training**

| | |
|---|---|
| **Key** | `url_labeled` |
| **File** | `url_labeled_mega.csv` (10.4 MiB) |
| **Source** | [incertum/cyber-matrix-ai](https://github.com/incertum/cyber-matrix-ai) → `Malicious-URL-Detection-Deep-Learning/data/url_data_mega_deep_learning.csv` |
| **Size** | 194,798 rows; 97,399 benign / 97,399 malicious |
| **Licence** | Apache-2.0 (repository licence) |

**Why this one.** Both classes contain full paths (98.3% benign, 94.2%
malicious). A corpus pairing full phishing URLs against bare benign *domains*
teaches the model "has a path ⇒ malicious", which is an artefact of the data
rather than a property of phishing.

**Caveats.**

- URLs carry **no scheme**, so `has_https` is constant in training and the model
  learns nothing from it.
- Provenance of the labels is not documented upstream. Spot-checking the model's
  confident false positives surfaced a few plausible mislabels
  (`homelandsecuritynewswire.com/ad/redirect/...`).
- Skews non-Indian and toward older campaigns.

---

## 2. UCI SMS Spam Collection — **used for training**

| | |
|---|---|
| **Key** | `sms_spam` |
| **File** | `SMSSpamCollection` (0.5 MiB) |
| **Source** | [UCI ML Repository, dataset 228](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) |
| **Size** | 5,574 SMS; 4,827 ham / 747 spam |
| **Licence** | CC BY 4.0 |
| **Citation** | Almeida, T.A., Gómez Hidalgo, J.M., Yamakami, A. (2011). *Contributions to the Study of SMS Spam Filtering: New Collection and Results.* ACM DOCENG'11. |

**Caveats — these shape what the model can claim.**

- Labels are **spam/ham, not fraud/legitimate.** Marketing and fraud are both
  `spam`, which is why the model's output is treated as P(spam) throughout.
- Collected around **2011** from UK and Singapore sources.
- Contains **no** UPI, KYC, digital-arrest or Indian-courier lures. Those
  patterns are covered by the rule engine, whose coverage is *not* measured by
  this model's metrics.
- English only.

---

## 3. Active phishing URLs — **not used for training**

| | |
|---|---|
| **Key** | `phishing_hosts` |
| **File** | `phishing-links-ACTIVE.txt` (62.8 MiB, 789,054 URLs) |
| **Source** | [mitchellkrogza/Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database) |
| **Licence** | MIT |

Downloaded for an independent host-level generalisation check. **Deliberately
not used for training**: it contains only malicious URLs, so pairing it with a
benign source of a different shape would reintroduce exactly the structural
artefact dataset 1 avoids.

---

## 4. Cisco Umbrella top 1M — **not used for training**

| | |
|---|---|
| **Key** | `top_domains` |
| **File** | `top-1m.csv` (34.4 MiB) |
| **Source** | [Cisco Umbrella Popularity List](https://s3-us-west-1.amazonaws.com/umbrella-static/index.html) |
| **Licence** | Free for research use, per Cisco's terms |

**Popularity is not safety.** Compromised popular sites are common. This is a
sanity corpus and the benign side of the host-level check — it is **never** used
as a safety allowlist, and the trusted-brand allowlist in
`backend/app/analyzers/data/brands.json` is a separate, hand-curated 36-brand
reference.

---

## Not a dataset: the demo corpus

`scripts/seed_demo.py` contains 19 **fictional** inputs with documented expected
verdicts. Every scan runs through the real pipeline — no verdict is hardcoded.

It is a **behavioural fixture**, not an evaluation set:

- it is hand-built and small,
- it was written alongside the rules it exercises,
- so it demonstrates and regression-guards behaviour, and measures nothing.

No accuracy figure anywhere in SCAMX is derived from it.

---

## Not a dataset: the brand reference

`backend/app/analyzers/data/brands.json` — 36 brands, 56 legitimate domains,
hand-curated with an Indian-banking focus. Read at startup and not compiled in,
so it can be extended without a code change.

It is a **curated reference, not a registry**: absence from it means "unknown to
SCAMX", never "suspicious". A domain on it earns benign evidence for a standalone
URL scan only — a trusted link *inside* a message earns nothing, because scam
messages routinely include one to look credible.

---

## Adding a dataset

1. Add a `Source` entry to `SOURCES` in `ml/scripts/download_datasets.py` with a
   `description` naming the real caveats.
2. Document it here: source, size, licence, citation, and what it **cannot**
   support.
3. If it feeds a model, state the leakage control in `docs/MODELS.md` and assert
   it in the training script — `train_url_model.py` asserts domain disjointness
   rather than merely intending it.
