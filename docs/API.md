# API reference

Base path `/api/v1`. Interactive docs at `/docs` (Swagger) and `/redoc`.
OpenAPI schema at `/openapi.json`.

## What this API will and will not tell you

- **URL analysis is passive.** No HTTP request is ever made to a submitted
  address. Findings describe the URL string and its domain name, never the
  content of the page.
- **No external enrichment.** No WHOIS, DNS, certificate, blocklist or
  reputation lookup. If a response states a fact, it came from the submitted
  content or from SCAMX's own local brand reference.
- **`risk_score` and `model_confidence` are different quantities.** The first is
  a 0–100 composite from a documented weighting; the second is a classifier's own
  probability. Neither is a calibrated likelihood of fraud.
- **Evidence is typed.** Each item is an `observation` (a fact about the input)
  or an `inference` (SCAMX's interpretation), and names its `source`.
- **Metrics are measured.** Figures under `/models/status` come from held-out
  test splits recorded at training time.
- **Community reports are not verdicts.** They record that a user reported
  something. Only a report an operator has **verified** (token-gated, see
  `PATCH /reports/{id}`) is read by the risk engine — as one evidence item
  capped at 10 points, on scans made afterwards. No existing verdict is ever
  rewritten.

## Errors

Every error has the same shape:

```json
{ "error": { "code": "validation_error", "message": "…", "details": null } }
```

| Code | HTTP | Meaning |
|---|---|---|
| `validation_error` | 422 | Request failed schema validation |
| `unauthorized` | 401 | Missing or wrong `X-Moderation-Token` |
| `not_found` | 404 | No such resource |
| `payload_too_large` | 413 | Upload exceeds `MAX_UPLOAD_BYTES` |
| `unsupported_media_type` | 415 | Declared content type not accepted |
| `rate_limited` | 429 | Includes `details.retry_after_seconds` |
| `capability_unavailable` | 503 | Feature not configured in this deployment |

## Rate limits

| Bucket | Default | Configure with |
|---|---|---|
| Scan endpoints | `30/minute` per client | `RATE_LIMIT_SCAN` |
| Report creation | `10/minute` per client | `RATE_LIMIT_REPORT` |
| Everything else | `120/minute` per client | `RATE_LIMIT_DEFAULT` |

Sliding window, per client address, per bucket — exhausting the scan budget
never blocks reads.

---

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Component status |
| GET | `/config/public` | Non-secret config for clients |
| GET | `/models/status` | Trained models and measured metrics |
| GET | `/models/history` | Every recorded model version, with its metrics and serving status |
| GET | `/analytics/overview` | Dashboard aggregates |
| POST | `/scans/url` | Scan a URL |
| POST | `/scans/website` | Domain-level framing of the same analysis |
| POST | `/scans/sms` | Scan an SMS or chat message |
| POST | `/scans/email` | Scan a pasted email |
| POST | `/scans/email/file` | Scan an uploaded `.eml` |
| POST | `/scans/screenshot` | OCR an image and classify the text |
| GET | `/scans` | List scans, filtered and paginated |
| GET | `/scans/{id}` | One investigation |
| GET | `/scans/{id}/timeline` | Chronological record around one investigation |
| POST | `/scans/{id}/feedback` | Report whether a verdict was right |
| DELETE | `/scans/{id}` | Delete a scan and its derived data |
| GET | `/intelligence/graph` | Evidence-backed indicator graph |
| GET | `/intelligence/indicators/{kind}/{value}` | Scans referencing one indicator |
| POST | `/reports` | Report a suspicious indicator |
| GET | `/reports` | List community reports |
| PATCH | `/reports/{id}` | Moderate a report (requires `X-Moderation-Token`) |

---

### `GET /health`

```bash
curl -s localhost:8000/api/v1/health
```

```json
{
  "status": "ok",
  "version": "1.0.0",
  "environment": "development",
  "database": "ok",
  "models": { "url_phishing": true, "text_scam": true },
  "ocr": true,
  "checks": {
    "database": "connected (sqlite)",
    "url_model": "loaded",
    "text_model": "loaded",
    "ocr": "available",
    "llm_explanations": "not configured - using deterministic explanations"
  }
}
```

Only the database makes the service unhealthy. Missing models or OCR degrade
features — the app still works and labels affected scans `heuristic_only`.

---

### `POST /scans/url`

```bash
curl -s -X POST localhost:8000/api/v1/scans/url \
  -H 'Content-Type: application/json' \
  -d '{"url": "http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33"}'
```

| Field | Type | Notes |
|---|---|---|
| `url` | string, 3–2048 | Missing scheme is treated as `http://`, never `https://` |
| `is_demo` | bool | Marks as demo data; excluded from analytics totals |

Abridged response:

```json
{
  "id": "25de4e37-aec4-433a-9e89-3ca07e1602c5",
  "created_at": "2026-11-27T09:51:40.123456+00:00",
  "scan_type": "url",
  "verdict": "DANGEROUS",
  "risk_score": 91,
  "model_confidence": 0.9995,
  "heuristic_only": false,
  "scam_category": "credential_phishing",
  "input_preview": "http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33",
  "model_name": "url-hgb",
  "model_version": "1.0.0",
  "engine_version": "1.0.0",
  "duration_ms": 43,
  "evidence": [
    {
      "code": "domain.brand_token_mismatch",
      "label": "Hostname borrows the State Bank of India name",
      "detail": "The brand token 'sbi' appears in the domain, but the registered domain is 'sbi-kyc-verify.tk', which is not an official State Bank of India domain.",
      "kind": "observation",
      "source": "parser",
      "severity": "high",
      "weight": 32.0
    },
    {
      "code": "url.no_https",
      "label": "Link does not use HTTPS",
      "detail": "Traffic to this address is unencrypted… Note that HTTPS would not make the site trustworthy either — certificates are free and most phishing sites have one — so SCAMX treats the scheme as context and assigns it no risk weight.",
      "kind": "observation",
      "source": "parser",
      "severity": "info",
      "weight": 0.0
    }
  ],
  "explanation": {
    "summary": "This shows multiple strong signs of a scam. Do not interact with it. The clearest problem with the link sbi-kyc-verify.tk: Hostname borrows the State Bank of India name. …",
    "suspicious_indicators": ["Hostname borrows the State Bank of India name", "…"],
    "supporting_evidence": ["…"],
    "risk_factors": ["…"],
    "benign_factors": [],
    "uncertainty": [
      "SCAMX analyses only the content you submitted. It does not visit links, look up domain registration, or consult external threat feeds, so it cannot confirm what a page actually contains.",
      "The risk score of 91/100 is a ranking aid from SCAMX's documented weighting, not a probability."
    ],
    "recommended_actions": ["Do not click any link, call any number, or reply to the sender.", "…"],
    "possible_scam_category": "Credential phishing",
    "generated_by": "deterministic",
    "explainer_version": "1.0.0"
  },
  "analysis_detail": {
    "url_features": { "url_length": 52, "num_subdomains": 0, "…": "…" },
    "domain_dna": {
      "registered_domain": "sbi-kyc-verify.tk",
      "is_allowlisted": false,
      "impersonated_brand": "State Bank of India",
      "brand_matches": [{ "brand": "State Bank of India", "kind": "token", "similarity": 1.0, "matched_on": "sbi", "detail": "…" }]
    },
    "score_breakdown": { "brand_impersonation": 32.0, "model": 40.0, "url_hosting": 7.0, "url_structure": 12.0, "_total": 91.0, "_score": 91.0 },
    "passive_only": true
  },
  "indicators": [
    { "kind": "domain", "value": "sbi-kyc-verify.tk", "relationship_type": "references_domain", "evidence_note": "This scan analysed content referencing the domain 'sbi-kyc-verify.tk'.", "occurrence_count": 3, "worst_verdict": "DANGEROUS" }
  ]
}
```

**Reading `score_breakdown`.** Keys are evidence families, values are their
capped contributions. `model` is capped at 40 against a DANGEROUS threshold of
60 — so a classifier cannot escalate a verdict alone. `_total` is the pre-clamp
sum; `_score` is the final 0–100 value.

**Verdicts.** `SAFE` 0–24 · `SUSPICIOUS` 25–59 · `DANGEROUS` 60–100 ·
`INSUFFICIENT_EVIDENCE` not scored. The last is **not** a synonym for SAFE and
clients must not render it as one.

---

### `POST /scans/sms`

```bash
curl -s -X POST localhost:8000/api/v1/scans/sms \
  -H 'Content-Type: application/json' \
  -d '{"text": "Dear Customer, your SBI KYC is pending. Account will be BLOCKED today. Update at http://sbi-kyc-verify.tk/update"}'
```

`text`: 1 to `MAX_TEXT_LENGTH` (default 20,000) characters.

Same response shape. Every URL in the message is analysed with the full URL
pipeline, so a clean message carrying a phishing link still escalates.

`analysis_detail.model_probability_is_spam_not_fraud` is named that way
deliberately: the text model predicts P(unsolicited bulk), not P(fraud).

---

### `POST /scans/email` and `/scans/email/file`

```bash
# pasted
curl -s -X POST localhost:8000/api/v1/scans/email \
  -H 'Content-Type: application/json' -d '{"content": "From: …"}'

# uploaded .eml
curl -s -X POST localhost:8000/api/v1/scans/email/file \
  -F 'file=@phish.eml;type=message/rfc822'
```

Full RFC 822 source additionally enables header analysis:

```json
"authenticity": {
  "display_name_spoof": true,
  "display_name_claimed_domain": "sbi.co.in",
  "reply_to_mismatch": true,
  "return_path_mismatch": false,
  "auth_results_claimed": { "spf": "fail", "dkim": "none", "dmarc": "fail" },
  "has_auth_results_header": true,
  "link_text_mismatches": [
    { "displayed": "https://onlinesbi.sbi/login", "actual": "http://sbi-secure-verify.tk/login" }
  ]
}
```

`auth_results_claimed` is **what the header says**, not a verification — SCAMX
performs no DNS lookup, and that header is forgeable in a message that was never
delivered. Attachments are never decoded; only declared names and content types
are reported.

A body-only paste still gets full text and link analysis, and the response's
`uncertainty` says sender authenticity could not be assessed.

---

### `POST /scans/screenshot`

```bash
curl -s -X POST localhost:8000/api/v1/scans/screenshot \
  -F 'file=@shot.png;type=image/png'
```

| Field | Notes |
|---|---|
| `file` | PNG, JPEG or WebP. Up to `MAX_UPLOAD_BYTES` (default 5 MiB) |
| `confirmed_text` | Optional. Classify this text instead of the OCR output |
| `is_demo` | Optional |

```json
{
  "ocr": {
    "available": true, "success": true,
    "text": "SBI ALERT\nDear Customer, your KYC verification is\n…",
    "mean_confidence": 95.25, "word_count": 27,
    "image_format": "PNG", "width": 900, "height": 460,
    "error": null, "unavailable_reason": null, "notes": []
  },
  "scan": { "…": "a full ScanDetail, or null" },
  "next_step": "Review the extracted text. If OCR misread anything, resubmit with `confirmed_text` to re-analyse the corrected version."
}
```

**Two-step by design.** `ocr` is always present; `scan` is `null` when no text
was found, so a client can show the problem instead of a verdict based on
nothing. Resubmit with `confirmed_text` after the user reviews it — a misread
link changes the analysis completely.

`mean_confidence` is Tesseract's per-word recognition confidence. **It is not a
scam score.** The image is processed in memory and not stored.

---

### `GET /scans`

| Parameter | Default | Notes |
|---|---|---|
| `limit` / `offset` | 25 / 0 | `limit` max 100 |
| `scan_type` | — | `url`, `sms`, `email`, `screenshot`, `website` |
| `verdict` | — | `SAFE`, `SUSPICIOUS`, `DANGEROUS`, `INSUFFICIENT_EVIDENCE` |
| `category` | — | Scam category code |
| `search` | — | Substring of `input_preview`; parameterised, max 200 chars |
| `include_demo` | `true` | Set `false` to exclude demo rows |

```json
{ "items": [ { "…": "ScanSummary" } ], "total": 42, "limit": 25, "offset": 0, "has_more": true }
```

`input_preview` is **untrusted, attacker-controlled text**. Render it as text,
never as markup.

---

### `GET /intelligence/graph`

| Parameter | Default | Notes |
|---|---|---|
| `node_limit` | 300 | 10–1000 |
| `include_demo` | `true` | |
| `kind` | — | Repeatable indicator-kind filter |
| `search` | — | Substring of indicator values |
| `scan_id` | — | Restrict to one investigation |
| `min_occurrences` | 1 | ≥2 shows only indicators spanning multiple scans |

```json
{
  "nodes": [
    { "id": "domain:sbi-kyc-verify.tk", "type": "domain", "label": "sbi-kyc-verify.tk",
      "risk_hint": "dangerous", "occurrence_count": 3, "scan_id": null,
      "detail": { "worst_verdict": "DANGEROUS",
                  "worst_verdict_meaning": "The highest verdict assigned to any scan that referenced this indicator. A styling hint, not a reputation score." } }
  ],
  "edges": [
    { "id": "…", "source": "scan:…", "target": "domain:sbi-kyc-verify.tk",
      "relationship": "references_domain",
      "evidence_note": "This scan analysed content referencing the domain 'sbi-kyc-verify.tk'.",
      "confidence": null }
  ],
  "truncated": false, "node_limit": 300, "includes_demo_data": true,
  "relationship_legend": { "references_domain": "…", "shares_fingerprint": "…" }
}
```

Relationship types: `contains_url`, `references_domain`, `mentions_phone`,
`mentions_email`, `resembles_brand`, `shares_fingerprint`, `reported_in`,
`classified_as`.

**There is no "same attacker" relationship.** Shared templates and shared
infrastructure are measurable; common ownership is an attribution claim this
evidence cannot support. `relationship_legend` explains each edge in words and is
worth rendering.

---

### `GET /scans/{id}/timeline`

```json
{
  "scan_id": "…",
  "events": [
    { "at": "2026-11-27T14:32:09Z", "type": "indicator_seen_before",
      "title": "Domain first seen by this deployment",
      "detail": "In an earlier url scan (verdict DANGEROUS). 2 scans referenced it before this one.",
      "indicator_kind": "domain", "indicator_value": "sbi-kyc-verify.tk",
      "related_scan_id": "…", "related_is_demo": true, "verdict": "DANGEROUS",
      "is_current_scan": false },
    { "at": "2026-11-27T14:32:10Z", "type": "scan_analysed",
      "title": "This sms scan was analysed", "is_current_scan": true, "…": "…" }
  ],
  "note": "Built only from this deployment's own records. …"
}
```

Event types, merged in time order: `indicator_seen_before` / `indicator_seen_after`
(the earliest earlier and latest later scan sharing a domain, link, phone,
address or **message template** — brand and category nodes are excluded as
noise), `report_filed` / `report_moderated` (community reports on those
indicators), `scan_analysed` (this scan) and `feedback`. Every event is a stored
row. "First seen" means first seen *by this deployment*. `indicator_value` is
untrusted and is never interpolated into `title` or `detail`.

---

### `POST /reports`

```bash
curl -s -X POST localhost:8000/api/v1/reports \
  -H 'Content-Type: application/json' \
  -d '{"indicator_kind":"domain","indicator_value":"sbi-kyc-verify.tk","category":"kyc_impersonation"}'
```

Created as `pending`. Resubmitting the same indicator — in any form; values are
normalised, so a full URL and a bare domain collapse together — increments
`report_count` on the original rather than creating a row.

Every response carries a `disclaimer` worded for the report's status. For a
pending report:

> Community reports are unverified user submissions. They do not establish that
> an indicator is malicious and never change a scan verdict.

Abuse control: 10/minute per client (`RATE_LIMIT_REPORT`), 50/day, keyed on a
salted hash of the client address. The raw address is never stored.

---

### `PATCH /reports/{id}`

```bash
curl -s -X PATCH localhost:8000/api/v1/reports/<id> \
  -H 'Content-Type: application/json' \
  -H "X-Moderation-Token: $MODERATION_TOKEN" \
  -d '{"status":"verified","note":"Matches a known KYC template"}'
```

`status` is `verified`, `rejected` or `pending` (reversible). `duplicate` is
assigned by deduplication only and cannot be set by hand. Sets `moderated_at`
and `moderation_note`.

| Situation | Response |
|---|---|
| `MODERATION_TOKEN` unset (the default) | `503 capability_unavailable` — moderation is **off** |
| Header missing or wrong | `401 unauthorized` (constant-time comparison) |
| Unknown id | `404 not_found` |

**What verification does.** New scans whose indicators match a verified report
— the URL itself, its registered domain, a phone number in any formatting, or an
email address or its domain — receive one `community.verified_report` evidence
item: `source: community`, `kind: observation`, weight 10, the full cap of the
`community` family. Further matches are listed at weight 0. Because 10 is below
the SAFE ceiling (24), a verified report cannot flag an otherwise clean input on
its own; it corroborates. Pending, rejected and duplicate reports are never
read.

---

### `GET /models/status`

```json
{
  "models": [
    {
      "kind": "url_phishing", "available": true, "name": "url-hgb", "version": "1.0.0",
      "algorithm": "HistGradientBoostingClassifier",
      "predicts": "P(URL structure resembles known-malicious URLs). Structural only - the page was never fetched.",
      "training_rows": 113627, "test_rows": 32639,
      "split_strategy": "GroupShuffleSplit over registered domain (no shared domains)",
      "decision_threshold": 0.623,
      "metrics": { "precision": 0.8422, "recall": 0.6552, "f1": 0.737, "roc_auc": 0.8766,
                   "false_positive_rate": 0.097,
                   "confusion_matrix": { "true_negative": 16463, "false_positive": 1769,
                                         "false_negative": 4968, "true_positive": 9439 } },
      "limitations": ["Training URLs carry no scheme, so HTTPS presence contributes nothing to the model.", "…"]
    }
  ],
  "any_available": true,
  "note": "All figures are measured on held-out test splits by the scripts in ml/training. …"
}
```

An untrained model returns `"metrics": null` with `unavailable_reason` set.
**SCAMX never substitutes a placeholder figure** — clients should display "not
trained" rather than a zero.

---

### `GET /models/history`

```json
{
  "versions": [
    { "kind": "url_phishing", "name": "url-hgb", "version": "1.0.0",
      "algorithm": "HistGradientBoostingClassifier",
      "trained_at": "2026-11-27T09:10:18.819560Z",
      "artifact_path": "url_phishing_v1.0.0.joblib", "artifact_present": true,
      "training_rows": 113627, "test_rows": 32639,
      "metrics": { "precision": 0.8422, "recall": 0.6552, "…": "…",
                   "decision_threshold": 0.623,
                   "split_strategy": "GroupShuffleSplit over registered domain (no shared domains)" },
      "is_active": true }
  ],
  "note": "Figures from different versions are only comparable when they were measured on the same test split; …"
}
```

Backed by the `model_versions` table, which the backend fills at startup from
each `<kind>_v<version>.metadata.json` sidecar the training scripts wrote.
Metrics are copied verbatim. `is_active` is true only for the version the
registry is actually **serving** — not merely the one the pointer file names, so
an artifact that failed to load is never reported active. Rows outlive their
artifact files (`artifact_present: false`), so retraining never erases the
record of what ran before.

---

### `GET /config/public`

Non-secret configuration: risk bands, scan types, the 14 scam categories with
descriptions, limits, capabilities, and the privacy notice.

Contains **no** API key, salt or database URL — asserted by
`test_public_config_exposes_no_secrets`.

---

### `GET /analytics/overview`

| Parameter | Default |
|---|---|
| `days` | 14 (1–90) |

Every figure is an aggregate over **this deployment's own scans**. Demo rows are
counted separately in `demo_scans_excluded` and excluded from totals. The
response carries `data_scope`, which states this — SCAMX displays no global or
third-party threat statistics anywhere.
