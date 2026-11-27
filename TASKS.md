# TASKS — feature completion checklist

Status key: **✅ done and verified** · **◐ partial, gap stated** · **○ not built**

Nothing is marked done unless it was exercised against the running system.
Where something is partial, the gap is named rather than rounded up.

---

## Quality gates

The 15 gates from the project brief.

| # | Gate | Status | Evidence |
|---|---|---|---|
| 1 | Frontend starts | ✅ | Vite serves on :5173; `/api` proxy reaches the backend; production build succeeds |
| 2 | Backend starts | ✅ | `devserver.sh start` → health reports both models loaded, OCR available |
| 3 | Migrations apply | ✅ | `upgrade head` → 9 tables / 25 indexes; `downgrade base` → clean; re-upgrade → 9 tables. Also verified on PostgreSQL in Docker. Second migration `b3c19e4a7d21` verified up → down → up with `alembic check` reporting no drift on SQLite **and** PostgreSQL 16; moderation, retention, timeline and model history exercised live against PostgreSQL |
| 4 | URL gets a grounded verdict | ✅ | `DANGEROUS 91`, 5 evidence items, each with code/kind/source/weight |
| 5 | SMS and email return structured evidence | ✅ | SMS 10 evidence + 5 indicators; email surfaces 4 independent header findings |
| 6 | OCR extracts from a test screenshot | ✅ | 95.25% mean confidence, URL preserved intact; works in-container too |
| 7 | Investigations persist and appear in history | ✅ | `test_scan_is_persisted_and_retrievable`, plus list filters and pagination |
| 8 | Risk classification deterministic and testable | ✅ | Pure function, no I/O; 25 tests including the integrity properties |
| 9 | Graph reflects stored evidence | ✅ | Every node and edge is a DB row; `test_every_edge_declares_a_relationship_and_an_explanation` |
| 10 | Dashboard loads real backend data | ✅ | Aggregates only this deployment's scans; demo rows excluded and counted separately |
| 11 | Missing LLM credentials do not break the app | ✅ | `LLM_PROVIDER=none` is the **default**; deterministic explainer is the reference path |
| 12 | Tests run | ✅ | 217 backend + 58 frontend + 12 extension = **287 passing** |
| 13 | Docker Compose starts the services | ✅ | Full stack verified on PostgreSQL — see [DEPLOYMENT.md](docs/DEPLOYMENT.md#verified) |
| 14 | README setup instructions accurate | ✅ | Followed from a clean clone |
| 15 | No fake stats or invented accuracy | ✅ | All metrics read from training metadata; untrained → `metrics: null` and "not trained" in the UI |

---

## Features

### 1 · Universal scanner ✅

| | |
|---|---|
| URL mode | ✅ parsing, 29 features, model + heuristics |
| SMS mode | ✅ rules, 14 categories, embedded-link analysis |
| Email mode | ✅ paste or `.eml` upload, header authenticity |
| Screenshot mode | ✅ OCR with a user review step |
| Website mode | ✅ passive domain framing |
| Input validation | ✅ Pydantic + per-mode limits |
| Real progress states | ✅ stages named per mode, stops on the last — never claims completion |
| 4 verdicts incl. INSUFFICIENT_EVIDENCE | ✅ |
| Score grounded in a documented algorithm | ✅ [ARCHITECTURE.md](ARCHITECTURE.md#the-risk-engine-in-full) |
| Confidence separate from score | ✅ distinct fields, distinct UI, asserted by tests |
| Evidence cards + recommendations | ✅ |
| Persisted history | ✅ |
| Copy / export reports | ✅ plain-text report, CSV export with formula-injection guard |

### 2 · URL phishing detector ✅

All 14 specified features extracted (29 total), with a trained classifier plus
transparent heuristics. Training, evaluation and inference scripts all present.

- ✅ **HTTPS is never treated as safety** — weight is exactly zero, and the
  evidence card explains why
- ✅ **New domains are not treated as malicious** — no WHOIS lookup exists, so no
  age claim is made
- ✅ Real public dataset via a documented download script
- ✅ Demo fixture is clearly labelled and **never** used to produce a metric
- ✅ Heuristic-only fallback, labelled as such

### 3 · SMS and email scam detection ✅

TF-IDF + logistic regression, modular enough to swap in DistilBERT. All 10
specified pattern groups covered by the 14-category taxonomy.

- ✅ **Spam, fraud and legitimate are three outcomes, not two.** Marketing SMS
  stays SAFE; `promotional_spam` is flagged `is_fraud=False`
- ✅ False positives handled via negation-aware matching and weighted benign
  evidence — a legitimate OTP, a receipt and a sale SMS all return SAFE
- ✅ Precision / recall / F1 / confusion matrix on held-out data
- ✅ No invented metrics

### 4 · Screenshot intelligence ✅

PNG/JPEG/WebP, size and type validation, secure decode, OCR, **editable** text
preview, URL and phone extraction, classification, evidence.

- ✅ Nothing embedded is ever executed; flattened to RGB, discarding EXIF/ICC
- ✅ Images not stored (`STORE_SCREENSHOTS=false` default)

### 5 · AI scam investigator ✅

Returns summary, suspicious indicators, supporting evidence, risk factors,
uncertainty, recommended action and possible category.

- ✅ Pydantic-validated structured output
- ✅ LLM constrained to supplied evidence; a validator **rejects** invented
  WHOIS, threat-feed or page-content claims
- ✅ Scanned content confined to a labelled data field, never the instruction
  channel
- ✅ Deterministic templates are the default and fully featured

### 6 · Website DNA analysis ✅

Public-suffix-aware parsing, brand similarity, homoglyph and punycode warnings,
suspicious path/query patterns.

- ✅ **Observed facts and inferred indicators are rendered in separate columns**
- ✅ No claim about page contents, ever
- ✅ SSRF impossible by construction — no fetch path exists
- ◐ Redirect, certificate and DNS/WHOIS enrichment **not implemented.** The brief
  allows them "only if safely obtained"; doing so safely needs a sandboxed
  fetcher that is out of scope here. The UI states the absence rather than
  implying the data

### 7 · Scam DNA intelligence graph ✅

React Flow over persisted evidence. All 6 specified edge types plus
`mentions_email` and `classified_as`.

- ✅ Node detail panels, filters, search, evidence tooltips, risk styling,
  click-through
- ✅ **No shared-ownership inference** — asserted by
  `test_graph_has_no_shared_ownership_relationship`
- ✅ Demo data labelled and separately filterable

### 8 · Before-you-click Chrome extension ✅

MV3, minimal permissions (`storage`, `tabs`), toolbar popup, options page,
in-page warning with proceed/go-back.

- ✅ **Off by default**; URL-only; user's own backend
- ✅ No page content, no credentials, no history collection
- ✅ Limitations documented prominently — including that recall is ~0.655, so a
  missing warning is **not** an all-clear, and that checks are asynchronous
- ✅ 12 tests on the privacy boundary
- ◐ Popup/options **DOM** code untested (needs a browser harness); the logic that
  decides what is transmitted is fully covered

### 9 · Scam simulator ✅

Three scenarios × six stages: lure → pressure → destination → ask → harm →
prevention, each with the psychological lever and how to break it.

- ✅ Every scenario labelled illustrative
- ✅ **Only RFC 2606 reserved domains** — asserted by a test that extracts every
  URL from the rendered page
- ✅ No operational attack instructions, no credential-collection mechanics

### 10 · Indian scam intelligence ✅

All 10 specified categories plus credential phishing, investment fraud, loan
fraud and promotional spam.

- ✅ English-first; structure accepts per-language cue sets
- ✅ **No multilingual claim** — Hindi/Kannada explicitly listed as unmeasured
- ✅ Realistic fictional examples, no real victim data

### 11 · Community reporting ✅

Indicator, category, timestamp, verification status, duplicate grouping,
optional context.

- ✅ **Unverified reports never establish maliciousness** — asserted by
  `test_report_does_not_affect_a_scan_verdict` and
  `test_pending_and_rejected_reports_never_reach_a_scan`
- ✅ Moderation states, normalised dedupe, per-client rate (`RATE_LIMIT_REPORT`)
  and daily caps, salted reporter hash
- ✅ **Report from the UI** — every domain/URL/email/phone indicator on an
  investigation has a Report action with category and reviewer note
- ✅ **Community reports tab** on `/reports` (`?tab=community`): status filter,
  pagination, status-specific disclaimer on every report
- ✅ **Operator moderation** — `PATCH /reports/{id}` gated by `MODERATION_TOKEN`
  (unset = disabled, 503; wrong token = 401, constant-time compare); verify /
  reject / return-to-pending with an operator note and `moderated_at`.
  Migration `b3c19e4a7d21` adds the column
- ✅ **Verified reports feed the risk engine, bounded** — one
  `community.verified_report` observation, capped at 10 (< SAFE ceiling 24, so
  it corroborates but cannot flag alone), matched on URL, registered domain,
  normalised phone, or email/email domain; future scans only, never rewriting
  history. 13 backend + 5 frontend tests
- ✅ Verified live: a lookalike banking URL went SUSPICIOUS 52 → DANGEROUS 62
  after its domain report was verified; no/wrong token → 401

### 12 · Risk engine ✅

| | |
|---|---|
| Combines ML, URL heuristics, NLP, evidence strength, conflicting benign evidence | ✅ |
| **Does not average unrelated probabilities** | ✅ signed, family-capped evidence sum |
| Score meaning and calibration limits documented | ✅ in code, docs and UI |
| INSUFFICIENT_EVIDENCE used where warranted | ✅ |
| Score and confidence kept distinct | ✅ |
| Structured evidence, not just a number | ✅ |
| Tests for contradictory signals and false positives | ✅ conflict gate tested from both directions |
| Verified threat intelligence | ◐ operator-verified community reports only (capped at 10, labelled `source: community`); no external feed is configured, so none is claimed |

---

## Backend API ✅

All 14 specified endpoints, plus `/scans/email/file`, `/scans/{id}` DELETE,
`/reports/{id}` PATCH (moderation), `/models/history`, `/scans/{id}/timeline`,
`/scans/{id}/feedback` and `/intelligence/indicators/{kind}/{value}`.

Schemas, pagination, input limits, CORS, rate limiting, safe file handling,
consistent errors, working OpenAPI. `/config/public` asserted free of secrets.

## Database ✅

All 7 specified tables plus `scan_indicators` (normalises the many-to-many and
records *how* each indicator was obtained). UUID ids, UTC timestamps, indexed
query fields, configurable retention, privacy-conscious defaults.

✅ `model_versions` is **populated**: at startup the backend mirrors each
training metadata sidecar (metrics verbatim) and flags the version actually
serving. `GET /models/history` and the Settings *Version history* table read it;
rows outlive deleted artifacts. 9 backend + 1 frontend tests; verified live
(both shipped v1.0.0 models recorded, serving, figures matching the sidecars).

✅ **Retention is enforced.** An in-process sweep runs at startup and every
`RETENTION_SWEEP_INTERVAL_HOURS` (default 24); `scripts/purge_expired.py`
(with `--dry-run`) serves external schedulers. Removes expired non-demo scans
and unmoderated/rejected reports; keeps verified reports and demo data. Last
sweep is reported in `/health`. Verified live and via 12 tests.

✅ **Deletion keeps the graph honest** (fixed a pre-existing bug):
`DELETE /scans/{id}` used to leave indicators with stale `occurrence_count`
and `worst_verdict`, and orphans once their last scan went. All deletion paths
— API, reaper, demo seeder — now share `retention_service.delete_scans`, which
recomputes aggregates from remaining links and removes orphans; the sweep also
heals orphans left by earlier versions.

## ML project structure ✅

All 8 specified directories. Reproducible seeded commands, documented
acquisition, leakage prevention **asserted in code**, train/val/test splits,
persisted feature pipeline, model versioning with an active pointer, metrics,
error analysis with real FP/FN examples, and a clear trained/untrained signal.

## Frontend components ✅

All 20 specified components present, including InvestigationTimeline. Sidebar, header with ⌘K palette,
UniversalScanPanel, per-mode inputs, ScreenshotUploader, RiskGauge,
ThreatVerdict, EvidenceCard, DomainIntelligencePanel, ScamGraph,
ScanHistoryTable, AnalyticsCharts, ScamSimulator, ExtensionStatus (in Settings),
SettingsPanel, EmptyState, ErrorBoundary, LoadingSkeleton.

✅ **InvestigationTimeline** is a real component on every investigation, backed
by `GET /scans/{id}/timeline`: earlier/later scans sharing a domain, link,
phone, address or message template; community reports filed and moderated on
those indicators; this scan; and feedback — all stored rows, in time order, with
click-through. States that "first seen" means first seen *by this deployment*.
8 backend + 3 frontend tests; verified live on the demo corpus.

## Security and privacy ✅

See [docs/SECURITY.md](docs/SECURITY.md). Prompt injection, XSS, SQL injection,
SSRF, oversized files, unsafe MIME, CSV injection, decompression bombs all
addressed. No secrets in the frontend bundle. CORS restricted. Privacy notice
and deletion controls present. No automatic external sharing.

○ **No authentication.** SCAMX is a single-tenant local/internal tool; the
deployment guide says to put it behind your own auth layer before exposing it.

## Documentation ✅

README, ARCHITECTURE, TASKS, and seven documents under `docs/` — MODELS,
DATASETS, API, DEMO, DEPLOYMENT, SECURITY, TESTING — plus the extension's own
README.

## Demo ✅

All 8 required elements, as 19 labelled fictional scans run through the real
pipeline: fictional bank SMS, lookalike URL, legitimate URL for false-positive
handling, phishing screenshot, investigation report, evidence-backed graph, scam
simulation, and a browser-extension warning. 5-minute script in
[docs/DEMO.md](docs/DEMO.md).

---

## Known gaps, consolidated

Collected here so nothing has to be inferred from a ◐.

| Gap | Why | What would close it |
|---|---|---|
| **Rule-engine accuracy unmeasured** | No public labelled Indian scam corpus | Collect and label one; report per-category precision/recall |
| No Hindi/Kannada evaluation | No training or test data | Add per-language cue sets and a labelled test set |
| No DNS / WHOIS / certificate enrichment | Needs a safe sandboxed fetcher | Build one with strict SSRF controls, or use a vetted API |
| No redirect following | Same | Sandboxed fetcher with a hop limit |
| No authentication | Single-tenant by design | Add an auth layer before any multi-user exposure |
| No E2E browser tests | Page tests mock HTTP | Playwright against the compose stack |
| Extension UI untested | Needs a browser harness | `@web/test-runner` or Playwright |
| Rate limiter is per-process | In-memory by design | Shared-store limiter, or enforce at the proxy |
| No load testing | Not attempted | k6 or Locust against the compose stack |
| `npm run lint` cannot run | ESLint 9+ is installed but no `eslint.config.*` exists | Add a flat config (typescript-eslint, react-hooks) |
| Ruff configured but not installed | `[tool.ruff]` is in `pyproject.toml`; `ruff` is absent from the venv and requirements | Add `ruff` to `backend/requirements-dev.txt` and run it in CI |
