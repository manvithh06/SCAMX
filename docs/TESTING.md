# Testing

Three suites, 361 tests. Output below is real, from the current tree.

```bash
.venv/bin/python -m pytest          # backend     285
cd frontend && npm test             # frontend     58
node --test extension/test/         # extension    12
```

---

## Backend — 285 tests

```
$ .venv/bin/python -m pytest -q
285 passed, 1 warning in 7.09s
```

The single warning is an upstream `anyio` deprecation inside Starlette's
`TestClient`, not SCAMX code.

| File | Tests | Covers |
|---|---|---|
Counts are per file as pytest reports them (parametrised cases counted
individually).

| File | Tests | Covers |
|---|---|---|
| `test_url_features.py` | 23 | Feature extraction, public-suffix parsing, malformed-input regressions |
| `test_domain_dna.py` | 15 | Allowlist, brand tokens, typosquats, homoglyph folding, mixed scripts |
| `test_text_analysis.py` | 23 | Rule signals, negation handling, all 14 categories, spam-vs-fraud |
| `test_extractors.py` | 15 | URL/phone/email/UPI extraction, fingerprinting, previews |
| `test_risk_engine.py` | 26 | **The integrity properties** — see below |
| `test_explainer.py` | 11 | Deterministic output, grounding validation, LLM rejection |
| `test_api_scans.py` | 32 | Every endpoint end to end against a real database |
| `test_graph_and_reports.py` | 14 | Graph construction, edge semantics, report creation, analytics |
| `test_rate_limit.py` | 16 | Sliding window, per-client and per-bucket isolation |
| `test_moderation.py` | 13 | Token gate (off / 401 / constant-time), state transitions, verified-only trust boundary into the risk engine |
| `test_retention.py` | 12 | Deletion recounts shared indicators and drops orphans; purge window, demo and verified-report exemptions, dry run, self-healing |
| `test_model_versions.py` | 9 | Metrics copied verbatim, active = serving, history outlives artifacts, malformed sidecars skipped |
| `test_timeline.py` | 8 | Chronology, shared domain and template, reports and moderation, feedback, untrusted values kept out of titles |
| `test_ai_analysis.py` | 17 | AI analyst: provider config and model defaults, generation and caching, evidence and fenced excerpt in the prompt, rejection of claimed lookups and non-JSON, second opinions, Hindi summary; shouting rule case-sensitivity |
| `test_multilingual.py` | 51 | Hindi, Kannada and romanised-Hindi corpus verdicts, language detection, native digits, post-verb negation, English model not applied to native script, Hindi screenshot OCR |

### The tests that matter most

These encode the product's guarantees. If one fails, a claim in the README has
become false.

```
test_model_alone_cannot_reach_dangerous           a classifier cannot escalate alone
test_model_cap_is_below_the_dangerous_band        structural proof, input-independent
test_inference_only_evidence_cannot_escalate      a severe verdict needs a checkable fact
test_single_family_is_capped_at_suspicious        one family cannot escalate, however heavy
test_conflict_caps_dangerous_down_to_suspicious   contradiction → uncertainty
test_conflict_raises_safe_up_to_suspicious        …from either direction
test_insufficient_evidence_is_distinct_from_safe  "unknown" is not "clean"
test_risk_score_and_model_confidence_stay_separate
test_legitimate_otp_sms_is_not_flagged            the headline false positive
test_marketing_sms_is_not_treated_as_fraud        spam ≠ fraud
test_email_display_text_decoy_does_not_earn_trust_credit
test_raw_content_is_not_persisted_by_default      privacy default is real
test_public_config_exposes_no_secrets
test_search_filter_is_parameterised               SQL injection
test_report_does_not_affect_a_scan_verdict        community reports are not evidence
test_pending_and_rejected_reports_never_reach_a_scan   …until an operator verifies them
test_verified_report_alone_cannot_flag_a_clean_url     …and even then they only corroborate
test_missing_or_wrong_token_is_refused            moderation cannot be self-served
test_worst_verdict_is_recomputed_when_the_worst_scan_goes   deletion keeps the graph honest
test_graph_has_no_shared_ownership_relationship   no attribution claims
test_out_of_distribution_text_model_does_not_argue_for_safety
```

### Isolation

`tests/conftest.py` points `DATABASE_URL` at a fresh temp SQLite file *before*
settings are imported, so tests never touch a developer's `scamx.db`. Rate
limits are raised for functional tests; the limiter has its own suite.

---

## Frontend — 64 tests

```
$ npm test
 ✓ src/test/UntrustedText.test.tsx          (7 tests)
 ✓ src/test/EvidenceCard.test.tsx           (5 tests)
 ✓ src/test/InvestigationTimeline.test.tsx  (3 tests)
 ✓ src/test/Verdict.test.tsx               (12 tests)
 ✓ src/test/CommunityReports.test.tsx       (5 tests)
 ✓ src/test/pages.test.tsx                 (26 tests)

 Test Files  6 passed (6)
      Tests  64 passed (64)
```

| File | Covers |
|---|---|
| `UntrustedText.test.tsx` | Markup in content never becomes an element; bidi overrides replaced |
| `Verdict.test.tsx` | Score and confidence stay separate; INSUFFICIENT_EVIDENCE draws no arc |
| `EvidenceCard.test.tsx` | Observation/inference labels, signed weights, source badges |
| `pages.test.tsx` | Every page renders against mocked API; honest empty and error states |
| `CommunityReports.test.tsx` | Report submission payload; moderation token sent **only** as a header; no moderation calls when disabled; refused-token message |
| `InvestigationTimeline.test.tsx` | Chronological rendering and click-through; bidi characters neutralised; "new to this deployment" wording |

Page tests also assert that specific honesty statements are still present —
"does not visit links", "does not display global", "not trained", "reserved
example domain". If someone deletes a disclaimer, a test fails.

Two jsdom gaps are polyfilled in `src/test/setup.ts`: `ResizeObserver` (Recharts)
and `matchMedia`. These are environment gaps, not stubs of SCAMX behaviour.

---

## Extension — 12 tests

```
$ node --test extension/test/
ℹ tests 12
ℹ pass 12
ℹ fail 0
```

These guard the **privacy boundary** — the rules deciding whether a URL leaves
the browser at all. A regression here is a privacy bug.

```
public https pages are eligible
non-http schemes are never sent              chrome://, file://, data:, javascript:
private, loopback and link-local hosts are never sent
public addresses just outside the private ranges remain eligible   172.15 / 172.32
cloud metadata endpoints are never sent      169.254.169.254, metadata.google.internal
skip-listed hosts and their subdomains are not sent
the backend is never scanned by itself
a malformed backend URL does not block scanning
garbage input is rejected rather than throwing
cache returns stored values and expires them
cache evicts the oldest entry at capacity
cache can be cleared, as it is when the backend changes
```

---

## Static checks

```bash
cd frontend && npx tsc -b --noEmit   # TypeScript strict, noUnusedLocals — clean
cd frontend && npm run build         # production build — succeeds
```

---

## Verified by running, not by test

Some claims are only meaningful if the thing actually runs. These were each
checked manually and the results are in the commit history:

| Claim | How it was verified |
|---|---|
| Backend starts | `./scripts/devserver.sh start` → health reports models loaded, OCR available |
| Frontend starts | `npm run dev` → serves, and `/api` proxies through to a real scan |
| Migrations apply | `alembic upgrade head` → 9 tables, 25 indexes; `downgrade base` → clean; re-upgrade → 9 tables |
| OCR works | Generated screenshot → 95.25% mean confidence, URL extracted intact |
| PostgreSQL works | Compose stack → native `uuid` and `timestamptz` columns, scans persisted |
| Docker Compose works | Full stack up; scan, OCR and graph all exercised through nginx |
| Security headers present | `curl -I` → CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Rate limiting works | 34 rapid scans → 25 × 200 then 9 × 429 with `retry_after_seconds` |
| Upload validation works | `.txt` → 415; a non-image named `.png` → in-band OCR error, no scan |
| No secret leakage | `/config/public` asserted free of the salt, key and database URL |
| Compose refuses weak config | `docker compose config` without `FINGERPRINT_SALT` → hard error |

---

## Gaps

Stated rather than implied:

- **No Playwright/E2E suite.** Page tests render real components against mocked
  HTTP, so they catch render and wiring errors but not real browser behaviour.
- **No load testing.** Per-scan latency is recorded (median 9 ms locally) but
  concurrency limits are unmeasured.
- **Extension UI untested.** The privacy logic is covered; `popup.js` and
  `options.js` DOM code is not, as it needs a browser harness.
- **Rule-engine accuracy unmeasured.** Behaviour is asserted; precision and
  recall are not, for want of a labelled Indian scam corpus. See
  [MODELS.md](MODELS.md#what-is-not-measured).
