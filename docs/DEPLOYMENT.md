# Deployment

## Options at a glance

| | Local dev | Docker Compose | Split deployment |
|---|---|---|---|
| Database | SQLite | PostgreSQL 16 | Managed PostgreSQL |
| Setup | 2 commands | 1 command | Platform-specific |
| OCR | `scripts/setup_ocr.sh` | in the image | needs `tesseract-ocr-eng` |
| Best for | development | demo, self-hosting | production |

---

## Local development

```bash
cp .env.example .env
python3.11 -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
./scripts/setup_ocr.sh
(cd backend && ../.venv/bin/alembic upgrade head)
./scripts/devserver.sh start                 # http://localhost:8000

cd frontend && npm install && npm run dev    # http://localhost:5173
```

`scripts/devserver.sh` takes `start|stop|restart|status|logs` and uses a pidfile
— a `pkill` pattern broad enough to match uvicorn also matches the shell command
containing it, which kills the caller instead of the server.

Override the port on both sides:

```bash
SCAMX_PORT=8077 ./scripts/devserver.sh start
VITE_API_PROXY_TARGET=http://127.0.0.1:8077 npm run dev
```

A relative `sqlite:///./scamx.db` resolves against the **repository root**, so
the app and Alembic always use the same file regardless of working directory.

---

## Docker Compose

```bash
cp .env.example .env
# Set POSTGRES_PASSWORD and FINGERPRINT_SALT — compose refuses to start without them
docker compose up --build
```

Everything is served from `http://localhost:8080` (change with `FRONTEND_PORT`).

```
          :8080
            │
   ┌────────▼─────────┐        ┌──────────────┐       ┌──────────┐
   │ frontend (nginx) │ /api/  │ backend      │       │ postgres │
   │ SPA + proxy      ├───────▶│ not published├──────▶│ volume   │
   └──────────────────┘        └──────────────┘       └──────────┘
```

The backend is **not published to the host**. nginx proxies `/api` to it on the
internal network, giving one entry point and no CORS. The frontend bundle is
built with an empty `VITE_API_BASE_URL`, so **no backend hostname is baked into
the JavaScript**.

### Verified

The stack was run end to end before this was written:

| Check | Result |
|---|---|
| Alembic on start | revision `80d71a92fd4e`, 9 tables |
| Column types | native `uuid` and `timestamp with time zone` |
| Health through nginx | `{"status":"ok","database":"connected (postgresql)"}` |
| Models | both loaded in-container |
| OCR | 95.25% mean confidence, from distro `tessdata` |
| Scan + graph | persisted and served from PostgreSQL |
| Security headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| SPA deep link | `/investigations/<id>` → 200 |
| Missing secrets | `docker compose config` → hard error |

### Images

| Image | Size | Notes |
|---|---|---|
| `scamx-backend` | 1.05 GB | scikit-learn, numpy, pandas, Tesseract. Non-root uid 10001 |
| `scamx-frontend` | 79.8 MB | nginx + static bundle |

The backend image contains the app, its migrations and `ml/artifacts/` — the
training code and datasets are deliberately excluded.

### Useful commands

```bash
docker compose logs -f backend
docker compose exec db psql -U scamx -d scamx
docker compose exec backend sh -c 'cd /app/backend && alembic current'
docker compose down          # keep the volume
docker compose down -v       # delete the database
```

---

## Environment variables

Full annotated list in [`.env.example`](../.env.example). The ones that matter:

### Required in production

| Variable | Why |
|---|---|
| `FINGERPRINT_SALT` | Without a unique value, stored fingerprints can be confirmed by recomputing a guessed message offline. Logged as a warning at startup if left default. |
| `POSTGRES_PASSWORD` | Compose refuses to start without it |
| `ALLOWED_HOSTS` | Set to real hostnames if the API is exposed directly |
| `CORS_ORIGINS` | Only the origins that should reach the API |

### Behaviour

| Variable | Default | Effect |
|---|---|---|
| `SCAMX_ENV` | `development` | `production` enables host checking and disables dev schema auto-create |
| `DATABASE_URL` | `sqlite:///./scamx.db` | Relative SQLite paths resolve against the repo root |
| `RATE_LIMIT_SCAN` | `30/minute` | Per client, per bucket |
| `RATE_LIMIT_REPORT` | `10/minute` | Community report submissions per client |
| `MAX_UPLOAD_BYTES` | `5242880` | Keep nginx's `client_max_body_size` above it |
| `MAX_TEXT_LENGTH` | `20000` | Characters per text scan |

### Privacy

| Variable | Default | Effect |
|---|---|---|
| `STORE_RAW_CONTENT` | `false` | `true` persists full message bodies |
| `STORE_SCREENSHOTS` | `false` | |
| `RETENTION_DAYS` | `90` | `0` keeps indefinitely |
| `RETENTION_SWEEP_INTERVAL_HOURS` | `24` | How often the backend purges expired data (also once at startup). `0` disables the in-process sweep |

### Optional capabilities

| Variable | Default | Effect when unset |
|---|---|---|
| `OCR_ENABLED` | `true` | Screenshot scanning reports OCR unavailable with a reason |
| `TESSDATA_PREFIX` | `./backend/data/tessdata` | — |
| `ML_ARTIFACTS_DIR` | `./ml/artifacts` | Missing models → heuristic-only scans |
| `LLM_PROVIDER` | `none` | Deterministic explanations (the default, fully featured) |
| `LLM_API_KEY` | — | Required for the LLM path. **Never** reaches the frontend bundle |
| `MODERATION_TOKEN` | — | Report moderation is **disabled**; every report stays pending. Set a long random value to enable it (`python -c "import secrets; print(secrets.token_urlsafe(32))"`) |

**Nothing breaks when an optional capability is absent.** Each degrades a
feature, reports why through `/health` and `/config/public`, and the UI shows the
reason.

---

## Split deployment

### Backend

```bash
pip install -r backend/requirements.txt
apt install tesseract-ocr tesseract-ocr-eng    # or omit and set OCR_ENABLED=false
cd backend && alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers \
  --forwarded-allow-ips='*' --workers 4
```

Needs `PYTHONPATH` to include `backend/`, and `ml/artifacts/` present at
`ML_ARTIFACTS_DIR`.

With multiple workers, remember the rate limiter is per-process — enforce limits
at the proxy.

### Frontend (Vercel, Netlify, any static host)

| Setting | Value |
|---|---|
| Root directory | `frontend` |
| Build command | `npm run build` |
| Output directory | `dist` |
| Node version | 20+ |

Then either:

- **Proxy `/api`** to the backend at the edge and leave `VITE_API_BASE_URL`
  empty — same-origin, no CORS. Preferred.
- Or set `VITE_API_BASE_URL=https://api.example.com` and add that origin to the
  backend's `CORS_ORIGINS`.

Configure the host to rewrite unknown paths to `/index.html`, or client routes
like `/investigations/<id>` will 404 on refresh.

---

## Operations

### Health

`GET /api/v1/health` returns `ok` or `degraded`. **Only the database makes it
degraded** — missing models or OCR degrade features, not the service, so do not
gate your load balancer on them. The `checks` object names each component's
actual state.

### Backups

```bash
docker compose exec -T db pg_dump -U scamx scamx | gzip > scamx-$(date +%F).sql.gz
```

What is irreplaceable: scans, evidence, indicators, reports. Model artifacts are
in git and datasets are re-downloadable.

### Retention

The backend enforces `RETENTION_DAYS` itself: a sweep runs at startup and then
every `RETENTION_SWEEP_INTERVAL_HOURS`. `/health` reports the last sweep under
`checks.retention`.

| Removed once past the window | Kept |
|---|---|
| Non-demo scans, with evidence, feedback and indicator links | Demo scans (fictional; managed by `seed_demo.py --clear`) |
| Indicators no remaining scan references | Indicators other scans still reference — **recounted** |
| `pending` and `rejected` community reports | `verified` reports (an operator's decision; moderate them to remove) |

Shared indicators are not just kept: their `occurrence_count`, `worst_verdict`
and first/last-seen are recomputed from the scans that remain, so the graph never
shows "seen in 3 scans, DANGEROUS" for scans that no longer exist. The same code
path serves `DELETE /scans/{id}` and the demo seeder.

To run retention from an external scheduler instead, set
`RETENTION_SWEEP_INTERVAL_HOURS=0` and schedule:

```bash
python scripts/purge_expired.py --dry-run   # preview counts
python scripts/purge_expired.py             # apply RETENTION_DAYS
python scripts/purge_expired.py --days 30   # one-off override
```

Several replicas each running the sweep is safe: deletes are idempotent.
**Do not** hand-run `DELETE FROM scans …` — it bypasses the indicator
recount. If one already has, the next sweep removes the orphaned indicators.

### Updating models

```bash
.venv/bin/python ml/training/train_url_model.py
```

Writes a new artifact plus `<kind>_active.json`, which the backend reads at
startup — restart to pick it up. Rolling back is editing that pointer. The
registry refuses an artifact whose recorded feature count disagrees with the
extractor rather than scoring garbage.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 400 on every request | `ALLOWED_HOSTS` too narrow in production. Set it, or `*` behind a trusted proxy |
| CORS errors in the browser | Add the frontend origin to `CORS_ORIGINS`, or serve the API same-origin |
| `models: {"url_phishing": false}` | `ML_ARTIFACTS_DIR` wrong, or artifacts absent. `/health` names the path it looked in |
| OCR unavailable | `/health` gives the reason. Usually the `tesseract` binary or missing `eng.traineddata` — run `scripts/setup_ocr.sh` |
| Alembic `NameError: app` | A migration referencing `app.db.base.GUID` lacks `import app.db.base`. The template adds it; older hand-written files may not |
| Security headers missing | nginx discards inherited `add_header` in any location declaring one. Include `snippets/security-headers.conf` in that location |
| Frontend 404 on refresh | SPA fallback not configured — rewrite unknown paths to `/index.html` |
| Rate limited unexpectedly | Behind a proxy that does not set `X-Forwarded-For`, every client looks like one address |
