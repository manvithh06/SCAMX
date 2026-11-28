# SCAMX backend image.
#
# Multi-stage so the runtime layer carries no build toolchain. Tesseract and its
# English language data are installed here, so OCR works in the container
# without the host setup script.
FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY backend/requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install -r requirements.txt


FROM python:3.11-slim AS runtime

# tesseract-ocr-eng/-hin/-kan carry the English, Hindi and Kannada data; libgomp1 is needed by
# scikit-learn's HistGradientBoosting at inference time.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        tesseract-ocr-eng \
        tesseract-ocr-hin \
        tesseract-ocr-kan \
        libgomp1 \
        curl \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/backend \
    OMP_THREAD_LIMIT=1 \
    # The distro package installs language data here, so the app's own
    # tessdata directory is not needed in the container.
    TESSDATA_PREFIX=/usr/share/tesseract-ocr/5/tessdata

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

# Only what the service needs at runtime: the app, its migrations, and the
# trained artifacts. The ml/ training code and datasets are deliberately absent.
COPY backend/ /app/backend/
COPY ml/artifacts/ /app/ml/artifacts/

# Run as a non-root user.
RUN useradd --create-home --uid 10001 scamx \
    && mkdir -p /app/data \
    && chown -R scamx:scamx /app
USER scamx

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

# Migrations run before the server so a fresh volume is usable immediately.
CMD ["sh", "-c", "cd /app/backend && alembic upgrade head && cd /app && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
