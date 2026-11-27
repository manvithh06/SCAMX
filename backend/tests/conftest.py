"""Test fixtures.

Each test module gets an isolated SQLite file, created before the app imports
its settings, so tests never touch the developer's scamx.db.
"""
from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="scamx-tests-"))

# Must be set before `app.core.config` is imported anywhere.
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["SCAMX_ENV"] = "development"
os.environ["FINGERPRINT_SALT"] = "test-salt-not-a-real-secret"
os.environ["STORE_RAW_CONTENT"] = "false"
os.environ["LLM_PROVIDER"] = "none"
os.environ["LLM_API_KEY"] = ""
# Keep limits high so functional tests are not throttled; the limiter has its
# own dedicated test.
os.environ["RATE_LIMIT_SCAN"] = "10000/minute"
os.environ["RATE_LIMIT_DEFAULT"] = "10000/minute"
os.environ["RATE_LIMIT_REPORT"] = "10000/minute"
# The background reaper would race the tests' own fixtures; retention has
# dedicated tests that call the service directly.
os.environ["RETENTION_SWEEP_INTERVAL_HOURS"] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _schema() -> Iterator[None]:
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(app) as c:
        yield c


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parent


@pytest.fixture
def phishing_screenshot(fixtures_dir: Path) -> bytes:
    """A generated screenshot of a fictional phishing SMS.

    Generated rather than committed as a binary so the content is auditable and
    the test does not depend on an opaque blob.
    """
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (900, 420), "white")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("/usr/share/fonts/noto/NotoSans-Regular.ttf", 24)
        bold = ImageFont.truetype("/usr/share/fonts/noto/NotoSans-Bold.ttf", 26)
    except OSError:  # pragma: no cover - font layout varies by distro
        font = bold = ImageFont.load_default(size=24)

    draw.text((30, 24), "DEMO DATA - fictional message", font=font, fill="#777777")
    draw.text((30, 70), "SBI ALERT", font=bold, fill="black")
    lines = [
        "Dear Customer, your KYC verification is",
        "pending. Your account will be BLOCKED",
        "today. Update immediately at",
        "http://sbi-kyc-verify.tk/update",
        "or call 1800 123 4567 to avoid suspension.",
    ]
    y = 120
    for line in lines:
        draw.text((30, y), line, font=font, fill="black")
        y += 52

    import io

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
