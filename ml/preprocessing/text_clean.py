"""Re-export of the canonical text normaliser.

The implementation lives in `backend/app/analyzers/text_normalize.py` so that a
persisted vectoriser can be unpickled by the API without importing `ml/`.
Training code imports it from here purely for readability.
"""
from __future__ import annotations

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.analyzers.text_normalize import normalize_message  # noqa: E402,F401

__all__ = ["normalize_message"]
