"""Build URL feature matrices using the backend's canonical extractor.

Importing `app.analyzers.url_features` rather than reimplementing it is the
whole point: there is exactly one definition of what "URL length" or
"num_subdomains" means, so a model trained here behaves identically when the
API scores a live URL.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

# Make the backend package importable from the ml/ tree.
_BACKEND = Path(__file__).resolve().parents[2] / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.analyzers.url_features import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    extract_features,
)

__all__ = ["FEATURE_NAMES", "FEATURE_SCHEMA_VERSION", "build_matrix", "registered_domains"]


def build_matrix(urls: pd.Series) -> tuple[np.ndarray, np.ndarray]:
    """Vectorise a series of URL strings.

    Returns `(X, parse_ok)`. Rows where parsing failed are returned as zeros and
    flagged in `parse_ok` so the caller can drop them rather than train on
    silently-empty vectors.
    """
    rows: list[list[float]] = []
    ok: list[bool] = []
    for raw in urls.astype(str):
        feats = extract_features(raw)
        rows.append(feats.to_vector())
        ok.append(feats.parse_ok)
    return np.asarray(rows, dtype=np.float64), np.asarray(ok, dtype=bool)


def registered_domains(urls: pd.Series) -> np.ndarray:
    """Registered domain per URL, used as the grouping key for splitting.

    Splitting by domain (rather than at random) is what stops the model from
    memorising hostnames it will also be tested on.
    """
    out: list[str] = []
    for raw in urls.astype(str):
        feats = extract_features(raw)
        out.append(feats.registered_domain or feats.host or raw[:64])
    return np.asarray(out, dtype=object)
