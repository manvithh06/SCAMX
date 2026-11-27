"""Loading and serving trained model artifacts.

Design rules:

* **Never fail the request because a model is missing.** If an artifact is
  absent or unloadable, the registry reports `available=False` and the risk
  engine switches to transparent heuristics, labelling the scan heuristic-only.
* **Never invent a metric.** Every number exposed through `/models/status` is
  read from the metadata the training script wrote from held-out test data.
* **Load once.** Artifacts are loaded lazily on first use and cached for the
  process lifetime.
"""
from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.core.config import get_settings

logger = logging.getLogger(__name__)

URL_MODEL_KIND = "url_phishing"
TEXT_MODEL_KIND = "text_scam"


@dataclass(slots=True)
class LoadedModel:
    kind: str
    available: bool
    model: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)
    # Populated when the artifact is missing or failed to load.
    unavailable_reason: str | None = None

    @property
    def name(self) -> str:
        return str(self.metadata.get("name") or f"{self.kind}-unavailable")

    @property
    def version(self) -> str:
        return str(self.metadata.get("version") or "0")

    @property
    def threshold(self) -> float:
        try:
            return float(self.metadata.get("decision_threshold", 0.5))
        except (TypeError, ValueError):
            return 0.5

    def metric(self, name: str) -> float | None:
        """A measured test-split metric, or None when not recorded.

        Used to quote the model's real precision/recall in user-facing
        explanations instead of hardcoding a figure that a retrain would
        silently invalidate.
        """
        value = (self.metadata.get("metrics") or {}).get(name)
        try:
            return float(value) if value is not None else None
        except (TypeError, ValueError):
            return None


class ModelRegistry:
    """Thread-safe lazy loader for the trained artifacts."""

    def __init__(self, artifacts_dir: Path | None = None) -> None:
        settings = get_settings()
        self._dir = artifacts_dir or settings.artifacts_path
        self._cache: dict[str, LoadedModel] = {}
        self._lock = threading.Lock()

    # --- internals ---------------------------------------------------------
    def _resolve_artifact(self, kind: str) -> Path | None:
        """Find the active artifact for a model kind.

        Prefers the `<kind>_active.json` pointer written by training so that
        rolling a model back is a one-line change, and falls back to the
        highest-sorting versioned file.
        """
        pointer = self._dir / f"{kind}_active.json"
        if pointer.exists():
            try:
                data = json.loads(pointer.read_text(encoding="utf-8"))
                candidate = self._dir / str(data["artifact"])
                if candidate.exists():
                    return candidate
                logger.warning(
                    "Active pointer for %s references missing artifact %s", kind, candidate.name
                )
            except (OSError, ValueError, KeyError) as exc:
                logger.warning("Unreadable active pointer for %s: %s", kind, exc)

        matches = sorted(self._dir.glob(f"{kind}_v*.joblib"))
        return matches[-1] if matches else None

    def _load(self, kind: str) -> LoadedModel:
        path = self._resolve_artifact(kind)
        if path is None:
            reason = (
                f"No trained artifact found in {self._dir}. "
                f"Run: python ml/training/train_{'url' if kind == URL_MODEL_KIND else 'text'}_model.py"
            )
            logger.info("Model %s unavailable: %s", kind, reason)
            return LoadedModel(kind=kind, available=False, unavailable_reason=reason)

        try:
            # Imported here so that a broken/absent scikit-learn install degrades
            # to heuristic mode instead of preventing the app from starting.
            import joblib

            bundle = joblib.load(path)
            model = bundle["model"]
            metadata = bundle.get("metadata", {})
        except Exception as exc:  # noqa: BLE001 - any failure must degrade, not crash
            logger.exception("Failed to load model %s from %s", kind, path)
            return LoadedModel(
                kind=kind,
                available=False,
                unavailable_reason=f"Artifact {path.name} could not be loaded: {exc}",
            )

        logger.info(
            "Loaded %s model %s v%s from %s",
            kind,
            metadata.get("name", "?"),
            metadata.get("version", "?"),
            path.name,
        )
        return LoadedModel(kind=kind, available=True, model=model, metadata=metadata)

    def get(self, kind: str) -> LoadedModel:
        cached = self._cache.get(kind)
        if cached is not None:
            return cached
        with self._lock:
            cached = self._cache.get(kind)
            if cached is None:
                cached = self._load(kind)
                self._cache[kind] = cached
            return cached

    # --- inference ---------------------------------------------------------
    def predict_url(self, feature_vector: list[float]) -> tuple[float | None, LoadedModel]:
        """P(malicious) for one URL feature vector, or None when unavailable."""
        loaded = self.get(URL_MODEL_KIND)
        if not loaded.available:
            return None, loaded
        try:
            import numpy as np

            expected = loaded.metadata.get("feature_names")
            if expected and len(expected) != len(feature_vector):
                # Guards against a stale artifact trained on a different schema.
                logger.error(
                    "URL feature schema mismatch: artifact expects %d, got %d",
                    len(expected),
                    len(feature_vector),
                )
                return None, LoadedModel(
                    kind=URL_MODEL_KIND,
                    available=False,
                    unavailable_reason=(
                        "Trained artifact expects "
                        f"{len(expected)} features but the extractor produced "
                        f"{len(feature_vector)}. Retrain the URL model."
                    ),
                )
            proba = loaded.model.predict_proba(np.asarray([feature_vector], dtype=float))
            return float(proba[0][1]), loaded
        except Exception:  # noqa: BLE001
            logger.exception("URL inference failed")
            return None, loaded

    def predict_text(self, text: str) -> tuple[float | None, LoadedModel]:
        """P(spam / unsolicited bulk) for one message.

        This is NOT a fraud probability - see docs/MODELS.md. Callers must treat
        it as one signal among several.
        """
        loaded = self.get(TEXT_MODEL_KIND)
        if not loaded.available or not text.strip():
            return None, loaded
        try:
            proba = loaded.model.predict_proba([text])
            return float(proba[0][1]), loaded
        except Exception:  # noqa: BLE001
            logger.exception("Text inference failed")
            return None, loaded

    # --- status ------------------------------------------------------------
    def status(self) -> list[dict[str, Any]]:
        """Report for `GET /api/v1/models/status`.

        Metrics are echoed verbatim from training metadata. If a model is not
        trained, `metrics` is null rather than a placeholder.
        """
        out: list[dict[str, Any]] = []
        for kind in (URL_MODEL_KIND, TEXT_MODEL_KIND):
            loaded = self.get(kind)
            md = loaded.metadata
            out.append(
                {
                    "kind": kind,
                    "available": loaded.available,
                    "unavailable_reason": loaded.unavailable_reason,
                    "name": md.get("name"),
                    "version": md.get("version"),
                    "algorithm": md.get("algorithm"),
                    "trained_at": md.get("trained_at"),
                    "predicts": md.get("predicts"),
                    "dataset_description": md.get("dataset_description"),
                    "training_rows": md.get("training_rows"),
                    "test_rows": md.get("test_rows"),
                    "split_strategy": md.get("split_strategy"),
                    "decision_threshold": md.get("decision_threshold"),
                    "metrics": md.get("metrics"),
                    "feature_importance": (md.get("feature_importance") or {}).get("ranked", [])[:10]
                    or None,
                    "top_terms": md.get("top_terms"),
                    "limitations": md.get("limitations", []),
                }
            )
        return out

    def any_available(self) -> bool:
        return any(self.get(k).available for k in (URL_MODEL_KIND, TEXT_MODEL_KIND))


_registry: ModelRegistry | None = None
_registry_lock = threading.Lock()


def get_registry() -> ModelRegistry:
    global _registry  # noqa: PLW0603 - single process-wide cache
    if _registry is None:
        with _registry_lock:
            if _registry is None:
                _registry = ModelRegistry()
    return _registry
