"""Mirror trained-model metadata into the `model_versions` table.

Training scripts write a `<kind>_v<version>.metadata.json` sidecar next to each
artifact, holding the metrics they measured on the held-out test split. At
startup the backend upserts one row per sidecar, so the database keeps a
history of every model version this deployment has seen - including versions
whose artifact files were later deleted or rolled back.

Rules that keep this honest:

* **Metrics are copied verbatim** from the sidecar the training run wrote.
  Nothing here computes, estimates or rounds a metric.
* **`is_active` means "serving right now"**: it is set from the model the
  registry actually loaded, not from the pointer file. A version whose artifact
  failed to load is not active, even if the pointer names it.
* **Never fatal.** A malformed sidecar is skipped with a warning; the app starts
  regardless.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import ModelVersion
from app.services.ml_registry import TEXT_MODEL_KIND, URL_MODEL_KIND, ModelRegistry

logger = logging.getLogger(__name__)

_KINDS = (URL_MODEL_KIND, TEXT_MODEL_KIND)
# Only these metric keys are mirrored: scalar test-split figures plus the
# confusion matrix. Larger blobs (feature importance, error analysis) stay in
# the sidecar and are served by /models/status for the active model.
_METRIC_KEYS = (
    "accuracy",
    "precision",
    "recall",
    "f1",
    "roc_auc",
    "average_precision",
    "false_positive_rate",
    "false_negative_rate",
    "confusion_matrix",
    "support",
)


@dataclass(slots=True)
class SyncResult:
    created: int = 0
    updated: int = 0
    skipped: list[str] = field(default_factory=list)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _read_sidecar(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Skipping unreadable model metadata %s: %s", path.name, exc)
        return None
    if not isinstance(data, dict) or data.get("kind") not in _KINDS or not data.get("version"):
        logger.warning("Skipping model metadata %s: missing or unknown kind/version", path.name)
        return None
    return data


def sync_model_versions(db: Session, registry: ModelRegistry, artifacts_dir: Path) -> SyncResult:
    """Upsert a `model_versions` row per metadata sidecar and set `is_active`."""
    result = SyncResult()
    sidecars = sorted(artifacts_dir.glob("*_v*.metadata.json")) if artifacts_dir.is_dir() else []

    for path in sidecars:
        meta = _read_sidecar(path)
        if meta is None:
            result.skipped.append(path.name)
            continue

        kind, version = str(meta["kind"]), str(meta["version"])[:40]
        row = db.scalar(
            select(ModelVersion).where(ModelVersion.kind == kind, ModelVersion.version == version)
        )
        if row is None:
            row = ModelVersion(kind=kind, version=version)
            db.add(row)
            result.created += 1
        else:
            result.updated += 1

        metrics = meta.get("metrics") if isinstance(meta.get("metrics"), dict) else None
        row.name = str(meta.get("name") or kind)[:80]
        row.algorithm = str(meta.get("algorithm") or "unknown")[:80]
        trained_at = _parse_time(meta.get("trained_at"))
        if trained_at is not None:
            row.trained_at = trained_at
        row.artifact_path = path.name.replace(".metadata.json", ".joblib")[:400]
        row.dataset_description = meta.get("dataset_description")
        row.training_rows = meta.get("training_rows")
        row.test_rows = meta.get("test_rows")
        row.metrics = (
            {k: metrics[k] for k in _METRIC_KEYS if k in metrics}
            | {
                "decision_threshold": meta.get("decision_threshold"),
                "split_strategy": meta.get("split_strategy"),
            }
            if metrics
            else None
        )

    db.flush()

    # Active = what the registry is actually serving for each kind.
    for kind in _KINDS:
        loaded = registry.get(kind)
        serving = loaded.version if loaded.available else None
        for row in db.scalars(select(ModelVersion).where(ModelVersion.kind == kind)):
            row.is_active = serving is not None and row.version == serving

    db.commit()
    return result


def list_model_versions(db: Session, artifacts_dir: Path) -> list[dict[str, Any]]:
    """Every recorded version, newest first per kind, flagged if its file is gone."""
    rows = db.scalars(
        select(ModelVersion).order_by(ModelVersion.kind, ModelVersion.trained_at.desc())
    ).all()
    return [
        {
            "kind": r.kind,
            "name": r.name,
            "version": r.version,
            "algorithm": r.algorithm,
            "trained_at": r.trained_at,
            "artifact_path": r.artifact_path,
            "artifact_present": (artifacts_dir / r.artifact_path).is_file(),
            "dataset_description": r.dataset_description,
            "training_rows": r.training_rows,
            "test_rows": r.test_rows,
            "metrics": r.metrics,
            "is_active": r.is_active,
        }
        for r in rows
    ]
