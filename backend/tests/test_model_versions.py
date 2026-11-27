"""model_versions mirroring: metrics verbatim, active = serving, history kept."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import ModelVersion
from app.services.ml_registry import LoadedModel
from app.services.model_version_service import list_model_versions, sync_model_versions

REAL = get_settings().artifacts_path


class StubRegistry:
    """Reports which version is 'serving' per kind, without loading models."""

    def __init__(self, serving: dict[str, str | None]) -> None:
        self.serving = serving

    def get(self, kind: str) -> LoadedModel:
        version = self.serving.get(kind)
        if version is None:
            return LoadedModel(kind=kind, available=False, unavailable_reason="stub")
        return LoadedModel(kind=kind, available=True, metadata={"version": version})


def _write_version(directory: Path, kind: str, version: str, **overrides) -> dict:
    source = json.loads((REAL / f"{kind}_v1.0.0.metadata.json").read_text())
    source.update(version=version, **overrides)
    (directory / f"{kind}_v{version}.metadata.json").write_text(json.dumps(source))
    (directory / f"{kind}_v{version}.joblib").write_bytes(b"placeholder")
    return source


def _rows(db: Session, kind: str, prefix: str) -> dict[str, ModelVersion]:
    db.expire_all()
    return {
        r.version: r
        for r in db.scalars(select(ModelVersion).where(ModelVersion.kind == kind))
        if r.version.startswith(prefix)
    }


def test_metrics_are_copied_verbatim_from_the_training_sidecar(tmp_path: Path, db: Session):
    meta = _write_version(tmp_path, "url_phishing", "7.0.0-a")
    sync_model_versions(db, StubRegistry({}), tmp_path)

    row = _rows(db, "url_phishing", "7.0.0-a")["7.0.0-a"]
    for key in ("precision", "recall", "f1", "roc_auc", "confusion_matrix"):
        assert row.metrics[key] == meta["metrics"][key]
    assert row.metrics["decision_threshold"] == meta["decision_threshold"]
    assert row.training_rows == meta["training_rows"]
    assert row.test_rows == meta["test_rows"]
    assert row.algorithm == meta["algorithm"]


def test_active_means_serving_not_newest(tmp_path: Path, db: Session):
    _write_version(tmp_path, "text_scam", "7.1.0-b")
    _write_version(tmp_path, "text_scam", "7.2.0-b")

    sync_model_versions(db, StubRegistry({"text_scam": "7.1.0-b"}), tmp_path)
    rows = _rows(db, "text_scam", "7.")
    assert rows["7.1.0-b"].is_active and not rows["7.2.0-b"].is_active

    # Roll forward: the flag follows what is served.
    sync_model_versions(db, StubRegistry({"text_scam": "7.2.0-b"}), tmp_path)
    rows = _rows(db, "text_scam", "7.")
    assert rows["7.2.0-b"].is_active and not rows["7.1.0-b"].is_active

    # A model that failed to load is not active, whatever the pointer says.
    sync_model_versions(db, StubRegistry({"text_scam": None}), tmp_path)
    assert not any(r.is_active for r in _rows(db, "text_scam", "7.").values())


def test_sync_is_idempotent(tmp_path: Path, db: Session):
    _write_version(tmp_path, "url_phishing", "7.3.0-c")
    first = sync_model_versions(db, StubRegistry({}), tmp_path)
    second = sync_model_versions(db, StubRegistry({}), tmp_path)
    assert first.created == 1 and second.created == 0 and second.updated == 1
    assert len(_rows(db, "url_phishing", "7.3.0-c")) == 1


def test_history_survives_artifact_removal(tmp_path: Path, db: Session):
    _write_version(tmp_path, "url_phishing", "7.4.0-d")
    sync_model_versions(db, StubRegistry({}), tmp_path)

    (tmp_path / "url_phishing_v7.4.0-d.joblib").unlink()
    (tmp_path / "url_phishing_v7.4.0-d.metadata.json").unlink()
    sync_model_versions(db, StubRegistry({}), tmp_path)

    listed = [v for v in list_model_versions(db, tmp_path) if v["version"] == "7.4.0-d"]
    assert len(listed) == 1
    assert listed[0]["artifact_present"] is False
    assert listed[0]["metrics"] is not None


@pytest.mark.parametrize(
    "content",
    ["{not json", json.dumps({"kind": "made_up", "version": "1"}), json.dumps({"kind": "url_phishing"})],
)
def test_malformed_sidecars_are_skipped_not_fatal(tmp_path: Path, db: Session, content: str):
    (tmp_path / "url_phishing_v0.0.0-bad.metadata.json").write_text(content)
    result = sync_model_versions(db, StubRegistry({}), tmp_path)
    assert result.skipped == ["url_phishing_v0.0.0-bad.metadata.json"]
    assert result.created == 0


def test_untrained_metrics_stay_null(tmp_path: Path, db: Session):
    _write_version(tmp_path, "text_scam", "7.5.0-e", metrics=None)
    sync_model_versions(db, StubRegistry({}), tmp_path)
    assert _rows(db, "text_scam", "7.5.0-e")["7.5.0-e"].metrics is None


def test_history_endpoint_reflects_the_real_artifacts(client: TestClient, tmp_path: Path):
    """Startup synced the shipped artifacts; the endpoint serves them."""
    body = client.get("/api/v1/models/history").json()
    shipped = {
        (v["kind"], v["version"]): v for v in body["versions"] if v["version"] == "1.0.0"
    }
    for kind in ("url_phishing", "text_scam"):
        version = shipped[(kind, "1.0.0")]
        sidecar = json.loads((REAL / f"{kind}_v1.0.0.metadata.json").read_text())
        assert version["is_active"] is True
        assert version["artifact_present"] is True
        assert version["metrics"]["precision"] == sidecar["metrics"]["precision"]
    assert "comparable" in body["note"]

