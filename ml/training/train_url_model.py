"""Train the URL phishing classifier.

Leakage controls, in order of importance:

1. **Domain-grouped splitting.** Train/validation/test splits are made over
   *registered domains*, never over individual URLs. A random URL split lets the
   model memorise `paypal-secure-login.tk` from 40 training rows and then score
   its 41st path in the test set, which inflates every metric.
2. **Fit on train only.** The scaler is fitted on the training split and reused;
   it never sees validation or test rows.
3. **No target-derived features.** Every feature is a structural property of the
   URL string (see `app/analyzers/url_features.py`).

Reported metrics come from the held-out test split only.

Usage:
    python ml/training/train_url_model.py
    python ml/training/train_url_model.py --model logreg --max-rows 50000
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from ml.evaluation.metrics import binary_metrics, error_examples  # noqa: E402
from ml.features.url_matrix import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    build_matrix,
    registered_domains,
)

RAW = _ROOT / "ml" / "datasets" / "raw"
PROCESSED = _ROOT / "ml" / "datasets" / "processed"
ARTIFACTS = _ROOT / "ml" / "artifacts"

DATASET_FILE = RAW / "url_labeled_mega.csv"
MODEL_KIND = "url_phishing"
MODEL_VERSION = "1.0.0"

DATASET_DESCRIPTION = (
    "url_data_mega_deep_learning.csv (incertum/cyber-matrix-ai): 194,798 URLs "
    "labelled benign(0)/malicious(1), class-balanced, with full paths present in "
    "both classes. URLs carry no scheme, so the has_https feature is constant in "
    "training and the model learns nothing from it - scheme is handled by the "
    "risk engine as a transparent heuristic note instead."
)


def load_dataset(max_rows: int | None) -> pd.DataFrame:
    if not DATASET_FILE.exists():
        raise SystemExit(
            f"Dataset missing: {DATASET_FILE}\n"
            "Run: python ml/scripts/download_datasets.py --only url_labeled"
        )
    df = pd.read_csv(DATASET_FILE)
    df.columns = [c.strip().lower() for c in df.columns]
    if "url" not in df.columns or "ismalicious" not in df.columns:
        raise SystemExit(f"Unexpected columns in dataset: {list(df.columns)}")
    df = df.rename(columns={"ismalicious": "label"})
    df = df[["url", "label"]].dropna()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() > 3]
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["url"])
    if max_rows and len(df) > max_rows:
        # Stratified subsample keeps the class balance of the full set.
        df = (
            df.groupby("label", group_keys=False)
            .apply(lambda g: g.sample(n=max_rows // 2, random_state=42), include_groups=True)
            .reset_index(drop=True)
        )
    return df.reset_index(drop=True)


def grouped_split(
    groups: np.ndarray, n: int, test_size: float, seed: int
) -> tuple[np.ndarray, np.ndarray]:
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    train_idx, test_idx = next(splitter.split(np.zeros(n), groups=groups))
    return train_idx, test_idx


def build_model(kind: str) -> Pipeline:
    """Build the classifier pipeline.

    `hgb` is the shipped default. On a domain-disjoint split it beat both
    alternatives on AUC (0.879 vs 0.867 RF / 0.797 logistic) while persisting to
    1.3 MiB instead of the 94 MiB a deep random forest needed - which matters
    because the artifact is committed to the repository.
    """
    if kind == "hgb":
        clf = HistGradientBoostingClassifier(
            max_iter=400,
            learning_rate=0.1,
            max_leaf_nodes=63,
            l2_regularization=1.0,
            random_state=42,
        )
    elif kind == "logreg":
        clf = LogisticRegression(
            max_iter=2000, C=1.0, class_weight="balanced", random_state=42
        )
    elif kind == "rf":
        clf = RandomForestClassifier(
            n_estimators=120,
            max_depth=14,
            min_samples_leaf=8,
            n_jobs=-1,
            class_weight="balanced_subsample",
            random_state=42,
        )
    else:
        raise SystemExit(f"Unknown model kind: {kind}")
    # The scaler is part of the pipeline, so it is persisted with the model and
    # cannot drift apart from it at inference time.
    return Pipeline([("scaler", StandardScaler()), ("clf", clf)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=["hgb", "rf", "logreg"], default="hgb")
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--target-fpr",
        type=float,
        default=0.10,
        help=(
            "False-positive rate to tune the flagging threshold to, measured on "
            "the validation split. Lower = fewer safe URLs flagged, less recall."
        ),
    )
    args = parser.parse_args(argv)

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    PROCESSED.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print("SCAMX - URL phishing model training")
    print("=" * 72)

    df = load_dataset(args.max_rows)
    print(f"Loaded {len(df):,} unique URLs  (malicious={int(df.label.sum()):,})")

    print("Extracting features (shared with backend inference)...")
    t0 = time.perf_counter()
    X, parse_ok = build_matrix(df["url"])
    groups = registered_domains(df["url"])
    print(f"  {len(FEATURE_NAMES)} features in {time.perf_counter() - t0:.1f}s")

    dropped = int((~parse_ok).sum())
    if dropped:
        print(f"  dropping {dropped:,} unparseable rows")
        X, groups = X[parse_ok], groups[parse_ok]
        df = df[parse_ok].reset_index(drop=True)
    y = df["label"].to_numpy()
    urls = df["url"].tolist()

    n_groups = len(np.unique(groups))
    print(f"  {n_groups:,} distinct registered domains (grouping key)")

    # Hold out test by domain, then carve validation out of the remainder.
    trainval_idx, test_idx = grouped_split(groups, len(y), 0.20, args.seed)
    tv_groups = groups[trainval_idx]
    inner_train, inner_val = grouped_split(tv_groups, len(trainval_idx), 0.15, args.seed)
    train_idx = trainval_idx[inner_train]
    val_idx = trainval_idx[inner_val]

    overlap = set(groups[train_idx]) & set(groups[test_idx])
    assert not overlap, f"domain leakage between train and test: {list(overlap)[:5]}"
    print(
        f"  split -> train={len(train_idx):,}  val={len(val_idx):,}  test={len(test_idx):,}"
        "  (no shared domains)"
    )

    print(f"\nFitting {args.model}...")
    t0 = time.perf_counter()
    model = build_model(args.model)
    model.fit(X[train_idx], y[train_idx])
    fit_s = time.perf_counter() - t0
    print(f"  fitted in {fit_s:.1f}s")

    def metrics_at(idx: np.ndarray, threshold: float) -> dict:
        proba = model.predict_proba(X[idx])[:, 1]
        pred = (proba >= threshold).astype(int)
        return binary_metrics(y[idx], pred, proba, labels=("benign", "malicious"))

    def show(name: str, m: dict) -> None:
        print(
            f"  {name:22} acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
            f"rec={m['recall']:.4f} f1={m['f1']:.4f} auc={m['roc_auc']:.4f} "
            f"fpr={m['false_positive_rate']:.4f}"
        )

    print("\nEvaluation (domain-disjoint splits), default 0.5 threshold:")
    val_default = metrics_at(val_idx, 0.5)
    test_default = metrics_at(test_idx, 0.5)
    show("val @0.50", val_default)
    show("test @0.50", test_default)

    # --- Operating-point selection ---------------------------------------
    # A model with an 18% false-positive rate cannot be allowed to flag URLs at
    # its default threshold: four wrong warnings in twenty destroys user trust
    # faster than a missed detection does. We therefore pick the threshold on the
    # VALIDATION split that holds FPR at --target-fpr, and report test metrics
    # there. The API still consumes the continuous probability; this threshold
    # only governs when the "model flagged this URL" evidence item is emitted.
    val_proba = model.predict_proba(X[val_idx])[:, 1]
    fpr_curve, _, thresholds = roc_curve(y[val_idx], val_proba)
    pos = int(np.searchsorted(fpr_curve, args.target_fpr, side="right")) - 1
    flag_threshold = float(thresholds[max(pos, 0)])

    print(
        f"\nTuned flag threshold = {flag_threshold:.4f} "
        f"(validation FPR target {args.target_fpr:.0%}):"
    )
    val_tuned = metrics_at(val_idx, flag_threshold)
    test_tuned = metrics_at(test_idx, flag_threshold)
    show("val @tuned", val_tuned)
    show("test @tuned", test_tuned)

    # Error analysis at the threshold we actually ship.
    test_proba = model.predict_proba(X[test_idx])[:, 1]
    test_pred = (test_proba >= flag_threshold).astype(int)
    errors = error_examples(
        [urls[i] for i in test_idx], y[test_idx], test_pred, test_proba, limit=10
    )
    print(
        f"  errors: {len(errors['false_positives'])} FP / "
        f"{len(errors['false_negatives'])} FN sampled for docs/MODELS.md"
    )

    # --- Feature importance ----------------------------------------------
    # Permutation importance on held-out validation data, rather than impurity
    # importance on training data: it measures what the model actually relies on
    # to generalise, and works for every estimator type here.
    print("\nComputing permutation importance on validation sample...")
    # Sample at random, not by slicing: the source CSV is ordered by label, so
    # `val_idx[:6000]` can contain a single class, which makes ROC-AUC (and
    # therefore every importance value) undefined.
    rng = np.random.default_rng(args.seed)
    sample = rng.choice(val_idx, size=min(6000, len(val_idx)), replace=False)
    assert len(np.unique(y[sample])) == 2, "importance sample must contain both classes"
    perm = permutation_importance(
        model, X[sample], y[sample], n_repeats=5, random_state=args.seed, scoring="roc_auc"
    )
    ranked = sorted(
        (
            {
                "feature": name,
                "value": round(float(mean), 6),
                "std": round(float(std), 6),
            }
            for name, mean, std in zip(
                FEATURE_NAMES, perm.importances_mean, perm.importances_std
            )
        ),
        key=lambda d: -d["value"],
    )
    print("Top features (drop in ROC-AUC when shuffled):")
    for row in ranked[:8]:
        print(f"  {row['value']:.4f} +/- {row['std']:.4f}  {row['feature']}")

    metadata = {
        "kind": MODEL_KIND,
        "name": f"url-{args.model}",
        "version": MODEL_VERSION,
        "algorithm": type(model.named_steps["clf"]).__name__,
        "predicts": (
            "P(URL structure resembles known-malicious URLs). Structural only - "
            "the page was never fetched."
        ),
        "does_not_predict": (
            "Whether the destination page is currently malicious, or what it "
            "contains. See docs/MODELS.md."
        ),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_names": list(FEATURE_NAMES),
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_description": DATASET_DESCRIPTION,
        "dataset_file": DATASET_FILE.name,
        "rows_total": int(len(y)),
        "training_rows": int(len(train_idx)),
        "validation_rows": int(len(val_idx)),
        "test_rows": int(len(test_idx)),
        "distinct_domains": int(n_groups),
        "split_strategy": "GroupShuffleSplit over registered domain (no shared domains)",
        "positive_label": "malicious",
        "decision_threshold": round(flag_threshold, 4),
        "threshold_selection": (
            f"Chosen on the validation split to hold the false-positive rate at "
            f"~{args.target_fpr:.0%}. The API uses the continuous probability; this "
            f"threshold only gates the 'model flagged this URL' evidence item."
        ),
        "metrics": test_tuned,
        "metrics_at_default_threshold": test_default,
        "validation_metrics": val_tuned,
        "validation_metrics_at_default_threshold": val_default,
        "feature_importance": {
            "kind": "permutation_importance_roc_auc_drop",
            "measured_on": "validation split sample",
            "ranked": ranked,
        },
        "error_analysis": errors,
        "fit_seconds": round(fit_s, 2),
        "environment": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
        },
        "limitations": [
            "Training URLs carry no scheme, so HTTPS presence contributes nothing "
            "to the model. The risk engine treats scheme as context, not safety.",
            "The corpus is predominantly non-Indian and skews to older phishing "
            "campaigns; performance on current India-specific lures is unmeasured.",
            "Probabilities are not calibrated. Treat the output as a ranking "
            "signal, not a literal likelihood.",
            "Metrics are measured on domain-disjoint held-out URLs from the same "
            "corpus, which is still optimistic relative to live traffic.",
            "Accuracy is materially lower than figures commonly quoted for URL "
            "phishing models because those are usually measured on random URL "
            "splits, where the same domain appears in train and test. Grouping by "
            "registered domain removes that memorisation and is the honest number.",
        ],
    }

    artifact_path = ARTIFACTS / f"{MODEL_KIND}_v{MODEL_VERSION}.joblib"
    joblib.dump(
        {
            "model": model,
            "feature_names": list(FEATURE_NAMES),
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "metadata": metadata,
        },
        artifact_path,
        compress=3,
    )
    (ARTIFACTS / f"{MODEL_KIND}_v{MODEL_VERSION}.metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    # Stable pointer the backend loads at startup.
    (ARTIFACTS / f"{MODEL_KIND}_active.json").write_text(
        json.dumps(
            {"version": MODEL_VERSION, "artifact": artifact_path.name}, indent=2
        ),
        encoding="utf-8",
    )

    size_mb = artifact_path.stat().st_size / 1_048_576
    print(f"\nSaved {artifact_path.name} ({size_mb:.1f} MiB)")
    print(f"Saved {MODEL_KIND}_v{MODEL_VERSION}.metadata.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
