"""Train the SMS/text scam-likelihood classifier.

WHAT THIS MODEL PREDICTS - read this before using its output anywhere:

It is trained on the UCI SMS Spam Collection, whose labels are `ham` and `spam`.
It therefore estimates **P(unsolicited bulk message)**, NOT P(financial fraud).
Marketing blasts and fraud both count as `spam` in that corpus.

SCAMX never presents this probability as a fraud score. The risk engine treats
it as one signal and requires *fraud-category cues* from
`app/analyzers/scam_categories.py` before any text verdict escalates. The
separation is deliberate: conflating "unsolicited" with "fraudulent" is what
makes naive scam detectors flag every sale announcement.

Leakage controls: duplicate messages are dropped before splitting, the split is
stratified and fixed-seed, and the vectoriser is fitted on the training split
only (it lives inside the Pipeline).

Usage:
    python ml/training/train_text_model.py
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
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from ml.evaluation.metrics import binary_metrics, error_examples, text_report  # noqa: E402
from ml.preprocessing.text_clean import normalize_message  # noqa: E402

RAW = _ROOT / "ml" / "datasets" / "raw"
ARTIFACTS = _ROOT / "ml" / "artifacts"
DATASET_FILE = RAW / "SMSSpamCollection"

MODEL_KIND = "text_scam"
MODEL_VERSION = "1.0.0"

DATASET_DESCRIPTION = (
    "UCI SMS Spam Collection (5,574 English SMS, ham/spam). Collected around "
    "2011 from UK/Singapore sources. Labels denote unsolicited bulk messaging, "
    "not fraud, so the model output is P(spam) and is combined with rule-based "
    "fraud cues by the risk engine rather than used as a fraud score."
)


def load_dataset() -> pd.DataFrame:
    if not DATASET_FILE.exists():
        raise SystemExit(
            f"Dataset missing: {DATASET_FILE}\n"
            "Run: python ml/scripts/download_datasets.py --only sms_spam"
        )
    df = pd.read_csv(
        DATASET_FILE, sep="\t", header=None, names=["label", "text"], encoding="latin-1"
    )
    df = df.dropna()
    df["text"] = df["text"].astype(str).str.strip()
    df = df[df["text"].str.len() > 0]
    # Exact duplicates across the split would leak.
    before = len(df)
    df = df.drop_duplicates(subset=["text"])
    print(f"  dropped {before - len(df):,} duplicate messages")
    df["y"] = (df["label"].str.lower() == "spam").astype(int)
    return df.reset_index(drop=True)


def build_model() -> Pipeline:
    vectorizer = TfidfVectorizer(
        preprocessor=normalize_message,
        # Word 1-2 grams capture phrases like "click here" / "call now".
        ngram_range=(1, 2),
        min_df=2,
        max_df=0.9,
        sublinear_tf=True,
        strip_accents="unicode",
        max_features=50_000,
    )
    base = LogisticRegression(
        max_iter=2000, C=4.0, class_weight="balanced", random_state=42
    )
    # Sigmoid calibration on top of logistic regression gives probabilities that
    # are usable as a *relative* signal by the risk engine. Still not a
    # literal likelihood - documented in `limitations`.
    clf = CalibratedClassifierCV(base, method="sigmoid", cv=5)
    return Pipeline([("tfidf", vectorizer), ("clf", clf)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    ARTIFACTS.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print("SCAMX - text scam-likelihood model training")
    print("=" * 72)

    df = load_dataset()
    print(f"Loaded {len(df):,} messages (spam={int(df.y.sum()):,}, ham={int((1 - df.y).sum()):,})")

    X_tv, X_test, y_tv, y_test = train_test_split(
        df["text"].to_numpy(),
        df["y"].to_numpy(),
        test_size=0.20,
        stratify=df["y"].to_numpy(),
        random_state=args.seed,
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_tv, y_tv, test_size=0.15, stratify=y_tv, random_state=args.seed
    )
    print(f"  split -> train={len(X_train):,}  val={len(X_val):,}  test={len(X_test):,}")

    print("\nFitting TF-IDF + calibrated logistic regression...")
    t0 = time.perf_counter()
    model = build_model()
    model.fit(X_train, y_train)
    fit_s = time.perf_counter() - t0
    vocab = len(model.named_steps["tfidf"].vocabulary_)
    print(f"  fitted in {fit_s:.1f}s  (vocabulary={vocab:,} terms)")

    def evaluate(X: np.ndarray, y: np.ndarray, name: str) -> dict:
        proba = model.predict_proba(X)[:, 1]
        pred = (proba >= 0.5).astype(int)
        m = binary_metrics(y, pred, proba, labels=("ham", "spam"))
        print(
            f"  {name:5} acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
            f"rec={m['recall']:.4f} f1={m['f1']:.4f} auc={m['roc_auc']:.4f} "
            f"fpr={m['false_positive_rate']:.4f}"
        )
        return m

    print("\nEvaluation (stratified held-out splits):")
    val_metrics = evaluate(X_val, y_val, "val")
    test_metrics = evaluate(X_test, y_test, "test")

    test_proba = model.predict_proba(X_test)[:, 1]
    test_pred = (test_proba >= 0.5).astype(int)
    print()
    print(text_report(y_test, test_pred, ["ham", "spam"]))

    errors = error_examples(list(X_test), y_test, test_pred, test_proba, limit=10)
    print(
        f"  errors: {len(errors['false_positives'])} FP / "
        f"{len(errors['false_negatives'])} FN sampled for docs/MODELS.md"
    )

    # Most informative terms, for the explainability panel.
    tfidf = model.named_steps["tfidf"]
    calibrated = model.named_steps["clf"]
    coefs = np.mean(
        [c.base_estimator.coef_[0] if hasattr(c, "base_estimator") else c.estimator.coef_[0]
         for c in calibrated.calibrated_classifiers_],
        axis=0,
    )
    names = np.array(tfidf.get_feature_names_out())
    top_spam = [
        {"term": str(names[i]), "weight": round(float(coefs[i]), 4)}
        for i in np.argsort(-coefs)[:25]
    ]
    top_ham = [
        {"term": str(names[i]), "weight": round(float(coefs[i]), 4)}
        for i in np.argsort(coefs)[:25]
    ]
    print("\nTop spam-indicative terms:", ", ".join(t["term"] for t in top_spam[:10]))
    print("Top ham-indicative terms: ", ", ".join(t["term"] for t in top_ham[:10]))

    metadata = {
        "kind": MODEL_KIND,
        "name": "text-tfidf-logreg",
        "version": MODEL_VERSION,
        "algorithm": "TfidfVectorizer + CalibratedClassifierCV(LogisticRegression)",
        "predicts": "P(unsolicited bulk message / spam)",
        "does_not_predict": "P(financial fraud) - see docs/MODELS.md",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_description": DATASET_DESCRIPTION,
        "dataset_file": DATASET_FILE.name,
        "rows_total": int(len(df)),
        "training_rows": int(len(X_train)),
        "validation_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "vocabulary_size": int(vocab),
        "split_strategy": "stratified random split, exact duplicates removed first",
        "positive_label": "spam",
        "decision_threshold": 0.5,
        "metrics": test_metrics,
        "validation_metrics": val_metrics,
        "top_terms": {"spam": top_spam, "ham": top_ham},
        "error_analysis": errors,
        "fit_seconds": round(fit_s, 2),
        "environment": {
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
        },
        "limitations": [
            "Labels are spam/ham, not fraud/legitimate. A high score means "
            "'looks like unsolicited bulk messaging', which includes ordinary "
            "marketing.",
            "Corpus is English and ~2011-era UK/Singapore SMS. It contains no "
            "UPI, KYC, digital-arrest or Indian-courier lures; those are covered "
            "by the rule engine, whose coverage is not measured by these metrics.",
            "No Hindi or Kannada training data. The pipeline accepts other "
            "languages but accuracy on them is unmeasured and assumed poor.",
            "Messages shorter than ~25 characters carry little signal; the risk "
            "engine reports INSUFFICIENT_EVIDENCE rather than guessing.",
        ],
    }

    artifact_path = ARTIFACTS / f"{MODEL_KIND}_v{MODEL_VERSION}.joblib"
    joblib.dump(
        {"model": model, "metadata": metadata}, artifact_path, compress=3
    )
    (ARTIFACTS / f"{MODEL_KIND}_v{MODEL_VERSION}.metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    (ARTIFACTS / f"{MODEL_KIND}_active.json").write_text(
        json.dumps({"version": MODEL_VERSION, "artifact": artifact_path.name}, indent=2),
        encoding="utf-8",
    )

    size_mb = artifact_path.stat().st_size / 1_048_576
    print(f"\nSaved {artifact_path.name} ({size_mb:.1f} MiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
