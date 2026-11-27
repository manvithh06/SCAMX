"""Evaluation helpers.

Every number reported by the training scripts comes from here, computed on data
the model never saw. Nothing in SCAMX displays a metric that was not produced by
this module from a real held-out split.
"""
from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray | None = None,
    labels: tuple[str, str] = ("negative", "positive"),
) -> dict[str, Any]:
    """Standard binary metrics plus a labelled confusion matrix."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in cm.ravel())

    out: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "labels": list(labels),
            "matrix": cm.tolist(),
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        },
        # False-positive rate is the number users actually feel: how often a
        # safe item gets flagged.
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
        "false_negative_rate": round(fn / (fn + tp), 4) if (fn + tp) else 0.0,
        "support": {"negative": int(tn + fp), "positive": int(fn + tp)},
    }
    if y_proba is not None:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_proba)), 4)
        out["average_precision"] = round(float(average_precision_score(y_true, y_proba)), 4)
    return out


def text_report(y_true: np.ndarray, y_pred: np.ndarray, target_names: list[str]) -> str:
    return classification_report(y_true, y_pred, target_names=target_names, digits=4)


def error_examples(
    items: list[str],
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray | None,
    limit: int = 10,
) -> dict[str, list[dict[str, Any]]]:
    """Collect the most confident mistakes in each direction.

    Surfacing *confident* errors (not merely borderline ones) is what makes the
    error analysis in `docs/MODELS.md` actionable.
    """

    def _collect(mask: np.ndarray) -> list[dict[str, Any]]:
        idx = np.where(mask)[0]
        if y_proba is not None and len(idx):
            # Most confident first.
            idx = idx[np.argsort(-np.abs(y_proba[idx] - 0.5))]
        return [
            {
                "item": items[i][:200],
                "true_label": int(y_true[i]),
                "predicted": int(y_pred[i]),
                "probability": round(float(y_proba[i]), 4) if y_proba is not None else None,
            }
            for i in idx[:limit]
        ]

    return {
        "false_positives": _collect((y_true == 0) & (y_pred == 1)),
        "false_negatives": _collect((y_true == 1) & (y_pred == 0)),
    }
