"""ASSAYBench detection and coverage metrics with duplicate/out-of-population guards."""

from typing import Any

_VALID_STATUSES = frozenset({"PASS", "FAIL", "UNKNOWN", "EXEMPT", "NOT_APPLICABLE", "NOT_TESTED"})


def _safe_div(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def score_predictions(
    ground_truth: list[dict[str, Any]],
    predictions: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score predictions against isolated ground truth, penalizing duplicates and extra FAILs."""
    gt_map = {
        (row["rule_id"], tuple(sorted(row["entity_ids"]))): row["expected_status"]
        for row in ground_truth
    }
    pred_map: dict[tuple[str, tuple[str, ...]], str] = {}
    for row in predictions:
        status = str(row["predicted_status"])
        if status not in _VALID_STATUSES:
            raise ValueError(f"Invalid predicted_status: {status!r}")
        key = (row["rule_id"], tuple(sorted(row["entity_ids"])))
        if key in pred_map:
            raise ValueError(f"Duplicate prediction key detected: {key}")
        pred_map[key] = status

    tp = fp = fn = tn = abstained = 0
    definite = 0
    for key, expected in gt_map.items():
        predicted = pred_map.get(key, "NOT_TESTED")
        if predicted in {"PASS", "FAIL", "EXEMPT"}:
            definite += 1
        if predicted in {"UNKNOWN", "NOT_TESTED"}:
            abstained += 1
            if expected == "FAIL":
                fn += 1  # Known missed violations still count against full-population recall
            continue
        if expected == "FAIL" and predicted == "FAIL":
            tp += 1
        elif expected != "FAIL" and predicted == "FAIL":
            fp += 1
        elif expected == "FAIL" and predicted != "FAIL":
            fn += 1
        else:
            tn += 1

    extra_keys = set(pred_map) - set(gt_map)
    out_of_population = len(extra_keys)
    for extra_key in extra_keys:
        if pred_map[extra_key] == "FAIL":
            fp += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = (
        round((2 * precision * recall) / (precision + recall), 6)
        if (precision + recall) > 0
        else 0.0
    )
    return {
        "eligible": len(gt_map),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "abstained": abstained,
        "out_of_population": out_of_population,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "decision_coverage": _safe_div(definite, len(gt_map)),
    }
