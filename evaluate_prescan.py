"""Offline deterministic risk-rule evaluation; no LLM call, telemetry, or network request.

Keeps synthetic evaluation sets strictly separate from the independent realistic test set,
and reports Precision, Recall, F1, and False Positive Rate (FPR) separately.
"""
from __future__ import annotations

import json
from pathlib import Path

from security_engine import KalkanSecurityEngine

LABELS = ("TEHLIKELI", "SUPHELI", "GUVENLI")


def _binary_metrics(details: list[dict]) -> dict:
    """Compute threat-vs-safe binary Precision, Recall, F1, and False Positive Rate (FPR)."""
    tp = sum(1 for d in details if d["expected"] != "GUVENLI" and d["predicted"] != "GUVENLI")
    fp = sum(1 for d in details if d["expected"] == "GUVENLI" and d["predicted"] != "GUVENLI")
    tn = sum(1 for d in details if d["expected"] == "GUVENLI" and d["predicted"] == "GUVENLI")
    fn = sum(1 for d in details if d["expected"] != "GUVENLI" and d["predicted"] == "GUVENLI")
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def _report(cases: list[dict], scans: dict[str, dict], danger_threshold: int) -> dict:
    matrix = {expected: {actual: 0 for actual in LABELS} for expected in LABELS}
    details = []
    for case in cases:
        scan = scans[case["id"]]
        predicted = KalkanSecurityEngine.label_risk(scan["risk_score"], dangerous_threshold=danger_threshold)
        matrix[case["label"]][predicted] += 1
        details.append({
            "id": case["id"],
            "expected": case["label"],
            "predicted": predicted,
            "risk_score": scan["risk_score"],
            "risk_level": scan.get("risk_level", ""),
            "match": case["label"] == predicted,
            "flags": scan["flags"],
        })
    total = len(details)
    per_class = {}
    for label in LABELS:
        tp = matrix[label][label]
        fp = sum(matrix[other][label] for other in LABELS if other != label)
        fn = sum(matrix[label][other] for other in LABELS if other != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        per_class[label] = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "support": sum(matrix[label].values()),
        }
    false_alarms = [item for item in details if item["expected"] == "GUVENLI" and item["predicted"] != "GUVENLI"]
    missed_risky = [item for item in details if item["expected"] != "GUVENLI" and item["predicted"] == "GUVENLI"]
    missed_dangerous = [item for item in details if item["expected"] == "TEHLIKELI" and item["predicted"] != "TEHLIKELI"]
    return {
        "total": total,
        "correct": sum(item["match"] for item in details),
        "accuracy": round(sum(item["match"] for item in details) / total, 4) if total else 0.0,
        "binary_metrics": _binary_metrics(details),
        "confusion_matrix": matrix,
        "per_class": per_class,
        "false_alarms_on_safe": false_alarms,
        "missed_risky": missed_risky,
        "missed_dangerous": missed_dangerous,
        "cases": details,
    }


def evaluate_dataset(dataset_path: Path, engine: KalkanSecurityEngine | None = None) -> dict:
    """Evaluate a single dataset file with the deterministic engine only (no LLM calls)."""
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    eng = engine or KalkanSecurityEngine()
    scans = {case["id"]: eng.prescan(case["text"]) for case in cases}
    return _report(cases, scans, eng.DANGEROUS_THRESHOLD)


def evaluate(path: Path | None = None) -> dict:
    root = Path(__file__).resolve().parent
    cases_path = path or (root / "evaluation_cases.json")
    if not cases_path.exists():
        alt = root / "data" / "evaluation" / "evaluation_cases.json"
        if alt.exists():
            cases_path = alt

    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    holdout_path = cases_path.with_name("evaluation_holdout.json")
    holdout = json.loads(holdout_path.read_text(encoding="utf-8")) if holdout_path.exists() else []
    pro_path = cases_path.with_name("evaluation_pro_100.json")
    pro_cases = json.loads(pro_path.read_text(encoding="utf-8")) if pro_path.exists() else []
    independent_path = root / "data" / "evaluation" / "evaluation_independent.json"
    independent_cases = (
        json.loads(independent_path.read_text(encoding="utf-8")) if independent_path.exists() else []
    )

    engine = KalkanSecurityEngine()
    scans = {case["id"]: engine.prescan(case["text"]) for case in cases}
    holdout_scans = {case["id"]: engine.prescan(case["text"]) for case in holdout}
    pro_scans = {case["id"]: engine.prescan(case["text"]) for case in pro_cases}
    ind_scans = {case["id"]: engine.prescan(case["text"]) for case in independent_cases}

    default = _report(cases, scans, engine.DANGEROUS_THRESHOLD)
    holdout_report = _report(holdout, holdout_scans, engine.DANGEROUS_THRESHOLD) if holdout else None
    pro_report = _report(pro_cases, pro_scans, engine.DANGEROUS_THRESHOLD) if pro_cases else None
    independent_report = (
        _report(independent_cases, ind_scans, engine.DANGEROUS_THRESHOLD) if independent_cases else None
    )
    sensitivity = {
        str(threshold): _report(cases, scans, threshold)["accuracy"]
        for threshold in (55, 60, 65, 70, 75)
    }
    return {
        **default,
        "holdout": holdout_report,
        "pro_100": pro_report,
        "independent_realistic": independent_report,
        "suspicious_threshold": engine.SUSPICIOUS_THRESHOLD,
        "dangerous_threshold": engine.DANGEROUS_THRESHOLD,
        "danger_threshold_sensitivity": sensitivity,
        "scope": (
            "Deterministik ön tarama motoru ölçümüdür (yerel LLM çağrısı yapılmaz). "
            "Sentetik setler ile bağımsız gerçekçi set ayrı raporlanır."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), ensure_ascii=False, indent=2))
