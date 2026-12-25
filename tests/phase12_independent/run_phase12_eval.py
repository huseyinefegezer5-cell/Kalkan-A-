"""Read-only PHASE 12 blind diagnostic evaluation runner for tests/phase12_independent/ (240 cases).

Strictly offline:
- Verifies manifest.json SHA-256 digests and schema integrity before running.
- Never modifies cases_unlabeled.jsonl, expected_labels.jsonl, or manifest.json.
- Never makes network, DNS, IMAP, or external LLM calls.
- Evaluates using Kalkan AI's real deterministic PhishingEngine + RiskScoringEngine.
- Reports classification (218), robustness_only (14), and ambiguous_review (8) separately,
  with explicit per-language (tr / en / mixed) and per-category breakdowns.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.engines.risk_scoring import RiskScoringEngine

DATASET_DIR = Path(__file__).resolve().parent
LABELS = ("GUVENLI", "SUPHELI", "TEHLIKELI")
VALID_SCOPES = frozenset({"classification", "robustness_only", "ambiguous_review"})

_PROTECTED_DIRS: tuple[Path, ...] = (
    DATASET_DIR,
    PROJECT_ROOT / "tests",
    PROJECT_ROOT / "kalkan_ai",
    PROJECT_ROOT / "data" / "evaluation",
    PROJECT_ROOT / "release",
    PROJECT_ROOT / "dist",
    PROJECT_ROOT / "installer",
    PROJECT_ROOT / "assets",
)
_PROTECTED_ROOT_FILES: frozenset[str] = frozenset({
    "evaluation_cases.json",
    "evaluation_holdout.json",
    "evaluation_pro_100.json",
    "evaluate_prescan.py",
    "desktop_app.py",
    "app.py",
    "security_engine.py",
    "kalkan ai.spec",
    "run_kalkan.bat",
})


def _norm_path_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def _is_within(child: Path, parent: Path) -> bool:
    child_k = _norm_path_key(child)
    parent_k = _norm_path_key(parent)
    return child_k == parent_k or child_k.startswith(parent_k + os.sep)


def validate_output_path(raw_path: str | Path) -> Path:
    """Validate that an eval output path is a safe `.json` file outside all protected project/fixture paths."""
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        raise ValueError("Çıktı dosya yolu boş olamaz.")
    if raw_str.startswith("-"):
        raise ValueError(f"Geçersiz çıktı yolu (bayrak benzeri ad reddedildi): {raw_str}")

    candidate = Path(raw_str)
    if candidate.suffix.lower() != ".json":
        raise ValueError(f"Değerlendirme raporu yalnızca .json uzantılı dosyaya yazılabilir: {raw_str}")
    if candidate.is_symlink():
        raise ValueError(f"Sembolik bağ (symlink) çıktı hedefi güvenlik gereği reddedildi: {raw_str}")
    if candidate.exists() and candidate.is_dir():
        raise ValueError(f"Çıktı yolu bir klasör olamaz: {raw_str}")

    # Check every existing ancestor for symlinks that could redirect into protected trees
    for parent in candidate.parents:
        if parent.is_symlink():
            raise ValueError(f"Sembolik bağ içeren üst dizin güvenlik gereği reddedildi: {parent}")

    abs_unres = Path(os.path.abspath(str(candidate)))
    resolved = candidate.resolve(strict=False)
    for check_path in (abs_unres, resolved):
        for pdir in _PROTECTED_DIRS:
            if _is_within(check_path, pdir.resolve(strict=False)) or _is_within(check_path, pdir):
                raise ValueError(f"Korumalı proje/veri seti dizinine yazma engellendi: {check_path}")
        if _norm_path_key(check_path.parent) == _norm_path_key(PROJECT_ROOT.resolve(strict=False)):
            if check_path.name.lower() in _PROTECTED_ROOT_FILES:
                raise ValueError(f"Korumalı kök dosya üzerine yazma engellendi: {check_path.name}")

    return resolved


def validate_dataset_alignment(
    cases: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    *,
    expected_total: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Enforce zero duplicate IDs in BOTH files, exact ID set equality, and valid expected labels."""
    if expected_total is not None and (len(cases) != expected_total or len(labels) != expected_total):
        raise RuntimeError(
            f"Kayıt sayısı uyuşmazlığı: beklenen={expected_total}, cases={len(cases)}, labels={len(labels)}"
        )

    case_by_id: dict[str, dict[str, Any]] = {}
    dup_cases: list[str] = []
    for c in cases:
        cid = str(c.get("id") or "").strip()
        if not cid:
            raise RuntimeError("cases_unlabeled.jsonl içinde boş ID tespit edildi.")
        if cid in case_by_id:
            dup_cases.append(cid)
        case_by_id[cid] = c
    if dup_cases:
        raise RuntimeError(f"cases_unlabeled.jsonl içinde yinelenen ID tespit edildi: {sorted(set(dup_cases))[:5]}")

    label_by_id: dict[str, dict[str, Any]] = {}
    dup_labels: list[str] = []
    for r in labels:
        lid = str(r.get("id") or "").strip()
        if not lid:
            raise RuntimeError("expected_labels.jsonl içinde boş ID tespit edildi.")
        if lid in label_by_id:
            dup_labels.append(lid)
        label_by_id[lid] = r
    if dup_labels:
        raise RuntimeError(f"expected_labels.jsonl içinde yinelenen ID tespit edildi: {sorted(set(dup_labels))[:5]}")

    case_ids = set(case_by_id.keys())
    label_ids = set(label_by_id.keys())
    missing_labels = sorted(case_ids - label_ids)
    extra_labels = sorted(label_ids - case_ids)
    if missing_labels or extra_labels:
        raise RuntimeError(
            f"Case ve label ID kümeleri birebir eşleşmiyor (eksik etiket={missing_labels[:5]}, fazla etiket={extra_labels[:5]})."
        )

    for cid, c in case_by_id.items():
        meta = label_by_id[cid]
        if c.get("category") != meta.get("category") or c.get("language") != meta.get("language"):
            raise RuntimeError(f"Kategori/dil uyuşmazlığı: {cid}")
        scope = str(meta.get("evaluation_scope") or "").strip()
        if scope not in VALID_SCOPES:
            raise ValueError(f"Geçersiz evaluation_scope ({cid}): {scope!r}")
        exp_lbl = str(meta.get("expected_label") or "").strip()
        if scope == "classification" and exp_lbl not in LABELS:
            raise ValueError(f"Sınıflandırma kapsamında geçersiz expected_label ({cid}): {exp_lbl!r}")
        if not exp_lbl:
            raise ValueError(f"Boş expected_label ({cid}).")

    return label_by_id


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65_536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name} satır {idx} geçersiz JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path.name} satır {idx} JSON nesnesi değil.")
            rows.append(obj)
    return rows


def verify_manifest() -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    manifest_path = DATASET_DIR / "manifest.json"
    cases_path = DATASET_DIR / "cases_unlabeled.jsonl"
    labels_path = DATASET_DIR / "expected_labels.jsonl"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for fname, fpath in (("cases_unlabeled.jsonl", cases_path), ("expected_labels.jsonl", labels_path)):
        expected_hash = str(manifest["files"][fname]["sha256"]).lower()
        actual_hash = _sha256_file(fpath).lower()
        if actual_hash != expected_hash:
            raise RuntimeError(
                f"Manifest SHA-256 uyuşmazlığı ({fname}): beklenen={expected_hash}, gerçek={actual_hash}"
            )

    cases = _load_jsonl(cases_path)
    labels = _load_jsonl(labels_path)
    validate_dataset_alignment(cases, labels, expected_total=int(manifest["total_cases"]))
    return manifest, cases, labels


def _is_crashed_row(row: dict[str, Any]) -> bool:
    return bool(row.get("crashed")) or str(row.get("predicted_label") or "").strip().upper() == "CRASH"


def _compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    if total == 0:
        return {
            "total": 0,
            "evaluated_count": 0,
            "crash_count": 0,
            "coverage_rate": 0.0,
        }

    for r in rows:
        exp = str(r.get("expected_label") or "").strip()
        if exp not in LABELS:
            raise ValueError(f"Geçersiz expected_label değeri ({r.get('id', '?')}): {exp!r}")

    crashed_rows = [r for r in rows if _is_crashed_row(r)]
    valid_rows = [r for r in rows if not _is_crashed_row(r)]
    crash_count = len(crashed_rows)
    evaluated_count = len(valid_rows)
    coverage_rate = round(evaluated_count / total, 4)

    # Threat-vs-Safe binary metrics strictly over non-crashed evaluated rows
    tp = sum(1 for r in valid_rows if r["expected_label"] != "GUVENLI" and r["predicted_label"] != "GUVENLI")
    fp = sum(1 for r in valid_rows if r["expected_label"] == "GUVENLI" and r["predicted_label"] != "GUVENLI")
    tn = sum(1 for r in valid_rows if r["expected_label"] == "GUVENLI" and r["predicted_label"] == "GUVENLI")
    fn = sum(1 for r in valid_rows if r["expected_label"] != "GUVENLI" and r["predicted_label"] == "GUVENLI")
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # Strict 3-class exact match and per-class P/R/F1/FPR strictly over non-crashed evaluated rows
    exact_correct = sum(1 for r in valid_rows if r["expected_label"] == r["predicted_label"])
    exact_acc = round(exact_correct / evaluated_count, 4) if evaluated_count else 0.0
    per_class: dict[str, dict[str, Any]] = {}
    for cls in LABELS:
        c_tp = sum(1 for r in valid_rows if r["expected_label"] == cls and r["predicted_label"] == cls)
        c_fp = sum(1 for r in valid_rows if r["expected_label"] != cls and r["predicted_label"] == cls)
        c_fn = sum(1 for r in valid_rows if r["expected_label"] == cls and r["predicted_label"] != cls)
        c_tn = sum(1 for r in valid_rows if r["expected_label"] != cls and r["predicted_label"] != cls)
        c_p = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0.0
        c_r = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 0.0
        c_f1 = (2 * c_p * c_r / (c_p + c_r)) if (c_p + c_r) else 0.0
        c_fpr = c_fp / (c_fp + c_tn) if (c_fp + c_tn) else 0.0
        per_class[cls] = {
            "support": c_tp + c_fn,
            "tp": c_tp,
            "fp": c_fp,
            "fn": c_fn,
            "tn": c_tn,
            "precision": round(c_p, 4),
            "recall": round(c_r, 4),
            "f1": round(c_f1, 4),
            "fpr": round(c_fpr, 4),
        }

    # Severe miss strictly over non-crashed evaluated rows
    tehlikeli_as_guvenli = sum(
        1 for r in valid_rows if r["expected_label"] == "TEHLIKELI" and r["predicted_label"] == "GUVENLI"
    )
    tehlikeli_as_supheli = sum(
        1 for r in valid_rows if r["expected_label"] == "TEHLIKELI" and r["predicted_label"] == "SUPHELI"
    )

    return {
        "total": total,
        "evaluated_count": evaluated_count,
        "crash_count": crash_count,
        "coverage_rate": coverage_rate,
        "exact_3class_correct": exact_correct,
        "exact_3class_accuracy": exact_acc,
        "binary_threat_vs_safe": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
        },
        "per_class": per_class,
        "tehlikeli_missed_as_guvenli": tehlikeli_as_guvenli,
        "tehlikeli_downgraded_to_supheli": tehlikeli_as_supheli,
    }


def run_evaluation() -> dict[str, Any]:
    manifest, cases, labels = verify_manifest()
    label_by_id = {str(r["id"]): r for r in labels}

    risk_engine = RiskScoringEngine()
    engine = PhishingEngine(risk_engine=risk_engine)

    classification_rows: list[dict[str, Any]] = []
    robustness_rows: list[dict[str, Any]] = []
    ambiguous_rows: list[dict[str, Any]] = []

    t0_all = time.perf_counter()
    for case in cases:
        cid = str(case["id"])
        meta = label_by_id[cid]
        scope = str(meta["evaluation_scope"])
        text = str(case.get("text") or "")

        t0 = time.perf_counter()
        crashed = False
        exc_info = ""
        scan: dict[str, Any] = {}
        try:
            scan = engine.prescan(text)
            predicted_label = str(scan.get("risk_label") or RiskScoringEngine.label_risk(int(scan.get("risk_score", 0))))
            risk_score = int(scan.get("risk_score", 0))
            risk_level = str(scan.get("risk_level", "SAFE"))
            flags = list(scan.get("flags") or [])
        except Exception as exc:
            crashed = True
            exc_info = f"{type(exc).__name__}: {exc}"
            predicted_label = "CRASH"
            risk_score = -1
            risk_level = "CRASH"
            flags = []
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        record = {
            "id": cid,
            "category": str(case["category"]),
            "language": str(case["language"]),
            "channel": str(case.get("channel") or ""),
            "evaluation_scope": scope,
            "expected_label": str(meta["expected_label"]),
            "confidence": str(meta.get("confidence") or ""),
            "rationale": str(meta.get("rationale") or ""),
            "predicted_label": predicted_label,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "flags": flags,
            "crashed": crashed,
            "exception": exc_info,
            "elapsed_ms": elapsed_ms,
            "text_len": len(text),
        }

        if scope == "classification":
            classification_rows.append(record)
        elif scope == "robustness_only":
            robustness_rows.append(record)
        elif scope == "ambiguous_review":
            ambiguous_rows.append(record)
        else:
            raise RuntimeError(f"Bilinmeyen evaluation_scope: {scope} ({cid})")

    total_elapsed_ms = round((time.perf_counter() - t0_all) * 1000.0, 2)

    by_language = {
        lang: _compute_metrics([r for r in classification_rows if r["language"] == lang])
        for lang in ("tr", "en", "mixed")
    }

    categories = sorted({r["category"] for r in classification_rows})
    by_category = {
        cat: _compute_metrics([r for r in classification_rows if r["category"] == cat])
        for cat in categories
    }

    crashed_classification = [r for r in classification_rows if _is_crashed_row(r)]
    non_crashed_classification = [r for r in classification_rows if not _is_crashed_row(r)]

    false_positives = [
        r for r in non_crashed_classification if r["expected_label"] == "GUVENLI" and r["predicted_label"] != "GUVENLI"
    ]
    false_negatives = [
        r for r in non_crashed_classification if r["expected_label"] != "GUVENLI" and r["predicted_label"] == "GUVENLI"
    ]
    severity_mismatches = [
        r
        for r in non_crashed_classification
        if r["expected_label"] != "GUVENLI"
        and r["predicted_label"] != "GUVENLI"
        and r["expected_label"] != r["predicted_label"]
    ]

    robustness_summary = {
        "total": len(robustness_rows),
        "crashes": sum(1 for r in robustness_rows if r["crashed"]),
        "max_elapsed_ms": max((r["elapsed_ms"] for r in robustness_rows), default=0.0),
        "predicted_distribution": dict(Counter(r["predicted_label"] for r in robustness_rows)),
        "cases": robustness_rows,
    }

    ambiguous_summary = {
        "total": len(ambiguous_rows),
        "crashes": sum(1 for r in ambiguous_rows if r["crashed"]),
        "predicted_distribution": dict(Counter(r["predicted_label"] for r in ambiguous_rows)),
        "cases": ambiguous_rows,
    }

    return {
        "dataset": manifest["dataset_name"],
        "version": manifest["version"],
        "manifest_verified": True,
        "total_cases": len(cases),
        "total_elapsed_ms": total_elapsed_ms,
        "classification_total": len(classification_rows),
        "classification_overall": _compute_metrics(classification_rows),
        "by_language": by_language,
        "by_category": by_category,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "severity_mismatches": severity_mismatches,
        "crashed_cases": crashed_classification,
        "robustness_only": robustness_summary,
        "ambiguous_review": ambiguous_summary,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Kalkan AI PHASE 12 read-only blind diagnostic evaluation runner.")
    parser.add_argument(
        "--output",
        dest="output_opt",
        default=None,
        help="Optional safe .json path outside protected project/fixture directories to save full report.",
    )
    parser.add_argument(
        "output_pos",
        nargs="?",
        default=None,
        help="Optional positional .json output path (backward compatible).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    raw_out = args.output_opt or args.output_pos
    out_path = validate_output_path(raw_out) if raw_out is not None else None
    report = run_evaluation()
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        f"MANIFEST_VERIFIED={report['manifest_verified']} | TOTAL={report['total_cases']} "
        f"| ELAPSED_MS={report['total_elapsed_ms']}"
    )
    print("\n=== CLASSIFICATION BY LANGUAGE (218 CASES) ===")
    for lang in ("tr", "en", "mixed"):
        m = report["by_language"][lang]
        b = m["binary_threat_vs_safe"]
        print(
            f"  {lang.upper():5s} (n={m['total']:3d}) | Binary P={b['precision']:.4f} R={b['recall']:.4f} "
            f"F1={b['f1']:.4f} FPR={b['fpr']:.4f} (TP={b['tp']} FP={b['fp']} TN={b['tn']} FN={b['fn']}) "
            f"| 3-Class Acc={m['exact_3class_accuracy']:.4f} "
            f"| TEHLIKELI->GUVENLI={m['tehlikeli_missed_as_guvenli']} TEHLIKELI->SUPHELI={m['tehlikeli_downgraded_to_supheli']}"
        )

    print("\n=== CLASSIFICATION BY CATEGORY ===")
    for cat, m in report["by_category"].items():
        b = m["binary_threat_vs_safe"]
        print(
            f"  {cat:28s} (n={m['total']:2d}) | 3-Class={m['exact_3class_correct']:2d}/{m['total']:2d} ({m['exact_3class_accuracy']:.4f}) "
            f"| Bin TP={b['tp']:2d} FP={b['fp']:2d} TN={b['tn']:2d} FN={b['fn']:2d}"
        )

    print(
        f"\nFP_COUNT={len(report['false_positives'])} | FN_COUNT={len(report['false_negatives'])} "
        f"| SEVERITY_MISMATCH={len(report['severity_mismatches'])}"
    )
    rob = report["robustness_only"]
    amb = report["ambiguous_review"]
    print(f"ROBUSTNESS_ONLY: total={rob['total']} crashes={rob['crashes']} max_ms={rob['max_elapsed_ms']} dist={rob['predicted_distribution']}")
    print(f"AMBIGUOUS_REVIEW: total={amb['total']} crashes={amb['crashes']} dist={amb['predicted_distribution']}")


if __name__ == "__main__":
    main()
