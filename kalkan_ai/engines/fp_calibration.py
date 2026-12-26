"""Clamped False-Positive Feedback Calibration Engine (PAKET 8A).

Security & Analytical Invariants:
- Hard clamping: a single factor can NEVER be reduced by more than `MAX_FACTOR_ADJUSTMENT = 10` pts,
  and total deduction across an analysis can NEVER exceed `MAX_TOTAL_CALIBRATION_DEDUCTION = 15` pts.
- Critical exploit/injection/spoofing factors (`PROTECTED_CRITICAL_FACTORS`) are IMMUNE to
  calibration and ALWAYS yield 0 deduction, even after 10,000 false-positive reports.
- Critical-severity scans (score >= 80) or scans containing any protected factor NEVER receive
  a calibration deduction.
- Automated/LLM actors cannot record calibration feedback (explicit analyst action only).
- Tampered/malformed persisted JSON (negative/NaN/Infinity/huge counts or oversized maps) is
  strictly sanitized and clamped on load.
- Demo Mode safe: persists only through the active `settings_repo` (isolated SQLite in Demo Mode).
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any, Iterable, Sequence

from kalkan_ai.core.sanitization import strip_bidi_controls

SETTINGS_KEY = "fp_calibration_state_v1"

MIN_FP_REPORTS_FOR_CALIBRATION = 3
MAX_FACTOR_ADJUSTMENT = 10
MAX_TOTAL_CALIBRATION_DEDUCTION = 15
CRITICAL_SCORE_FLOOR = 80
MAX_TRACKED_FACTORS = 100
MAX_STORED_FP_COUNT = 1000

_FACTOR_CODE_RE = re.compile(r"^[a-z0-9_.-]{2,64}$")

_FORBIDDEN_ACTORS: frozenset[str] = frozenset({
    "",
    "system",
    "auto",
    "llm",
    "lm_studio",
    "ollama",
    "llama_server",
    "soc_assistant",
    "correlation_engine",
    "analysis_service",
})

# Security-critical deterministic factors that MUST NEVER be weakened by FP feedback.
PROTECTED_CRITICAL_FACTORS: frozenset[str] = frozenset({
    "clickfix_or_obfuscated_exec",
    "clickfix_lure",
    "fake_captcha_clickfix",
    "msiexec_obfuscated_remote",
    "etherhiding_rpc",
    "unicode_obfuscation_clickfix",
    "prompt_injection_active",
    "prompt_injection_delimiter",
    "prompt_injection_override",
    "dangerous_attachment",
    "double_extension_attachment",
    "auth_header_fail",
    "header_smuggling",
    "reply_to_mismatch",
    "homograph_idn_spoof",
    "lookalike_brand_domain",
    "credential_url_combo",
    "account_threat_url_combo",
})


def _sanitize_factor_code(raw: Any) -> str:
    cleaned = strip_bidi_controls(str(raw or "")).strip().lower()
    if not cleaned or not _FACTOR_CODE_RE.fullmatch(cleaned):
        return ""
    return cleaned


def _safe_clamped_count(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        return 0
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(val):
        return 0
    return max(0, min(MAX_STORED_FP_COUNT, int(val)))


def _is_forbidden_actor(actor: str) -> bool:
    low = strip_bidi_controls(str(actor or "")).strip().lower()
    if not low or low in _FORBIDDEN_ACTORS:
        return True
    return low.startswith(("llm", "lm_studio", "auto", "system"))


def adjustment_for_fp_count(fp_count: int) -> int:
    """Deterministic stepped clamping curve mapping FP count -> [0, MAX_FACTOR_ADJUSTMENT]."""
    c = _safe_clamped_count(fp_count)
    if c < MIN_FP_REPORTS_FOR_CALIBRATION:
        return 0
    if c <= 4:
        return min(4, MAX_FACTOR_ADJUSTMENT)
    if c <= 7:
        return min(7, MAX_FACTOR_ADJUSTMENT)
    return MAX_FACTOR_ADJUSTMENT


@dataclass(frozen=True)
class CalibrationAdjustment:
    """Explainable clamped calibration adjustment computed for a set of risk factors."""

    total_deduction: int = 0
    per_factor_deductions: tuple[tuple[str, int], ...] = ()
    blocked_by_critical_factor: bool = False
    clamped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_deduction": self.total_deduction,
            "per_factor_deductions": [
                {"code": code, "deduction": pts} for code, pts in self.per_factor_deductions
            ],
            "blocked_by_critical_factor": self.blocked_by_critical_factor,
            "clamped": self.clamped,
        }


class FalsePositiveCalibrator:
    """Tracks analyst-confirmed false positives per non-critical factor with strict clamping."""

    def __init__(self, settings_repo: Any | None = None):
        self.settings_repo = settings_repo
        self._counts: dict[str, int] = {}
        self.reload()

    def reload(self) -> None:
        """Load and sanitize persisted FP counts from settings_repo (fail-safe on corruption)."""
        self._counts = {}
        if self.settings_repo is None:
            return
        try:
            raw = self.settings_repo.get(SETTINGS_KEY, {})
        except Exception:
            raw = {}
        if not isinstance(raw, dict):
            return
        raw_counts = raw.get("factor_counts") if isinstance(raw.get("factor_counts"), dict) else raw
        if not isinstance(raw_counts, dict):
            return
        for k, v in raw_counts.items():
            if len(self._counts) >= MAX_TRACKED_FACTORS:
                break
            code = _sanitize_factor_code(k)
            if not code or code in PROTECTED_CRITICAL_FACTORS:
                continue
            cnt = _safe_clamped_count(v)
            if cnt > 0:
                self._counts[code] = cnt

    def _save(self) -> None:
        if self.settings_repo is None:
            return
        payload = {
            "version": 1,
            "factor_counts": dict(sorted(self._counts.items())[:MAX_TRACKED_FACTORS]),
        }
        self.settings_repo.set(SETTINGS_KEY, payload)

    def get_factor_count(self, code: str) -> int:
        clean = _sanitize_factor_code(code)
        if not clean or clean in PROTECTED_CRITICAL_FACTORS:
            return 0
        return self._counts.get(clean, 0)

    def get_factor_adjustment(self, code: str) -> int:
        """Return clamped deduction [0, MAX_FACTOR_ADJUSTMENT] for a single factor code."""
        clean = _sanitize_factor_code(code)
        if not clean or clean in PROTECTED_CRITICAL_FACTORS:
            return 0
        return adjustment_for_fp_count(self._counts.get(clean, 0))

    def record_false_positive(
        self,
        factor_codes: Iterable[str],
        *,
        actor: str = "analyst",
        incident_id: str = "",
    ) -> dict[str, Any]:
        """Record analyst-confirmed false positive feedback for eligible non-critical factors."""
        if _is_forbidden_actor(actor):
            raise PermissionError(
                f"Otomatik veya LLM aktörü yanlış alarm kalibrasyonu güncelleyemez: {actor!r}"
            )
        recorded: list[str] = []
        skipped_protected: list[str] = []
        seen: set[str] = set()
        for raw_code in factor_codes:
            code = _sanitize_factor_code(raw_code)
            if not code or code in seen:
                continue
            seen.add(code)
            if code in PROTECTED_CRITICAL_FACTORS:
                skipped_protected.append(code)
                continue
            if code not in self._counts and len(self._counts) >= MAX_TRACKED_FACTORS:
                continue
            self._counts[code] = min(MAX_STORED_FP_COUNT, self._counts.get(code, 0) + 1)
            recorded.append(code)

        if recorded:
            self._save()

        return {
            "incident_id": strip_bidi_controls(str(incident_id or "")),
            "recorded": recorded,
            "skipped_protected": skipped_protected,
            "active_calibrated_factors": sum(
                1 for cnt in self._counts.values() if cnt >= MIN_FP_REPORTS_FOR_CALIBRATION
            ),
        }

    def compute_calibration_deduction(
        self,
        factors: Sequence[Any],
        *,
        raw_score: int,
    ) -> CalibrationAdjustment:
        """Compute strictly clamped total calibration deduction for an analysis's risk factors."""
        bounded_score = max(0, min(100, int(raw_score)))
        if bounded_score <= 0:
            return CalibrationAdjustment()

        # Critical-severity scans are immune to calibration deductions
        if bounded_score >= CRITICAL_SCORE_FLOOR:
            return CalibrationAdjustment(total_deduction=0, blocked_by_critical_factor=True)

        extracted_codes: list[str] = []
        for f in factors:
            if isinstance(f, dict):
                code = _sanitize_factor_code(f.get("code", ""))
                pts = int(f.get("points", 0) or 0)
            else:
                code = _sanitize_factor_code(getattr(f, "code", ""))
                pts = int(getattr(f, "points", 0) or 0)
            if not code or pts <= 0:
                continue
            if code in PROTECTED_CRITICAL_FACTORS:
                return CalibrationAdjustment(total_deduction=0, blocked_by_critical_factor=True)
            if code not in extracted_codes:
                extracted_codes.append(code)

        if not extracted_codes:
            return CalibrationAdjustment()

        per_factor: list[tuple[str, int]] = []
        raw_deduction = 0
        for code in extracted_codes:
            adj = self.get_factor_adjustment(code)
            if adj > 0:
                per_factor.append((code, adj))
                raw_deduction += adj

        clamped_deduction = max(0, min(MAX_TOTAL_CALIBRATION_DEDUCTION, bounded_score, raw_deduction))
        was_clamped = raw_deduction > MAX_TOTAL_CALIBRATION_DEDUCTION
        return CalibrationAdjustment(
            total_deduction=clamped_deduction,
            per_factor_deductions=tuple(per_factor),
            blocked_by_critical_factor=False,
            clamped=was_clamped,
        )

    def reset(self) -> None:
        """Clear all stored FP calibration feedback."""
        self._counts = {}
        self._save()

    def get_summary(self) -> dict[str, Any]:
        """Return a UI-friendly summary of tracked and active calibrated factors."""
        active = {
            code: {
                "fp_count": cnt,
                "deduction": adjustment_for_fp_count(cnt),
            }
            for code, cnt in sorted(self._counts.items())
            if cnt >= MIN_FP_REPORTS_FOR_CALIBRATION
        }
        return {
            "tracked_factors": len(self._counts),
            "active_factors": len(active),
            "max_factor_deduction": MAX_FACTOR_ADJUSTMENT,
            "max_total_deduction": MAX_TOTAL_CALIBRATION_DEDUCTION,
            "min_reports_threshold": MIN_FP_REPORTS_FOR_CALIBRATION,
            "active_details": active,
        }


__all__ = [
    "CRITICAL_SCORE_FLOOR",
    "CalibrationAdjustment",
    "FalsePositiveCalibrator",
    "MAX_FACTOR_ADJUSTMENT",
    "MAX_STORED_FP_COUNT",
    "MAX_TOTAL_CALIBRATION_DEDUCTION",
    "MAX_TRACKED_FACTORS",
    "MIN_FP_REPORTS_FOR_CALIBRATION",
    "PROTECTED_CRITICAL_FACTORS",
    "SETTINGS_KEY",
    "adjustment_for_fp_count",
]
