"""Local AI model orchestration, VRAM/context budget profiles (RTX 4070 / 8 GB tuned), and TTFT telemetry (PAKET 8C).

Security & Reliability Invariants:
- Strictly local-only orchestration; zero network calls, zero DB writes, zero PII stored in telemetry.
- Defensive clamping against corrupted/malicious hardware telemetry (NaN, Inf, negative, extreme values, BiDi).
- Bounded in-memory telemetry ring buffer (`MAX_TELEMETRY_SAMPLES = 32`) prevents unbounded memory growth.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import math
import threading
import time
from typing import Any

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.services.hardware_profile import (
    HardwareProfile,
    TIER_LIGHT,
    TIER_MEDIUM,
    TIER_STRONG,
)

PROFILE_LIGHT_CPU = "light_cpu"
PROFILE_MEDIUM_6GB = "medium_6gb"
PROFILE_MEDIUM_8GB_RTX4070 = "medium_8gb_rtx4070"
PROFILE_STRONG_12GB = "strong_12gb"

VALID_BUDGET_PROFILES: tuple[str, ...] = (
    PROFILE_LIGHT_CPU,
    PROFILE_MEDIUM_6GB,
    PROFILE_MEDIUM_8GB_RTX4070,
    PROFILE_STRONG_12GB,
)

MAX_TELEMETRY_SAMPLES = 32
_MIN_CTX = 1024
_MAX_CTX = 16384
_MIN_CONTEXT_CHARS = 1200
_MAX_CONTEXT_CHARS = 12000
_MIN_RAG_CHARS = 600
_MAX_RAG_CHARS = 6000
_MIN_QUESTION_CHARS = 800
_MAX_QUESTION_CHARS = 4000
_MIN_OUTPUT_TOKENS = 256
_MAX_OUTPUT_TOKENS = 1200


def _safe_float(val: Any, *, default: float = 0.0, lo: float = 0.0, hi: float = 1_000_000.0) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return max(lo, min(hi, f))


def _safe_int(val: Any, *, default: int = 0, lo: int = 0, hi: int = 1_000_000) -> int:
    try:
        i = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, i))


@dataclass(frozen=True)
class ContextBudgetProfile:
    """Bounded VRAM & local context budget profile for predictable latency and JSON stability."""

    profile_id: str
    tier: str
    label_tr: str
    label_en: str
    ctx_size: int
    max_context_chars: int
    max_rag_chars: int
    max_question_chars: int
    max_output_tokens: int
    gpu_layers: int
    kv_cache_quant: str
    recommended_model_id: str
    recommended_quantization: str
    staged_summary_trigger_chars: int
    staged_summary_trigger_iocs: int
    staged_summary_trigger_lines: int
    summary_tr: str
    summary_en: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "tier": self.tier,
            "label_tr": self.label_tr,
            "label_en": self.label_en,
            "ctx_size": self.ctx_size,
            "max_context_chars": self.max_context_chars,
            "max_rag_chars": self.max_rag_chars,
            "max_question_chars": self.max_question_chars,
            "max_output_tokens": self.max_output_tokens,
            "gpu_layers": self.gpu_layers,
            "kv_cache_quant": self.kv_cache_quant,
            "recommended_model_id": self.recommended_model_id,
            "recommended_quantization": self.recommended_quantization,
            "staged_summary_trigger_chars": self.staged_summary_trigger_chars,
            "staged_summary_trigger_iocs": self.staged_summary_trigger_iocs,
            "staged_summary_trigger_lines": self.staged_summary_trigger_lines,
            "summary_tr": self.summary_tr,
            "summary_en": self.summary_en,
        }


def resolve_context_budget_profile(
    hardware_profile: HardwareProfile | None = None,
    *,
    override_profile_id: str | None = None,
) -> ContextBudgetProfile:
    """Deterministically select a VRAM-safe local context budget profile.

    Specifically optimizes the 7.5–11.9 GB VRAM tier (e.g., NVIDIA RTX 4070 / 8 GB VRAM) with
    a balanced `4096`–`6144` context window, `Q4_K_M` + `q8_0` KV-cache budget, and staged
    summarization thresholds that prevent OOM spillover and JSON truncation.
    """
    override = str(override_profile_id or "").strip().lower()
    if override == PROFILE_STRONG_12GB:
        return _build_strong_profile()
    if override == PROFILE_MEDIUM_8GB_RTX4070:
        return _build_8gb_rtx4070_profile(vram_gb=8.0, total_ram_gb=16.0, gpu_name="8 GB VRAM / RTX 4070")
    if override == PROFILE_MEDIUM_6GB:
        return _build_6gb_medium_profile(vram_gb=6.0, total_ram_gb=16.0, gpu_name="6 GB VRAM")
    if override == PROFILE_LIGHT_CPU:
        return _build_light_profile()

    if hardware_profile is None:
        return _build_8gb_rtx4070_profile(vram_gb=8.0, total_ram_gb=16.0, gpu_name="")

    vram = _safe_float(getattr(hardware_profile, "gpu_vram_gb", 0.0), default=0.0, lo=0.0, hi=512.0)
    total_ram = _safe_float(getattr(hardware_profile, "total_ram_gb", 0.0), default=0.0, lo=0.0, hi=2048.0)
    gpu_name = strip_bidi_controls(str(getattr(hardware_profile, "gpu_name", "") or "")).strip()[:80]

    if vram >= 12.0:
        return _build_strong_profile(vram_gb=vram, gpu_name=gpu_name)
    if vram >= 7.5:
        return _build_8gb_rtx4070_profile(vram_gb=vram, total_ram_gb=total_ram, gpu_name=gpu_name)
    if vram >= 6.0:
        return _build_6gb_medium_profile(vram_gb=vram, total_ram_gb=total_ram, gpu_name=gpu_name)
    return _build_light_profile(vram_gb=vram, total_ram_gb=total_ram, gpu_name=gpu_name)


def _build_light_profile(
    *,
    vram_gb: float = 0.0,
    total_ram_gb: float = 8.0,
    gpu_name: str = "",
) -> ContextBudgetProfile:
    return ContextBudgetProfile(
        profile_id=PROFILE_LIGHT_CPU,
        tier=TIER_LIGHT,
        label_tr="Hafif / CPU Bütçesi",
        label_en="Light / CPU Budget",
        ctx_size=_safe_int(2048, lo=_MIN_CTX, hi=_MAX_CTX),
        max_context_chars=_safe_int(2800, lo=_MIN_CONTEXT_CHARS, hi=_MAX_CONTEXT_CHARS),
        max_rag_chars=_safe_int(1400, lo=_MIN_RAG_CHARS, hi=_MAX_RAG_CHARS),
        max_question_chars=_safe_int(1600, lo=_MIN_QUESTION_CHARS, hi=_MAX_QUESTION_CHARS),
        max_output_tokens=_safe_int(512, lo=_MIN_OUTPUT_TOKENS, hi=_MAX_OUTPUT_TOKENS),
        gpu_layers=0,
        kv_cache_quant="q8_0",
        recommended_model_id="qwen2.5-3b-instruct-q4_k_m",
        recommended_quantization="Q4_K_M",
        staged_summary_trigger_chars=1000,
        staged_summary_trigger_iocs=5,
        staged_summary_trigger_lines=12,
        summary_tr="2048 ctx · 2800 krk bağlam · 1400 krk RAG · 1.5B–3B Q4_K_M (CPU)",
        summary_en="2048 ctx · 2800 ch context · 1400 ch RAG · 1.5B–3B Q4_K_M (CPU)",
    )


def _build_6gb_medium_profile(
    *,
    vram_gb: float = 6.0,
    total_ram_gb: float = 16.0,
    gpu_name: str = "",
) -> ContextBudgetProfile:
    return ContextBudgetProfile(
        profile_id=PROFILE_MEDIUM_6GB,
        tier=TIER_MEDIUM,
        label_tr="Orta (6 GB VRAM Dengeli)",
        label_en="Medium (6 GB VRAM Balanced)",
        ctx_size=_safe_int(4096, lo=_MIN_CTX, hi=_MAX_CTX),
        max_context_chars=_safe_int(3800, lo=_MIN_CONTEXT_CHARS, hi=_MAX_CONTEXT_CHARS),
        max_rag_chars=_safe_int(1800, lo=_MIN_RAG_CHARS, hi=_MAX_RAG_CHARS),
        max_question_chars=_safe_int(1800, lo=_MIN_QUESTION_CHARS, hi=_MAX_QUESTION_CHARS),
        max_output_tokens=_safe_int(600, lo=_MIN_OUTPUT_TOKENS, hi=_MAX_OUTPUT_TOKENS),
        gpu_layers=26,
        kv_cache_quant="q8_0",
        recommended_model_id="qwen2.5-7b-instruct-q4_k_m",
        recommended_quantization="Q4_K_M",
        staged_summary_trigger_chars=1200,
        staged_summary_trigger_iocs=5,
        staged_summary_trigger_lines=14,
        summary_tr="4096 ctx · 3800 krk bağlam · 1800 krk RAG · 7B Q4_K_M (26 GPU katmanı)",
        summary_en="4096 ctx · 3800 ch context · 1800 ch RAG · 7B Q4_K_M (26 GPU layers)",
    )


def _build_8gb_rtx4070_profile(
    *,
    vram_gb: float = 8.0,
    total_ram_gb: float = 16.0,
    gpu_name: str = "",
) -> ContextBudgetProfile:
    # RTX 4070 (8 GB Laptop / Desktop) & 8–11 GB VRAM class:
    # 7B–9B Q4_K_M (~4.7–5.5 GB) + q8_0 KV cache (~0.5–0.8 GB) fits cleanly in 8 GB VRAM
    # without PCIe spill while keeping TTFT responsive and JSON output complete.
    is_rtx4070 = "4070" in gpu_name.lower()
    ctx = 6144 if (vram_gb >= 7.8 and total_ram_gb >= 16.0) else 4096
    gpu_layers = 35 if vram_gb >= 7.8 else 32
    tag_tr = "RTX 4070 / 8 GB VRAM" if is_rtx4070 else "8 GB VRAM (RTX 4070 Sınıfı)"
    tag_en = "RTX 4070 / 8 GB VRAM" if is_rtx4070 else "8 GB VRAM (RTX 4070 Class)"
    return ContextBudgetProfile(
        profile_id=PROFILE_MEDIUM_8GB_RTX4070,
        tier=TIER_MEDIUM,
        label_tr=f"Orta · {tag_tr}",
        label_en=f"Medium · {tag_en}",
        ctx_size=_safe_int(ctx, lo=_MIN_CTX, hi=_MAX_CTX),
        max_context_chars=_safe_int(4400, lo=_MIN_CONTEXT_CHARS, hi=_MAX_CONTEXT_CHARS),
        max_rag_chars=_safe_int(2200, lo=_MIN_RAG_CHARS, hi=_MAX_RAG_CHARS),
        max_question_chars=_safe_int(2000, lo=_MIN_QUESTION_CHARS, hi=_MAX_QUESTION_CHARS),
        max_output_tokens=_safe_int(680, lo=_MIN_OUTPUT_TOKENS, hi=_MAX_OUTPUT_TOKENS),
        gpu_layers=gpu_layers,
        kv_cache_quant="q8_0",
        recommended_model_id="qwen2.5-7b-instruct-q4_k_m",
        recommended_quantization="Q4_K_M",
        staged_summary_trigger_chars=1400,
        staged_summary_trigger_iocs=6,
        staged_summary_trigger_lines=16,
        summary_tr=(
            f"{ctx} ctx · 4400 krk bağlam · 2200 krk RAG · 7B–9B Q4_K_M "
            f"({gpu_layers} GPU katmanı, q8_0 KV)"
        ),
        summary_en=(
            f"{ctx} ctx · 4400 ch context · 2200 ch RAG · 7B–9B Q4_K_M "
            f"({gpu_layers} GPU layers, q8_0 KV)"
        ),
    )


def _build_strong_profile(
    *,
    vram_gb: float = 16.0,
    gpu_name: str = "",
) -> ContextBudgetProfile:
    return ContextBudgetProfile(
        profile_id=PROFILE_STRONG_12GB,
        tier=TIER_STRONG,
        label_tr="Güçlü (12+ GB VRAM)",
        label_en="Strong (12+ GB VRAM)",
        ctx_size=_safe_int(8192, lo=_MIN_CTX, hi=_MAX_CTX),
        max_context_chars=_safe_int(6400, lo=_MIN_CONTEXT_CHARS, hi=_MAX_CONTEXT_CHARS),
        max_rag_chars=_safe_int(3200, lo=_MIN_RAG_CHARS, hi=_MAX_RAG_CHARS),
        max_question_chars=_safe_int(2400, lo=_MIN_QUESTION_CHARS, hi=_MAX_QUESTION_CHARS),
        max_output_tokens=_safe_int(800, lo=_MIN_OUTPUT_TOKENS, hi=_MAX_OUTPUT_TOKENS),
        gpu_layers=99,
        kv_cache_quant="f16",
        recommended_model_id="qwen2.5-14b-instruct-q4_k_m",
        recommended_quantization="Q4_K_M",
        staged_summary_trigger_chars=2000,
        staged_summary_trigger_iocs=8,
        staged_summary_trigger_lines=24,
        summary_tr="8192 ctx · 6400 krk bağlam · 3200 krk RAG · 14B+ Q4_K_M (tam GPU)",
        summary_en="8192 ctx · 6400 ch context · 3200 ch RAG · 14B+ Q4_K_M (full GPU)",
    )


@dataclass(frozen=True)
class InferenceTelemetrySample:
    """Privacy-safe numeric telemetry sample for local LLM inference (zero PII, zero prompt text)."""

    timestamp_monotonic: float
    backend: str
    model: str
    ttft_ms: float | None
    total_latency_ms: float
    streamed: bool
    prompt_chars: int
    output_chars: int
    schema_valid: bool
    repair_retried: bool
    staged_summarized: bool
    profile_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "model": self.model,
            "ttft_ms": self.ttft_ms,
            "total_latency_ms": self.total_latency_ms,
            "streamed": self.streamed,
            "prompt_chars": self.prompt_chars,
            "output_chars": self.output_chars,
            "schema_valid": self.schema_valid,
            "repair_retried": self.repair_retried,
            "staged_summarized": self.staged_summarized,
            "profile_id": self.profile_id,
        }


class LocalModelOrchestrator:
    """Coordinates VRAM-aware context budgets and bounded TTFT/latency telemetry for local LLMs."""

    def __init__(
        self,
        *,
        hardware_profile: HardwareProfile | None = None,
        override_profile_id: str | None = None,
        max_samples: int = MAX_TELEMETRY_SAMPLES,
    ):
        self._lock = threading.Lock()
        self._hardware_profile: HardwareProfile | None = hardware_profile
        self._override_profile_id: str | None = override_profile_id
        self._samples: deque[InferenceTelemetrySample] = deque(
            maxlen=max(4, min(128, int(max_samples)))
        )

    @property
    def hardware_profile(self) -> HardwareProfile | None:
        with self._lock:
            return self._hardware_profile

    def set_hardware_profile(self, profile: HardwareProfile | None) -> ContextBudgetProfile:
        with self._lock:
            self._hardware_profile = profile
        return self.get_budget_profile()

    def get_budget_profile(self) -> ContextBudgetProfile:
        with self._lock:
            hw = self._hardware_profile
            ovr = self._override_profile_id
        return resolve_context_budget_profile(hw, override_profile_id=ovr)

    def record_inference(
        self,
        *,
        backend: str,
        model: str,
        ttft_ms: float | None,
        total_latency_ms: float,
        streamed: bool = False,
        prompt_chars: int = 0,
        output_chars: int = 0,
        schema_valid: bool = True,
        repair_retried: bool = False,
        staged_summarized: bool = False,
        profile_id: str = "",
    ) -> InferenceTelemetrySample:
        """Record a bounded, PII-free inference latency sample."""
        safe_ttft = (
            round(_safe_float(ttft_ms, default=0.0, lo=0.0, hi=600_000.0), 1)
            if ttft_ms is not None
            else None
        )
        safe_total = round(_safe_float(total_latency_ms, default=0.0, lo=0.0, hi=600_000.0), 1)
        clean_backend = strip_bidi_controls(str(backend or "local")).strip()[:40] or "local"
        clean_model = strip_bidi_controls(str(model or "")).strip()[:80]
        clean_prof = strip_bidi_controls(str(profile_id or self.get_budget_profile().profile_id)).strip()[:40]

        sample = InferenceTelemetrySample(
            timestamp_monotonic=time.monotonic(),
            backend=clean_backend,
            model=clean_model,
            ttft_ms=safe_ttft,
            total_latency_ms=safe_total,
            streamed=bool(streamed),
            prompt_chars=_safe_int(prompt_chars, lo=0, hi=500_000),
            output_chars=_safe_int(output_chars, lo=0, hi=500_000),
            schema_valid=bool(schema_valid),
            repair_retried=bool(repair_retried),
            staged_summarized=bool(staged_summarized),
            profile_id=clean_prof,
        )
        with self._lock:
            self._samples.append(sample)
        return sample

    def get_latency_stats(self) -> dict[str, Any]:
        """Return aggregated TTFT, total latency, and schema stability statistics."""
        with self._lock:
            items = list(self._samples)
        if not items:
            return {
                "sample_count": 0,
                "last_ttft_ms": None,
                "avg_ttft_ms": None,
                "last_total_ms": None,
                "avg_total_ms": None,
                "schema_error_count": 0,
                "repair_retry_count": 0,
                "staged_summary_count": 0,
                "schema_success_rate_pct": 100.0,
            }
        ttfts = [s.ttft_ms for s in items if s.ttft_ms is not None]
        totals = [s.total_latency_ms for s in items]
        schema_ok = sum(1 for s in items if s.schema_valid)
        schema_err = len(items) - schema_ok
        repairs = sum(1 for s in items if s.repair_retried)
        staged = sum(1 for s in items if s.staged_summarized)
        return {
            "sample_count": len(items),
            "last_ttft_ms": ttfts[-1] if ttfts else None,
            "avg_ttft_ms": round(sum(ttfts) / len(ttfts), 1) if ttfts else None,
            "last_total_ms": totals[-1],
            "avg_total_ms": round(sum(totals) / len(totals), 1),
            "schema_error_count": schema_err,
            "repair_retry_count": repairs,
            "staged_summary_count": staged,
            "schema_success_rate_pct": round((schema_ok / len(items)) * 100.0, 1),
        }

    def build_engine_summary(
        self,
        *,
        backend: str = "",
        endpoint: str = "",
        model: str = "",
        lang: str = "tr",
    ) -> dict[str, Any]:
        """Build a clean, concise TR/EN summary for Settings -> Local AI & Privacy."""
        is_en = str(lang or "tr").strip().lower().startswith("en")
        budget = self.get_budget_profile()
        stats = self.get_latency_stats()

        if stats["sample_count"] > 0:
            ttft_part = (
                f"TTFT {stats['last_ttft_ms']:.0f} ms"
                if stats["last_ttft_ms"] is not None
                else ("TTFT —" if is_en else "TTFT —")
            )
            total_part = (
                f"Total {stats['last_total_ms']:.0f} ms (avg {stats['avg_total_ms']:.0f} ms)"
                if is_en
                else f"Toplam {stats['last_total_ms']:.0f} ms (ort. {stats['avg_total_ms']:.0f} ms)"
            )
            schema_part = (
                f"JSON OK {stats['schema_success_rate_pct']:.0f}%"
                if is_en
                else f"JSON Başarı %{stats['schema_success_rate_pct']:.0f}"
            )
            latency_text = f"{ttft_part} · {total_part} · {schema_part}"
        else:
            latency_text = (
                "No local inference measured yet (TTFT & total latency auto-tracked)"
                if is_en
                else "Henüz yerel çıkarım ölçümü yok (TTFT ve toplam gecikme otomatik izlenir)"
            )

        staged_text = (
            f"Active (auto-condenses logs >{budget.staged_summary_trigger_chars} chars or >={budget.staged_summary_trigger_iocs} IOCs)"
            if is_en
            else f"Aktif (>{budget.staged_summary_trigger_chars} krk log veya >={budget.staged_summary_trigger_iocs} IOC otomatik özetlenir)"
        )

        return {
            "profile_id": budget.profile_id,
            "profile_label": budget.label_en if is_en else budget.label_tr,
            "budget_summary": budget.summary_en if is_en else budget.summary_tr,
            "latency_summary": latency_text,
            "staged_summary": staged_text,
            "backend": strip_bidi_controls(str(backend or "")).strip()[:40],
            "endpoint": strip_bidi_controls(str(endpoint or "")).strip()[:120],
            "model": strip_bidi_controls(str(model or "")).strip()[:80],
            "stats": stats,
            "budget": budget.to_dict(),
        }


__all__ = [
    "ContextBudgetProfile",
    "InferenceTelemetrySample",
    "LocalModelOrchestrator",
    "MAX_TELEMETRY_SAMPLES",
    "PROFILE_LIGHT_CPU",
    "PROFILE_MEDIUM_6GB",
    "PROFILE_MEDIUM_8GB_RTX4070",
    "PROFILE_STRONG_12GB",
    "VALID_BUDGET_PROFILES",
    "resolve_context_budget_profile",
]
