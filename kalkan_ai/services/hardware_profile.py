"""Hardware profile classification service for local LLM sizing (PAKET 5A).

Security invariants:
- Pure classification logic inside `kalkan_ai/services/` — zero `subprocess`, `ctypes`, `socket`,
  `requests`, or schema DDL imports.
- Low-level read-only hardware probing is delegated to `kalkan_ai.endpoint.hardware_probe` and can
  be injected/mocked cleanly in unit tests.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any, Callable

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.endpoint.hardware_probe import RawHardwareSnapshot, probe_local_hardware

TIER_LIGHT = "light"
TIER_MEDIUM = "medium"
TIER_STRONG = "strong"
VALID_HARDWARE_TIERS: tuple[str, ...] = (TIER_LIGHT, TIER_MEDIUM, TIER_STRONG)

MEDIUM_VRAM_MIN_GB = 6.0
STRONG_VRAM_MIN_GB = 12.0


@dataclass(frozen=True)
class HardwareProfile:
    """Classified local hardware capability profile with recommended local LLM tier."""

    tier: str  # "light" | "medium" | "strong"
    total_ram_gb: float
    available_ram_gb: float
    gpu_name: str
    gpu_vram_gb: float
    gpu_vendor: str
    cpu_cores: int
    recommended_model_range: str
    recommended_quantization: str
    recommended_model_id: str
    label_tr: str
    label_en: str
    summary_tr: str
    summary_en: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "total_ram_gb": self.total_ram_gb,
            "available_ram_gb": self.available_ram_gb,
            "gpu_name": self.gpu_name,
            "gpu_vram_gb": self.gpu_vram_gb,
            "gpu_vendor": self.gpu_vendor,
            "cpu_cores": self.cpu_cores,
            "recommended_model_range": self.recommended_model_range,
            "recommended_quantization": self.recommended_quantization,
            "recommended_model_id": self.recommended_model_id,
            "label_tr": self.label_tr,
            "label_en": self.label_en,
            "summary_tr": self.summary_tr,
            "summary_en": self.summary_en,
        }


def _safe_gb(value: Any, *, max_gb: float = 4096.0) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(num):
        return 0.0
    return max(0.0, min(max_gb, round(num, 2)))


def classify_hardware(snapshot: RawHardwareSnapshot) -> HardwareProfile:
    """Deterministically classify a `RawHardwareSnapshot` into Light, Medium, or Strong tier."""
    total_ram = _safe_gb(snapshot.total_ram_gb, max_gb=4096.0)
    avail_ram = min(total_ram, _safe_gb(snapshot.available_ram_gb, max_gb=4096.0)) if total_ram > 0 else _safe_gb(snapshot.available_ram_gb, max_gb=4096.0)
    vram = _safe_gb(snapshot.gpu_vram_gb, max_gb=512.0)
    gpu_name = strip_bidi_controls(str(snapshot.gpu_name or "")).strip()[:80]
    vendor = strip_bidi_controls(str(snapshot.gpu_vendor or "cpu")).strip().lower()[:24] or "cpu"
    try:
        cores = max(1, min(512, int(snapshot.cpu_cores or 1)))
    except (TypeError, ValueError):
        cores = 1

    if vram >= STRONG_VRAM_MIN_GB:
        tier = TIER_STRONG
        model_range = "14B+"
        quant = "Q4_K_M"
        rec_id = "qwen2.5-14b-instruct-q4_k_m"
        label_tr = "Güçlü"
        label_en = "Strong"
        summary_tr = (
            f"Güçlü Profil ({gpu_name or 'GPU'} · {vram:.1f} GB VRAM, {total_ram:.1f} GB RAM): "
            "14B+ (Q4_K_M) yerel modeller önerilir."
        )
        summary_en = (
            f"Strong Profile ({gpu_name or 'GPU'} · {vram:.1f} GB VRAM, {total_ram:.1f} GB RAM): "
            "14B+ (Q4_K_M) local models recommended."
        )
    elif vram >= MEDIUM_VRAM_MIN_GB:
        tier = TIER_MEDIUM
        model_range = "4B–9B"
        quant = "Q4_K_M"
        rec_id = "qwen2.5-7b-instruct-q4_k_m"
        label_tr = "Orta"
        label_en = "Medium"
        summary_tr = (
            f"Orta Profil ({gpu_name or 'GPU'} · {vram:.1f} GB VRAM, {total_ram:.1f} GB RAM): "
            "4B–9B (Q4_K_M) yerel modeller önerilir."
        )
        summary_en = (
            f"Medium Profile ({gpu_name or 'GPU'} · {vram:.1f} GB VRAM, {total_ram:.1f} GB RAM): "
            "4B–9B (Q4_K_M) local models recommended."
        )
    else:
        tier = TIER_LIGHT
        model_range = "Deterministik / 1.5B–3B"
        quant = "Q4_K_M"
        rec_id = "qwen2.5-3b-instruct-q4_k_m"
        label_tr = "Hafif"
        label_en = "Light"
        gpu_part = f"{gpu_name} · {vram:.1f} GB VRAM" if gpu_name and vram > 0 else "CPU"
        summary_tr = (
            f"Hafif Profil ({gpu_part}, {total_ram:.1f} GB RAM / {avail_ram:.1f} GB boş): "
            "Deterministik ön tarama modu veya 1.5B–3B (Q4_K_M) önerilir."
        )
        summary_en = (
            f"Light Profile ({gpu_part}, {total_ram:.1f} GB RAM / {avail_ram:.1f} GB free): "
            "Deterministic mode or 1.5B–3B (Q4_K_M) recommended."
        )

    return HardwareProfile(
        tier=tier,
        total_ram_gb=total_ram,
        available_ram_gb=avail_ram,
        gpu_name=gpu_name,
        gpu_vram_gb=vram,
        gpu_vendor=vendor,
        cpu_cores=cores,
        recommended_model_range=model_range,
        recommended_quantization=quant,
        recommended_model_id=rec_id,
        label_tr=label_tr,
        label_en=label_en,
        summary_tr=summary_tr,
        summary_en=summary_en,
    )


class HardwareProfileService:
    """Injectable read-only service detecting and classifying local host hardware."""

    def __init__(self, *, probe_fn: Callable[[], RawHardwareSnapshot] | None = None):
        self._probe_fn = probe_fn or probe_local_hardware

    def detect(self) -> HardwareProfile:
        snapshot = self._probe_fn()
        return classify_hardware(snapshot)


__all__ = [
    "HardwareProfile",
    "HardwareProfileService",
    "MEDIUM_VRAM_MIN_GB",
    "RawHardwareSnapshot",
    "STRONG_VRAM_MIN_GB",
    "TIER_LIGHT",
    "TIER_MEDIUM",
    "TIER_STRONG",
    "VALID_HARDWARE_TIERS",
    "classify_hardware",
]
