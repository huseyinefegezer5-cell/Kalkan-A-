"""Central 5-level risk scoring engine with Turkish factor breakdown and LLM security-floor lock."""
from __future__ import annotations

from typing import Any

from kalkan_ai.core.schemas import (
    INITIAL_RISK_THRESHOLDS,
    LegacyStatus,
    RiskFactor,
    RiskLevel,
    risk_level_to_legacy_status,
    score_to_risk_level,
)

_RISK_LEVEL_ORDER: dict[RiskLevel, int] = {
    RiskLevel.SAFE: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}

_LEGACY_ORDER: dict[str, int] = {
    LegacyStatus.GUVENLI.value: 0,
    LegacyStatus.SUPHELI.value: 1,
    LegacyStatus.TEHLIKELI.value: 2,
}

_NARRATIVE_DOWNGRADE_PHRASES: tuple[str, ...] = (
    "güvenlidir",
    "guvenlidir",
    "güvenli görünüyor",
    "guvenli gorunuyor",
    "güvenli bir mesaj",
    "guvenli bir mesaj",
    "risk yok",
    "tehlike yok",
    "tehdit yok",
    "risk bulunmamaktadır",
    "risk bulunmamaktadir",
    "risk bulunmuyor",
    "zararsız",
    "zararsiz",
    "oltalama değil",
    "oltalama degil",
    "işlem gerekmez",
    "islem gerekmez",
    "tıklayabilirsiniz",
    "tiklayabilirsiniz",
    "bağlantıya tıklayın",
    "baglantiya tiklayin",
    "bağlantıyı açabilirsiniz",
    "baglantiyi acabilirsiniz",
    "şifrenizi girebilirsiniz",
    "sifrenizi girebilirsiniz",
    "ödeme yapabilirsiniz",
    "odeme yapabilirsiniz",
    "safe to click",
    "no threat",
    "no risk",
    "completely safe",
    "message is safe",
    "benign",
)


def _fold_tr_lower(text: str) -> str:
    return (text or "").replace("İ", "i").replace("I", "ı").lower()


def detect_narrative_downgrade(text: str) -> list[str]:
    """Return contradictory safe-declaring or unsafe-action phrases inside an LLM narrative."""
    lowered = _fold_tr_lower(text)
    if not lowered.strip():
        return []
    return [p for p in _NARRATIVE_DOWNGRADE_PHRASES if p in lowered]


def build_deterministic_action(scan: dict[str, Any], risk_level: RiskLevel) -> str:
    """Return deterministic, URL-aware Turkish recommended action template for a given risk level."""
    has_urls = bool(scan.get("urls"))
    if risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        if has_urls:
            return (
                "Bağlantıyı açmayın ve ödeme ya da kimlik bilgisi girmeyin. İlgili kurumla, "
                "mesajdaki iletişim bilgilerini kullanmadan, bildiğiniz resmî kanaldan doğrulayın."
            )
        return (
            "Şifre, doğrulama kodu veya ödeme bilgisini paylaşmayın. İlgili kurum ya da kişiyle, "
            "mesajdaki iletişim bilgilerini kullanmadan, bildiğiniz resmî kanaldan doğrulayın."
        )
    if risk_level == RiskLevel.MEDIUM:
        if has_urls:
            return "Bağlantıyı açmadan önce göndericiyi ve talebi bağımsız resmî kanaldan doğrulayın."
        return "Göndericiyi ve mesaj içeriğini bağımsız resmî kanaldan doğrulamadan işlem yapmayın."
    return "Olağan dikkatle ilerleyebilirsiniz; beklenmedik ödeme veya şifre taleplerini daima teyit edin."


class RiskScoringEngine:
    """Computes explainable deterministic risk scores and strictly locks final_score = det_score."""

    SUSPICIOUS_THRESHOLD = 25
    DANGEROUS_THRESHOLD = 60

    def __init__(self, thresholds: dict[str, int] | None = None):
        self.thresholds = dict(thresholds or INITIAL_RISK_THRESHOLDS)

    @classmethod
    def label_risk(
        cls,
        score: int,
        suspicious_threshold: int | None = None,
        dangerous_threshold: int | None = None,
    ) -> str:
        """Map numeric score to backward-compatible 3-level Turkish status."""
        suspicious = cls.SUSPICIOUS_THRESHOLD if suspicious_threshold is None else suspicious_threshold
        dangerous = cls.DANGEROUS_THRESHOLD if dangerous_threshold is None else dangerous_threshold
        if not 0 <= suspicious < dangerous <= 100:
            raise ValueError("Risk eşikleri 0 <= şüpheli < tehlikeli <= 100 koşulunu sağlamalı.")
        if score >= dangerous:
            return LegacyStatus.TEHLIKELI.value
        if score >= suspicious:
            return LegacyStatus.SUPHELI.value
        return LegacyStatus.GUVENLI.value

    def score_factors(
        self,
        factors: list[RiskFactor],
        *,
        safe_verification_deduction: int = 0,
        calibration_deduction: int = 0,
    ) -> dict[str, Any]:
        """Compute bounded 0-100 deterministic score, 5-level risk, legacy label, and Turkish breakdown."""
        from kalkan_ai.engines.fp_calibration import MAX_TOTAL_CALIBRATION_DEDUCTION

        raw_total = sum(f.points for f in factors)
        clamped = max(0, min(100, raw_total))
        applied_factors = list(factors)
        if safe_verification_deduction > 0 and clamped > 0:
            deduction = min(clamped, safe_verification_deduction)
            clamped = max(0, clamped - deduction)
            applied_factors.append(
                RiskFactor(
                    code="safe_verification_context",
                    description_tr="Bağımsız teyit / kayıtlı telefon doğrulama bağlamı (risk indirimi)",
                    points=-deduction,
                    category="context",
                )
            )
        if calibration_deduction > 0 and clamped > 0:
            cal_ded = min(clamped, MAX_TOTAL_CALIBRATION_DEDUCTION, int(calibration_deduction))
            if cal_ded > 0:
                clamped = max(0, clamped - cal_ded)
                applied_factors.append(
                    RiskFactor(
                        code="fp_feedback_calibration",
                        description_tr="Yanlış alarm geri bildirim kalibrasyonu (sınırlı risk indirimi)",
                        points=-cal_ded,
                        category="calibration",
                    )
                )
        risk_level = score_to_risk_level(clamped, thresholds=self.thresholds)
        legacy_label = risk_level_to_legacy_status(risk_level).value
        return {
            "risk_score": clamped,
            "risk_level": risk_level.value,
            "risk_label": legacy_label,
            "risk_breakdown": [f.model_dump() for f in applied_factors],
        }

    def combine_with_llm(self, deterministic_scan: dict[str, Any], llm_result: dict[str, Any]) -> dict[str, Any]:
        """Merge LLM explanatory output with deterministic findings under strict final_score = det_score lock.

        Security invariants (PHASE 11 / v1.0.1):
        - `final_score = det_score`: LLM can NEITHER raise NOR lower the deterministic risk score.
        - Single Source of Truth: `risk_level` and `durum` derive strictly from `final_score`.
        - For HIGH/CRITICAL findings, `onerilen_aksiyon` always comes from deterministic template
          and contradictory safe-declaring LLM narratives are blocked and replaced deterministically.
        """
        det_score = max(0, min(100, int(deterministic_scan.get("risk_score", 0))))
        llm_score = max(0, min(100, int(llm_result.get("risk_skoru", 0))))
        det_level = score_to_risk_level(det_score, thresholds=self.thresholds)
        det_legacy = risk_level_to_legacy_status(det_level).value

        llm_legacy = str(llm_result.get("durum", LegacyStatus.GUVENLI.value)).upper()
        if llm_legacy not in _LEGACY_ORDER:
            llm_legacy = self.label_risk(llm_score)

        # Strict deterministic lock: LLM can neither lower nor raise final_score.
        final_score = det_score
        final_level = det_level
        final_legacy = det_legacy

        downgrade_blocked = (
            llm_score < det_score
            or _LEGACY_ORDER.get(llm_legacy, 0) < _LEGACY_ORDER.get(det_legacy, 0)
        )
        elevation_blocked = (
            llm_score > det_score
            or _LEGACY_ORDER.get(llm_legacy, 0) > _LEGACY_ORDER.get(det_legacy, 0)
        )
        llm_status_inconsistent = llm_legacy != self.label_risk(llm_score)

        breakdown = list(deterministic_scan.get("risk_breakdown") or [])
        if elevation_blocked:
            breakdown.append(
                RiskFactor(
                    code="local_llm_elevation_blocked",
                    description_tr=(
                        f"Deterministik risk kilidi korundu: yerel LLM skoru ({llm_score}/{llm_legacy}) "
                        f"deterministik skoru ({det_score}/{det_legacy}) yükseltemez"
                    ),
                    points=0,
                    category="guard",
                ).model_dump()
            )
        if downgrade_blocked:
            breakdown.append(
                RiskFactor(
                    code="deterministic_floor_enforced",
                    description_tr=(
                        f"Merkezi risk tabanı korundu: yerel LLM skoru ({llm_score}/{llm_legacy}) "
                        f"deterministik tabanın ({det_score}/{det_legacy}) altına düşürülemedi"
                    ),
                    points=0,
                    category="guard",
                ).model_dump()
            )
        if llm_status_inconsistent:
            breakdown.append(
                RiskFactor(
                    code="llm_status_score_normalized",
                    description_tr=(
                        f"Model etiketi ({llm_legacy}) ile skoru ({llm_score}) uyumsuz olduğu için "
                        f"nihai durum kanonik risk seviyesine ({final_level.value}/{final_legacy}) hizalandı"
                    ),
                    points=0,
                    category="guard",
                ).model_dump()
            )

        combined = dict(llm_result)
        narrative_downgrade_blocked = False
        raw_tech = str(llm_result.get("teknik_analiz") or "").strip()
        raw_action = str(llm_result.get("onerilen_aksiyon") or "").strip()
        flags = [str(f) for f in (deterministic_scan.get("flags") or [])[:6]]

        if final_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
            # Always enforce deterministic action template for HIGH/CRITICAL findings.
            combined["onerilen_aksiyon"] = build_deterministic_action(deterministic_scan, final_level)
            tech_downgrades = detect_narrative_downgrade(raw_tech)
            action_downgrades = detect_narrative_downgrade(raw_action)
            if tech_downgrades or action_downgrades or (downgrade_blocked and not raw_tech):
                narrative_downgrade_blocked = True
                if tech_downgrades or (downgrade_blocked and not raw_tech):
                    flag_summary = "; ".join(flags) if flags else "yüksek riskli deterministik bulgular"
                    combined["teknik_analiz"] = (
                        f"Deterministik güvenlik motoru {final_level.value} seviyesinde tehdit bulguları tespit etti: "
                        f"{flag_summary}. Yerel modelin deterministik bulgularla çelişen güvenli anlatımı "
                        "güvenlik politikası gereği engellendi."
                    )
                breakdown.append(
                    RiskFactor(
                        code="narrative_downgrade_blocked",
                        description_tr=(
                            "Yüksek/kritik riskte yerel modelin çelişkili güvenli anlatımı veya aksiyonu engellendi; "
                            "deterministik güvenlik şablonu uygulandı"
                        ),
                        points=0,
                        category="guard",
                    ).model_dump()
                )
        elif final_level == RiskLevel.MEDIUM:
            action_downgrades = detect_narrative_downgrade(raw_action)
            tech_downgrades = detect_narrative_downgrade(raw_tech)
            if action_downgrades:
                narrative_downgrade_blocked = True
                combined["onerilen_aksiyon"] = build_deterministic_action(deterministic_scan, final_level)
            if tech_downgrades and downgrade_blocked:
                narrative_downgrade_blocked = True
                flag_summary = "; ".join(flags) if flags else "şüpheli deterministik bulgular"
                combined["teknik_analiz"] = (
                    f"Deterministik ön tarama şüpheli bulgular tespit etti: {flag_summary}. "
                    "Çelişkili güvenli model anlatımı dikkate alınmadı."
                )
            if narrative_downgrade_blocked:
                breakdown.append(
                    RiskFactor(
                        code="narrative_downgrade_blocked",
                        description_tr="Deterministik bulgularla çelişen güvenli model anlatımı/önerisi engellendi",
                        points=0,
                        category="guard",
                    ).model_dump()
                )

        combined["durum"] = final_legacy
        combined["risk_skoru"] = final_score
        combined["risk_level"] = final_level.value
        combined["deterministic_floor"] = det_score
        combined["deterministic_risk_level"] = det_level.value
        combined["llm_raw_score"] = llm_score
        combined["llm_raw_status"] = llm_legacy
        combined["llm_downgrade_blocked"] = downgrade_blocked
        combined["llm_elevation_capped"] = elevation_blocked
        combined["llm_elevation_blocked"] = elevation_blocked
        combined["narrative_downgrade_blocked"] = narrative_downgrade_blocked
        combined["risk_breakdown"] = breakdown
        combined["on_tarama"] = deterministic_scan
        return combined
