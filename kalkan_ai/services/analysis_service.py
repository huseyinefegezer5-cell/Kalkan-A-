"""Unified single-pass SOC analysis orchestration service.

Eliminates duplicate prescan/allowlist passes while enforcing:
- Deterministic risk floor lock (local LLM can NEVER lower risk below deterministic floor).
- Live offline IOC persistence and contextual correlation via `IocEngine.record_and_correlate()`.
- IOC correlation NEVER acts as standalone threat proof and NEVER alters scoring rules.
- Incident deduplication and lifecycle via `IncidentManager`.
- Allowlist bypass protection against SPF/DKIM/DMARC fail, Reply-To mismatch, multi-From, and dangerous attachments.
- Purely observational analysis and notifications (zero automatic blocking or OS modification).
"""
from __future__ import annotations

import re
from contextlib import nullcontext
from dataclasses import dataclass
from email.utils import getaddresses
from typing import Any

from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.ai.prompt_manager import SOC_SYSTEM_PROMPT, build_phishing_prompt
from kalkan_ai.ai.response_validator import PhishingResult
from kalkan_ai.core.schemas import (
    AnalysisRecord,
    RiskLevel,
    risk_level_to_legacy_status,
    score_to_risk_level,
)
from kalkan_ai.database.connection import DatabaseManager, UnitOfWork
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.email_repo import EmailRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.email.email_analyzer import analyze_email_headers
from kalkan_ai.engines.attachment_analyzer import DANGEROUS_ATTACHMENT_EXTENSIONS
from kalkan_ai.engines.fp_calibration import FalsePositiveCalibrator
from kalkan_ai.engines.ioc_engine import IocCorrelationReport, IocEngine
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.engines.risk_scoring import RiskScoringEngine
from kalkan_ai.incidents.correlation_engine import CorrelationEngine, CorrelationSummary
from kalkan_ai.incidents.incident_manager import IncidentDecision, IncidentManager
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine
from kalkan_ai.services.notification_service import NotificationPayload, NotificationService

_STRICT_EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$")
_SENDER_HEADER_RE = re.compile(r"^(?:from|gönderen|gonderen|kimden)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_REPLY_TO_HEADER_RE = re.compile(r"^reply-to\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_DANGEROUS_AUDIT_EXT_RE = re.compile(
    r"\[Attachment-Audit\][^\n]*(?:"
    + "|".join(re.escape(ext) for ext in sorted(DANGEROUS_ATTACHMENT_EXTENSIONS))
    + r")\b",
    re.IGNORECASE,
)


def _extract_valid_emails(header_values: list[str]) -> list[str]:
    """Parse RFC-5322 address headers strictly from the address part (ignoring Display Name spoofing)."""
    found: list[str] = []
    for _, addr in getaddresses(header_values):
        cleaned = (addr or "").strip().lower()
        if cleaned and _STRICT_EMAIL_RE.fullmatch(cleaned) and cleaned not in found:
            found.append(cleaned)
    return found


def extract_sender_address(content: str, explicit_sender: str = "") -> str:
    """Extract a single unambiguous lowercase sender email address; return '' on ambiguous/smuggled From."""
    if explicit_sender and explicit_sender.strip():
        addrs = _extract_valid_emails([explicit_sender])
        if len(addrs) > 1:
            return ""
        if len(addrs) == 1:
            if content:
                header_matches = [m.group(1).strip() for m in _SENDER_HEADER_RE.finditer(content[:4000])]
                header_addrs = _extract_valid_emails(header_matches) if header_matches else []
                if len(header_addrs) > 1 or (header_addrs and header_addrs[0] != addrs[0]):
                    return ""
            return addrs[0]
    if content:
        header_matches = [m.group(1).strip() for m in _SENDER_HEADER_RE.finditer(content[:4000])]
        if header_matches:
            addrs = _extract_valid_emails(header_matches)
            return addrs[0] if len(addrs) == 1 else ""
    return ""


def match_allowlist(sender_email: str, allowlist_entries: set[str] | list[str]) -> str | None:
    """Return matching allowlist entry (exact lowercase email or exact sender domain) or None."""
    normalized_sender = (sender_email or "").strip().lower()
    if not normalized_sender or not allowlist_entries:
        return None
    normalized_set = {e.strip().lower() for e in allowlist_entries if e and e.strip()}
    if normalized_sender in normalized_set:
        return normalized_sender
    if "@" in normalized_sender:
        domain = normalized_sender.rsplit("@", 1)[1]
        if domain in normalized_set:
            return domain
    return None


def detect_allowlist_bypass_signals(result: dict[str, Any], content: str, explicit_sender: str = "") -> str:
    """Block allowlist exemption whenever spoofing, auth failure, multi-From, or dangerous attachment exists."""
    prescan = result.get("on_tarama") or {}
    header_info = analyze_email_headers(content[:4000]) if content else {}
    if prescan.get("auth_header_fail") or header_info.get("auth_header_fail"):
        return "SPF/DKIM/DMARC kimlik doğrulama hatası (olası başlık sahteciliği)"
    if prescan.get("reply_to_mismatch") or header_info.get("reply_to_mismatch"):
        return "Gönderen (From) ile Yanıt Adresi (Reply-To) alan adı uyuşmazlığı"
    if prescan.get("header_smuggling") or header_info.get("header_smuggling"):
        return "Çoklu From başlığı (header smuggling şüphesi)"
    if prescan.get("dangerous_attachment") or (content and _DANGEROUS_AUDIT_EXT_RE.search(content)):
        return "Tehlikeli uzantılı ek dosya tespit edildi"
    if explicit_sender and len(_extract_valid_emails([explicit_sender])) > 1:
        return "Çoklu From başlığı (header smuggling şüphesi)"
    if content:
        from_lines = [m.group(1).strip() for m in _SENDER_HEADER_RE.finditer(content[:4000])]
        from_addrs = _extract_valid_emails(from_lines)
        if len(from_lines) > 1 and len(from_addrs) != 1:
            return "Çoklu From başlığı (header smuggling şüphesi)"
        reply_lines = [m.group(1).strip() for m in _REPLY_TO_HEADER_RE.finditer(content[:4000])]
        reply_addrs = _extract_valid_emails(reply_lines)
        if from_addrs and reply_addrs:
            from_domain = from_addrs[0].rsplit("@", 1)[1]
            if any(r.rsplit("@", 1)[1] != from_domain for r in reply_addrs):
                return "Gönderen (From) ile Yanıt Adresi (Reply-To) alan adı uyuşmazlığı"
    return ""


@dataclass(frozen=True)
class AnalysisOutcome:
    """Complete structured outcome of a single-pass SOC analysis."""

    analysis: AnalysisRecord
    result: dict[str, Any]
    incident_decision: IncidentDecision | None
    ioc_report: IocCorrelationReport | None
    correlation: CorrelationSummary | None
    notification: NotificationPayload | None


class AnalysisService:
    """Coordinates single-pass screening, local LLM fusion, IOC correlation, incidents, and notifications."""

    def __init__(
        self,
        *,
        analysis_repo: AnalysisRepository,
        incident_repo: IncidentRepository,
        ioc_repo: IocRepository,
        cve_repo: CveRepository | None = None,
        email_repo: EmailRepository | None = None,
        phishing_engine: PhishingEngine | None = None,
        risk_engine: RiskScoringEngine | None = None,
        ioc_engine: IocEngine | None = None,
        llm_client: LocalLMStudioClient | None = None,
        incident_manager: IncidentManager | None = None,
        notification_service: NotificationService | None = None,
        custom_rule_engine: CustomRuleEngine | None = None,
        fp_calibrator: FalsePositiveCalibrator | None = None,
    ):
        self.analysis_repo = analysis_repo
        self.incident_repo = incident_repo
        self.ioc_repo = ioc_repo
        self.cve_repo = cve_repo
        self.email_repo = email_repo
        self.risk_engine = risk_engine or RiskScoringEngine()
        self.phishing_engine = phishing_engine or PhishingEngine(risk_engine=self.risk_engine)
        self.ioc_engine = ioc_engine or self.phishing_engine.ioc_engine
        self.llm_client = llm_client
        self.custom_rule_engine = custom_rule_engine
        self.fp_calibrator = fp_calibrator
        self.correlation_engine = CorrelationEngine(incident_repo)
        self.incident_manager = incident_manager or IncidentManager(
            incident_repo=incident_repo,
            analysis_repo=analysis_repo,
            correlation_engine=self.correlation_engine,
        )
        self.notification_service = notification_service or NotificationService()

    def _build_deterministic_result(self, scan: dict[str, Any], *, fast_triage: bool) -> dict[str, Any]:
        tactics = list(scan.get("flags", []))[:6]
        if fast_triage:
            category = "Oltalama / ödeme veya kimlik bilgisi tuzağı"
            has_urls = bool(scan.get("urls"))
            tech = (
                "Yerel ön tarama; yüksek riskli işaretleri birlikte buldu: "
                + "; ".join(tactics)
                + (". Bağlantının gerçekliği bu taramada doğrulanmadı." if has_urls else ".")
            )
            action = (
                "Bağlantıyı açmayın ve ödeme ya da kimlik bilgisi girmeyin. İlgili kurumla, "
                "mesajdaki iletişim bilgilerini kullanmadan, bildiğiniz resmî kanaldan doğrulayın."
                if has_urls
                else "Şifre, doğrulama kodu veya ödeme bilgisini paylaşmayın. İlgili kurum ya da kişiyle, "
                "mesajdaki iletişim bilgilerini kullanmadan, bildiğiniz resmî kanaldan doğrulayın."
            )
            method = "Yerel kural tabanlı hızlı triyaj; LLM çağrısı yapılmadı"
        else:
            label = str(scan.get("risk_label", "GUVENLI"))
            category = "Şüpheli iletişim bulgusu" if label == "SUPHELI" else "Belirgin saldırı sinyali yok"
            tech = (
                "Deterministik ön tarama bulguları: " + "; ".join(tactics)
                if tactics
                else "Deterministik ön taramada belirgin oltalama veya enjeksiyon sinyali tespit edilmedi."
            )
            action = (
                "Göndericiyi ve bağlantıları bağımsız resmî kanaldan doğrulamadan işlem yapmayın."
                if label != "GUVENLI"
                else "Olağan dikkatle ilerleyebilirsiniz; beklenmedik ödeme veya şifre taleplerini daima teyit edin."
            )
            method = "Yerel deterministik ön tarama (LLM devre dışı)"

        result = PhishingResult(
            durum=scan["risk_label"],
            risk_skoru=scan["risk_score"],
            saldiri_kategorisi=category,
            tespit_edilen_taktikler=tactics,
            teknik_analiz=tech,
            onerilen_aksiyon=action,
        ).model_dump()
        result["analiz_yontemi"] = method
        result["risk_level"] = scan["risk_level"]
        result["deterministic_floor"] = scan["risk_score"]
        result["deterministic_risk_level"] = scan["risk_level"]
        result["llm_downgrade_blocked"] = False
        result["risk_breakdown"] = list(scan.get("risk_breakdown") or [])
        result["on_tarama"] = scan
        return result

    def _apply_allowlist_once(self, result: dict[str, Any], text: str, sender: str = "") -> dict[str, Any]:
        enriched = dict(result)
        sender_addr = extract_sender_address(text, sender) or str(enriched.get("gonderici", "")).strip().lower()
        if sender_addr and not _STRICT_EMAIL_RE.fullmatch(sender_addr):
            sender_addr = ""
        if sender_addr:
            enriched["gonderici"] = sender_addr

        allowlist_entries: set[str] = set()
        if self.email_repo is not None:
            allowlist_entries = {str(rec["entry"]).strip().lower() for rec in self.email_repo.list_allowlist()}

        matched = match_allowlist(sender_addr, allowlist_entries)
        if matched:
            bypass_reason = detect_allowlist_bypass_signals(enriched, text, explicit_sender=sender)
            if bypass_reason:
                enriched["beyaz_liste"] = False
                enriched["beyaz_liste_eslesmesi"] = matched
                enriched["beyaz_liste_engellendi_gerekce"] = bypass_reason
                enriched["uyari_kuyrugu_engellendi"] = False
            else:
                enriched["beyaz_liste"] = True
                enriched["beyaz_liste_eslesmesi"] = matched
                enriched["uyari_kuyrugu_engellendi"] = True
        else:
            enriched.setdefault("beyaz_liste", False)
            enriched.setdefault("uyari_kuyrugu_engellendi", False)
        return enriched

    def _atomic_transaction(self):
        db = getattr(self.analysis_repo, "db", None)
        if isinstance(db, DatabaseManager):
            return UnitOfWork(db)
        return nullcontext()

    def _run_analysis_core(
        self,
        text: str,
        *,
        source_type: str,
        source_label: str,
        sender: str,
        use_llm: bool,
        actor: str,
        email_scan_meta: dict[str, str] | None = None,
    ) -> AnalysisOutcome:
        """Run CPU/LLM analysis outside DB lock, then persist all records atomically in one Unit of Work.

        Notifications are dispatched strictly AFTER the SQLite transaction commits successfully.
        """
        if not text or not text.strip():
            raise ValueError("Analiz için bir mesaj girin.")

        # 1. Single deterministic prescan pass (outside DB write lock)
        scan = self.phishing_engine.prescan(text)

        # 1b. PAKET 8A: Optional clamped false-positive calibration (never weakens critical factors)
        if self.fp_calibrator is not None and scan.get("risk_score", 0) > 0:
            cal_adj = self.fp_calibrator.compute_calibration_deduction(
                scan.get("risk_breakdown") or [],
                raw_score=int(scan.get("risk_score", 0)),
            )
            if cal_adj.total_deduction > 0:
                new_score = max(0, int(scan["risk_score"]) - cal_adj.total_deduction)
                new_level = score_to_risk_level(new_score, thresholds=self.risk_engine.thresholds)
                scan = dict(scan)
                scan["risk_score"] = new_score
                scan["risk_level"] = new_level.value
                scan["risk_label"] = risk_level_to_legacy_status(new_level).value
                breakdown = list(scan.get("risk_breakdown") or [])
                breakdown.append({
                    "code": "fp_feedback_calibration",
                    "description_tr": "Yanlış alarm geri bildirim kalibrasyonu (sınırlı risk indirimi)",
                    "points": -cal_adj.total_deduction,
                    "category": "calibration",
                })
                scan["risk_breakdown"] = breakdown
                scan["fp_calibration"] = cal_adj.to_dict()

        # 2. Fast deterministic triage OR local LLM fusion under central security-floor lock
        if scan["risk_score"] >= RiskScoringEngine.DANGEROUS_THRESHOLD:
            raw_result = self._build_deterministic_result(scan, fast_triage=True)
        elif use_llm and self.llm_client is not None:
            prompt = build_phishing_prompt(text, scan)
            llm_output = self.llm_client.chat_json(
                prompt,
                PhishingResult,
                system_prompt=SOC_SYSTEM_PROMPT,
                max_repair_retries=1,
            )
            raw_result = self.risk_engine.combine_with_llm(scan, llm_output)
            raw_result["analiz_yontemi"] = "Yerel LM Studio modeli + merkezi deterministik risk tabanı"
        else:
            raw_result = self._build_deterministic_result(scan, fast_triage=False)

        # 3. Single allowlist + spoof bypass evaluation (never alters risk score/floor)
        result = self._apply_allowlist_once(raw_result, text, sender=sender)
        # Single Source of Truth: derive final_level and legacy_status strictly from final_score.
        final_score = max(0, min(100, int(result.get("risk_skoru", scan["risk_score"]))))
        final_level = score_to_risk_level(final_score, thresholds=self.risk_engine.thresholds)
        legacy_status = risk_level_to_legacy_status(final_level).value
        result["risk_skoru"] = final_score
        result["risk_level"] = final_level.value
        result["durum"] = legacy_status
        allowlisted = bool(result.get("beyaz_liste", False))

        persisted_findings = {
            "durum": legacy_status,
            "risk_level": final_level.value,
            "saldiri_kategorisi": result.get("saldiri_kategorisi", ""),
            "tespit_edilen_taktikler": result.get("tespit_edilen_taktikler", []),
            "teknik_analiz": result.get("teknik_analiz", ""),
            "onerilen_aksiyon": result.get("onerilen_aksiyon", ""),
            "deterministic_floor": result.get("deterministic_floor", scan["risk_score"]),
            "llm_downgrade_blocked": bool(result.get("llm_downgrade_blocked", False)),
            "llm_elevation_blocked": bool(result.get("llm_elevation_blocked", False)),
            "narrative_downgrade_blocked": bool(result.get("narrative_downgrade_blocked", False)),
            "risk_breakdown": result.get("risk_breakdown", []),
            "beyaz_liste": allowlisted,
            "beyaz_liste_eslesmesi": result.get("beyaz_liste_eslesmesi", ""),
            "beyaz_liste_engellendi_gerekce": result.get("beyaz_liste_engellendi_gerekce", ""),
            "iocs": scan.get("iocs", {}),
        }

        # SAFE and LOW analyses structurally NEVER open SOC incidents.
        should_open_incident = (
            not allowlisted
            and final_level in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}
        )

        # 4–7. Atomic Unit of Work: Analysis + Incident + IOCs + Correlation + EmailScan + Audit
        #      Any failure rolls back ALL writes together with zero partial records.
        with self._atomic_transaction():
            analysis = self.analysis_repo.create(
                source_type=source_type,
                source_label=source_label,
                raw_text_for_hash=text,
                risk_score=final_score,
                risk_level=final_level,
                analysis_method=str(result.get("analiz_yontemi", "")),
                findings=persisted_findings,
            )

            incident_decision: IncidentDecision | None = None
            if should_open_incident:
                incident_decision = self.incident_manager.create_or_deduplicate(
                    source=source_label,
                    risk_score=final_score,
                    risk_level=final_level,
                    summary=analysis.redacted_preview or source_label,
                    analysis_id=analysis.id,
                    content_sha256=analysis.content_sha256,
                    actor=actor,
                )

            # Runs AFTER risk scoring so IOC correlation NEVER alters risk score or acts as standalone proof.
            ioc_report = self.ioc_engine.record_and_correlate(
                ioc_repo=self.ioc_repo,
                analysis_id=analysis.id,
                incident_id=incident_decision.incident.id if incident_decision else None,
                risk_level=final_level,
                text=text,
            )

            correlation: CorrelationSummary | None = None
            if incident_decision is not None:
                linked_incident, correlation = self.incident_manager.link_iocs_to_incident(
                    incident=incident_decision.incident,
                    content_sha256=analysis.content_sha256,
                    persisted_iocs=ioc_report.persisted,
                    text_for_cve_mentions=text,
                    cve_repo=self.cve_repo,
                )
                incident_decision = IncidentDecision(
                    incident=linked_incident,
                    created=incident_decision.created,
                    deduplicated=incident_decision.deduplicated,
                    correlation=correlation,
                )
            elif ioc_report.recurring:
                correlation = self.correlation_engine.find_related(
                    content_sha256=analysis.content_sha256,
                    persisted_iocs=ioc_report.persisted,
                )

            if email_scan_meta and self.email_repo is not None:
                self.email_repo.record_email_scan(
                    folder=email_scan_meta["folder"],
                    uid_key=email_scan_meta["uid_key"],
                    sender_domain=email_scan_meta["sender_domain"],
                    subject=email_scan_meta["subject"],
                    analysis_id=analysis.id,
                    allowlisted=allowlisted,
                )

            self.analysis_repo.log_audit(
                action="message_analyzed",
                actor=actor,
                target_type="analysis",
                target_id=analysis.id,
                details={
                    "source_type": source_type,
                    "risk_score": final_score,
                    "risk_level": final_level.value,
                    "allowlisted": allowlisted,
                    "incident_id": incident_decision.incident.id if incident_decision else None,
                    "incident_deduplicated": bool(incident_decision and incident_decision.deduplicated),
                    "persisted_iocs": len(ioc_report.persisted),
                    "recurring_iocs": len(ioc_report.recurring),
                },
            )

        # 8. Strictly post-commit observational notification (NEVER sent if transaction failed/rolled back)
        result["analysis_id"] = analysis.id
        result["incident_id"] = incident_decision.incident.id if incident_decision else None
        result["incident_deduplicated"] = bool(incident_decision and incident_decision.deduplicated)
        result["ioc_korelasyon"] = correlation.to_dict() if correlation else None

        notification = self.notification_service.notify_analysis(
            source=source_label,
            risk_score=final_score,
            risk_level=final_level,
            analysis_id=analysis.id,
            incident_id=incident_decision.incident.id if incident_decision else None,
            deduplicated=bool(incident_decision and incident_decision.deduplicated),
            suppressed_by_allowlist=allowlisted,
            preview=analysis.redacted_preview,
        )

        return AnalysisOutcome(
            analysis=analysis,
            result=result,
            incident_decision=incident_decision,
            ioc_report=ioc_report,
            correlation=correlation,
            notification=notification,
        )

    def analyze_message(
        self,
        text: str,
        *,
        source_type: str = "manual",
        source_label: str = "Manuel mesaj",
        sender: str = "",
        use_llm: bool = True,
        actor: str = "system",
    ) -> AnalysisOutcome:
        """Execute single-pass analysis, atomic DB persistence, and post-commit notification."""
        return self._run_analysis_core(
            text,
            source_type=source_type,
            source_label=source_label,
            sender=sender,
            use_llm=use_llm,
            actor=actor,
        )

    def analyze_email_message(
        self,
        email_item: dict[str, Any],
        *,
        use_llm: bool = True,
        actor: str = "imap_scanner",
    ) -> AnalysisOutcome | None:
        """Analyze a fetched read-only IMAP email atomically (including email_scans UID record)."""
        uid_key = str(email_item.get("uid", "")).strip()
        if uid_key and self.email_repo is not None:
            if uid_key in self.email_repo.get_scanned_uid_keys():
                return None

        content = str(email_item.get("content", ""))
        sender = str(email_item.get("sender", ""))
        subject = str(email_item.get("subject", "(Konu yok)"))
        folder = str(email_item.get("folder", "INBOX"))
        source_label = str(email_item.get("source") or f"IMAP:{folder}")

        email_scan_meta: dict[str, str] | None = None
        if uid_key:
            sender_addr = extract_sender_address(content, sender)
            sender_domain = sender_addr.rsplit("@", 1)[1] if "@" in sender_addr else ""
            email_scan_meta = {
                "folder": folder,
                "uid_key": uid_key,
                "sender_domain": sender_domain,
                "subject": subject,
            }

        outcome = self._run_analysis_core(
            content,
            source_type="imap",
            source_label=source_label,
            sender=sender,
            use_llm=use_llm,
            actor=actor,
            email_scan_meta=email_scan_meta,
        )
        # PAKET 4B: Evaluate Sigma-Lite `email` rules read-only (upward-only enrichment, never lowers score)
        if outcome is not None and self.custom_rule_engine is not None:
            hits = self.custom_rule_engine.evaluate(f"{subject}\n{content}", target="email")
            if hits:
                rank = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
                score_floor = {"LOW": 20, "MEDIUM": 45, "HIGH": 75, "CRITICAL": 92}
                cur_lvl = str(outcome.result.get("risk_level") or "SAFE").upper()
                cur_score = int(outcome.result.get("risk_skoru") or 0)
                tactics = list(outcome.result.get("tespit_edilen_taktikler") or [])
                for h in hits:
                    tag = f"Sigma-Lite [{h.rule_id}]: {h.title}"
                    if tag not in tactics:
                        tactics.append(tag)
                    if rank.get(h.severity, 0) > rank.get(cur_lvl, 0):
                        cur_lvl = h.severity
                    cur_score = max(cur_score, score_floor.get(h.severity, 0))
                outcome.result["tespit_edilen_taktikler"] = tactics
                outcome.result["sigma_lite_matches"] = [h.to_dict() for h in hits]
                outcome.result["risk_skoru"] = max(int(outcome.result.get("risk_skoru") or 0), cur_score)
                outcome.result["risk_level"] = cur_lvl
                if cur_lvl in {"HIGH", "CRITICAL"}:
                    outcome.result["durum"] = "TEHLIKELI"
                elif cur_lvl == "MEDIUM" and str(outcome.result.get("durum") or "").upper() == "GUVENLI":
                    outcome.result["durum"] = "SUPHELI"
        return outcome


__all__ = [
    "AnalysisOutcome",
    "AnalysisService",
    "detect_allowlist_bypass_signals",
    "extract_sender_address",
    "match_allowlist",
]
