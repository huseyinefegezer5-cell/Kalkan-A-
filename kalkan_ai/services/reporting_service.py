"""SOC summary metrics and formula-injection-safe CSV/JSON reporting service.

Terminology invariant (Tespit != Engelleme):
- Reports strictly describe detections and analyses; never label detected threats as "blocked".
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.sanitization import sanitize_csv_cell
from kalkan_ai.core.schemas import IncidentStatus, RiskLevel
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.email_repo import EmailRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository


class ReportingService:
    """Produces truthful SOC summary metrics and safe CSV/JSON exports from SQLite repositories."""

    def __init__(
        self,
        *,
        analysis_repo: AnalysisRepository,
        incident_repo: IncidentRepository,
        ioc_repo: IocRepository | None = None,
        email_repo: EmailRepository | None = None,
    ):
        self.analysis_repo = analysis_repo
        self.incident_repo = incident_repo
        self.ioc_repo = ioc_repo
        self.email_repo = email_repo

    def build_soc_summary(self, *, limit: int = 1000) -> dict[str, Any]:
        """Compute live SOC metrics strictly from persisted database records using canonical SQL counts."""
        total_analyses = self.analysis_repo.count_total()
        high_and_critical = self.analysis_repo.count_by_risk_levels((RiskLevel.HIGH, RiskLevel.CRITICAL))
        medium_risk = self.analysis_repo.count_by_risk_levels((RiskLevel.MEDIUM,))
        safe_and_low = self.analysis_repo.count_by_risk_levels((RiskLevel.SAFE, RiskLevel.LOW))
        inc_counts = self.incident_repo.get_status_counts()
        recurring_iocs = self.ioc_repo.find_recurring(min_seen=2, limit=limit) if self.ioc_repo else []
        allowlist = self.email_repo.list_allowlist() if self.email_repo else []

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "toplam_analiz": total_analyses,
            "tespit_edilen_yuksek_ve_kritik": high_and_critical,
            "supheli_orta_risk": medium_risk,
            "guvenli_ve_dusuk_risk": safe_and_low,
            "toplam_olay": inc_counts["total"],
            "yeni_olaylar": inc_counts["new"],
            "incelenen_olaylar": inc_counts["investigating"],
            "acik_olaylar": inc_counts["open"],
            "cozulen_olaylar": inc_counts["resolved"],
            "yanlis_alarm_olaylar": inc_counts["false_positive"],
            "tekrarlayan_ioc_sayisi": len(recurring_iocs),
            "beyaz_liste_sayisi": len(allowlist),
        }

    def export_analyses_csv(self, *, limit: int = 500) -> str:
        """Export analyses to CSV with mandatory CSV Formula Injection neutralization."""
        analyses = self.analysis_repo.list_recent(limit=limit)
        buf = io.StringIO()
        fieldnames = (
            "id",
            "created_at",
            "source_type",
            "source_label",
            "risk_score",
            "risk_level",
            "legacy_status",
            "analysis_method",
            "redacted_preview",
        )
        writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for rec in analyses:
            writer.writerow({
                "id": sanitize_csv_cell(rec.id),
                "created_at": sanitize_csv_cell(rec.created_at),
                "source_type": sanitize_csv_cell(rec.source_type),
                "source_label": sanitize_csv_cell(rec.source_label),
                "risk_score": sanitize_csv_cell(rec.risk_score),
                "risk_level": sanitize_csv_cell(rec.risk_level.value),
                "legacy_status": sanitize_csv_cell(rec.legacy_status.value),
                "analysis_method": sanitize_csv_cell(rec.analysis_method),
                "redacted_preview": sanitize_csv_cell(rec.redacted_preview),
            })
        return buf.getvalue()

    def export_incidents_csv(self, *, limit: int = 500) -> str:
        """Export SOC incidents to CSV with mandatory CSV Formula Injection neutralization."""
        incidents = self.incident_repo.list_incidents(limit=limit)
        buf = io.StringIO()
        fieldnames = (
            "id",
            "created_at",
            "updated_at",
            "status",
            "risk_level",
            "risk_score",
            "source",
            "summary",
            "related_ids",
            "analyst_notes",
        )
        writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for inc in incidents:
            writer.writerow({
                "id": sanitize_csv_cell(inc.id),
                "created_at": sanitize_csv_cell(inc.created_at),
                "updated_at": sanitize_csv_cell(inc.updated_at),
                "status": sanitize_csv_cell(inc.status.value),
                "risk_level": sanitize_csv_cell(inc.risk_level.value),
                "risk_score": sanitize_csv_cell(inc.risk_score),
                "source": sanitize_csv_cell(inc.source),
                "summary": sanitize_csv_cell(inc.summary),
                "related_ids": sanitize_csv_cell(", ".join(inc.related_ids)),
                "analyst_notes": sanitize_csv_cell(inc.analyst_notes),
            })
        return buf.getvalue()

    def export_soc_report_json(self, *, limit: int = 500) -> str:
        """Export PII-minimized SOC report (summary, analyses, incidents, recurring IOCs) as JSON."""
        summary = self.build_soc_summary(limit=limit)
        analyses = [rec.model_dump(mode="json") for rec in self.analysis_repo.list_recent(limit=limit)]
        incidents = [inc.model_dump(mode="json") for inc in self.incident_repo.list_incidents(limit=limit)]
        recurring = (
            [ioc.model_dump(mode="json") for ioc in self.ioc_repo.find_recurring(min_seen=2, limit=limit)]
            if self.ioc_repo
            else []
        )
        payload = {
            "summary": summary,
            "analyses": analyses,
            "incidents": incidents,
            "recurring_iocs": recurring,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)


__all__ = ["ReportingService"]
