"""Offline self-contained HTML and PDF SOC incident report exporter (PAKET 3I).

Security Invariants:
- Zero external network calls, zero external CSS/fonts/images, zero `<script>` or `javascript:`.
- Every dynamic field passes through `sanitize_ui_text()` + `html.escape(..., quote=True)`.
- Clearly stamps a Demo Mode banner when exported while Demo Mode is active.
- Offline PDF rendering via PySide6 `QTextDocument` + `QPdfWriter` (A4, offscreen-safe).
"""
from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from kalkan_ai.engines.incident_graph import GraphData
from kalkan_ai.engines.mitre_mapper import MitreMatch
from kalkan_ai.ui.desktop.helpers import (
    format_timestamp_tr,
    incident_status_label_tr,
    risk_level_label_tr,
    sanitize_ui_text,
)


def _esc(raw: Any, *, max_len: int = 400, defang_dots: bool = False) -> str:
    clean = sanitize_ui_text(raw, max_len=max_len, defang_all_dots=defang_dots)
    return html.escape(clean, quote=True)


@dataclass(frozen=True)
class IncidentReportData:
    """Structured snapshot of a single SOC incident ready for offline HTML/PDF rendering."""

    incident_id: str
    created_at: str
    source: str
    status_code: str
    risk_score: int
    risk_level: str
    summary: str
    technical_analysis: str
    recommended_action: str
    analyst_notes: str
    ioc_items: tuple[dict[str, Any], ...] = ()
    mitre_matches: tuple[MitreMatch, ...] = ()
    playbook_progress: dict[tuple[str, str], bool] | None = None
    graph_data: GraphData | None = None
    demo_mode: bool = False
    generated_at: str = ""


class IncidentReportExporter:
    """Builds and exports self-contained offline HTML and A4 PDF incident reports."""

    @staticmethod
    def build_report_data(
        record: dict[str, Any],
        *,
        ioc_links: list[dict[str, Any]] | None = None,
        mitre_matches: list[MitreMatch] | None = None,
        playbook_progress: dict[tuple[str, str], bool] | None = None,
        graph_data: GraphData | None = None,
        demo_mode: bool = False,
    ) -> IncidentReportData:
        res = record.get("result") if isinstance(record.get("result"), dict) else {}
        try:
            score = int(record.get("risk_score") if record.get("risk_score") is not None else res.get("risk_skoru") or 0)
        except (TypeError, ValueError):
            score = 0
        return IncidentReportData(
            incident_id=str(record.get("id") or "INC-UNKNOWN"),
            created_at=str(record.get("created_at") or ""),
            source=str(record.get("source") or ""),
            status_code=str(record.get("status_code") or "NEW"),
            risk_score=max(0, min(100, score)),
            risk_level=str(record.get("risk_level") or res.get("risk_level") or ""),
            summary=str(record.get("summary") or ""),
            technical_analysis=str(res.get("teknik_analiz") or ""),
            recommended_action=str(res.get("onerilen_aksiyon") or ""),
            analyst_notes=str(record.get("analyst_notes") or ""),
            ioc_items=tuple(dict(lnk) for lnk in (ioc_links or []) if isinstance(lnk, dict)),
            mitre_matches=tuple(mitre_matches or ()),
            playbook_progress=dict(playbook_progress or {}),
            graph_data=graph_data,
            demo_mode=bool(demo_mode),
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )

    def render_html(self, report_data: IncidentReportData, *, lang: str = "tr") -> str:
        """Render a strictly offline, XSS-safe, self-contained HTML SOC incident report."""
        is_en = str(lang or "tr").strip().lower() == "en"
        lbl = {
            "title": "Kalkan AI — SOC Incident Report" if is_en else "Kalkan AI — SOC Olay Raporu",
            "demo_banner": (
                "DEMO MODE — Generated from Isolated Sample Data (Not a Real Production Incident)"
                if is_en
                else "DEMO MODU — İzole Örnek Verilerle Üretilmiştir (Gerçek Üretim Olayı Değildir)"
            ),
            "sec_summary": "1. Executive Summary" if is_en else "1. Olay Özeti",
            "sec_iocs": "2. Associated Indicators (Defanged)" if is_en else "2. İlişkili Göstergeler (IOC · Etkisizleştirilmiş)",
            "sec_mitre": "3. MITRE ATT&CK & SOC Playbook Progress" if is_en else "3. MITRE ATT&CK & SOC Playbook İlerlemesi",
            "sec_graph": "4. Relationship Graph Summary" if is_en else "4. Olay İlişki Grafiği Özeti",
            "id": "Incident ID" if is_en else "Olay Kimliği",
            "date": "Created" if is_en else "Oluşturulma",
            "source": "Source" if is_en else "Kaynak",
            "status": "Status" if is_en else "Durum",
            "risk": "Risk Level / Score" if is_en else "Risk Seviyesi / Skor",
            "summary": "Summary" if is_en else "Özet",
            "tech": "Technical Analysis" if is_en else "Teknik Analiz",
            "action": "Recommended Action" if is_en else "Önerilen Aksiyon",
            "notes": "Analyst Notes" if is_en else "Analist Notları",
            "no_iocs": "No associated IOC records." if is_en else "İlişkili IOC kaydı bulunmuyor.",
            "no_mitre": "No MITRE ATT&CK techniques mapped." if is_en else "Eşleşen MITRE ATT&CK tekniği bulunmuyor.",
            "no_graph": "Graph summary not available." if is_en else "Grafik özeti mevcut değil.",
            "col_type": "Type" if is_en else "Tür",
            "col_val": "Indicator (Defanged)" if is_en else "Gösterge (Etkisizleştirilmiş)",
            "col_rel": "Relation" if is_en else "İlişki",
            "col_state": "Review" if is_en else "Durum",
            "progress": "Completed Steps" if is_en else "Tamamlanan Adımlar",
            "nodes": "Nodes" if is_en else "Düğüm",
            "edges": "Edges" if is_en else "Kenar",
            "truncated": "Truncated to safe display ceiling." if is_en else "Güvenli gösterim üst sınırına kırpıldı.",
            "footer": (
                "Generated offline by Kalkan AI Local SOC · Read-only advisory report (Detection != Blocking)."
                if is_en
                else "Kalkan AI Yerel SOC tarafından çevrimdışı üretildi · Salt okunur analist raporu (Tespit != Engelleme)."
            ),
        }

        risk_label = risk_level_label_tr(report_data.risk_level, lang="en" if is_en else "tr")
        status_label = incident_status_label_tr(report_data.status_code)
        created_fmt = format_timestamp_tr(report_data.created_at) or "—"
        generated_fmt = format_timestamp_tr(report_data.generated_at) or "—"

        demo_html = ""
        if report_data.demo_mode:
            demo_html = f'<div class="demo-banner">{html.escape(lbl["demo_banner"], quote=True)}</div>'

        # IOC rows (strictly defanged + escaped)
        if report_data.ioc_items:
            ioc_rows = []
            for item in report_data.ioc_items[:100]:
                ioc_rows.append(
                    "<tr>"
                    f"<td>{_esc(str(item.get('ioc_type') or '').upper(), max_len=24)}</td>"
                    f"<td class=\"mono\">{_esc(item.get('value_norm') or '', max_len=160, defang_dots=True)}</td>"
                    f"<td>{_esc(item.get('relation_type') or '—', max_len=48)}</td>"
                    f"<td>{_esc(item.get('approval_status') or item.get('review_status') or '—', max_len=32)}</td>"
                    "</tr>"
                )
            iocs_html = (
                "<table><thead><tr>"
                f"<th>{html.escape(lbl['col_type'])}</th>"
                f"<th>{html.escape(lbl['col_val'])}</th>"
                f"<th>{html.escape(lbl['col_rel'])}</th>"
                f"<th>{html.escape(lbl['col_state'])}</th>"
                "</tr></thead><tbody>"
                + "".join(ioc_rows)
                + "</tbody></table>"
            )
        else:
            iocs_html = f'<p class="muted">{html.escape(lbl["no_iocs"])}</p>'

        # MITRE & Playbook checklist progress
        progress = report_data.playbook_progress or {}
        total_steps = sum(len(m.technique.playbook_steps) for m in report_data.mitre_matches)
        done_steps = sum(
            1
            for m in report_data.mitre_matches
            for s in m.technique.playbook_steps
            if progress.get((m.technique_id, s.id), False)
        )
        if report_data.mitre_matches:
            mitre_blocks: list[str] = [
                f'<p><strong>{html.escape(lbl["progress"])}:</strong> {done_steps}/{total_steps}</p>'
            ]
            for m in report_data.mitre_matches:
                t = m.technique
                t_name = t.name_for("en" if is_en else "tr")
                t_tactic = t.tactic_for("en" if is_en else "tr")
                steps_li = []
                for step in t.playbook_steps:
                    checked = bool(progress.get((m.technique_id, step.id), False))
                    mark = "[x]" if checked else "[ ]"
                    s_title = step.title_for("en" if is_en else "tr")
                    steps_li.append(
                        f"<li><span class=\"mono\">{mark}</span> "
                        f"<strong>[{_esc(step.phase, max_len=24)}]</strong> {_esc(s_title, max_len=160)}</li>"
                    )
                mitre_blocks.append(
                    "<div class=\"card\">"
                    f"<h3>{_esc(t.technique_id, max_len=24)} &middot; {_esc(t_name, max_len=120)}</h3>"
                    f"<p class=\"muted\">{_esc(t_tactic, max_len=80)}</p>"
                    f"<ul>{''.join(steps_li)}</ul>"
                    "</div>"
                )
            mitre_html = "".join(mitre_blocks)
        else:
            mitre_html = f'<p class="muted">{html.escape(lbl["no_mitre"])}</p>'

        # Relationship Graph Summary
        if report_data.graph_data is not None:
            gd = report_data.graph_data
            c_map = gd.counts_by_type()
            trunc_note = f" &middot; <em>{html.escape(lbl['truncated'])}</em>" if gd.truncated else ""
            graph_html = (
                f"<p><strong>{html.escape(lbl['nodes'])}:</strong> {len(gd.nodes)} "
                f"(IOC: {c_map.get('ioc', 0)}, MITRE: {c_map.get('mitre', 0)}, "
                f"Related: {c_map.get('related_incident', 0)}) &middot; "
                f"<strong>{html.escape(lbl['edges'])}:</strong> {len(gd.edges)}{trunc_note}</p>"
            )
        else:
            graph_html = f'<p class="muted">{html.escape(lbl["no_graph"])}</p>'

        return (
            "<!DOCTYPE html>\n"
            f'<html lang="{"en" if is_en else "tr"}">\n'
            "<head>\n"
            '<meta charset="utf-8">\n'
            f"<title>{html.escape(lbl['title'])} — {_esc(report_data.incident_id, max_len=48)}</title>\n"
            "<style>\n"
            "body { font-family: 'Segoe UI', Arial, sans-serif; color: #1e293b; background: #ffffff; margin: 24px; line-height: 1.5; }\n"
            "h1 { font-size: 20px; margin: 0 0 6px 0; color: #0f172a; }\n"
            "h2 { font-size: 15px; margin: 18px 0 8px 0; padding-bottom: 4px; border-bottom: 1px solid #cbd5e1; color: #0f172a; }\n"
            "h3 { font-size: 13.5px; margin: 0 0 4px 0; color: #1e293b; }\n"
            ".demo-banner { background: #fef3c7; border: 1px solid #d97706; color: #92400e; padding: 10px 14px; font-weight: 700; margin-bottom: 14px; border-radius: 6px; }\n"
            ".meta-grid { width: 100%; border-collapse: collapse; margin-bottom: 12px; }\n"
            ".meta-grid th, .meta-grid td { border: 1px solid #e2e8f0; padding: 6px 10px; text-align: left; font-size: 12.5px; }\n"
            ".meta-grid th { background: #f8fafc; width: 22%; color: #334155; }\n"
            "table { width: 100%; border-collapse: collapse; margin-top: 6px; }\n"
            "th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; font-size: 12px; }\n"
            "th { background: #f1f5f9; }\n"
            ".card { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; margin-bottom: 8px; background: #f8fafc; }\n"
            ".mono { font-family: 'Cascadia Mono', Consolas, monospace; }\n"
            ".muted { color: #64748b; font-size: 12px; }\n"
            "ul { margin: 6px 0 0 18px; padding: 0; font-size: 12px; }\n"
            "li { margin-bottom: 3px; }\n"
            "footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; }\n"
            "</style>\n"
            "</head>\n"
            "<body>\n"
            f"{demo_html}\n"
            f"<h1>{html.escape(lbl['title'])}</h1>\n"
            f'<p class="muted">{_esc(report_data.incident_id, max_len=48)} &middot; {_esc(generated_fmt, max_len=40)}</p>\n'
            f"<h2>{html.escape(lbl['sec_summary'])}</h2>\n"
            '<table class="meta-grid">'
            f"<tr><th>{html.escape(lbl['id'])}</th><td class=\"mono\">{_esc(report_data.incident_id, max_len=48)}</td>"
            f"<th>{html.escape(lbl['date'])}</th><td>{_esc(created_fmt, max_len=40)}</td></tr>"
            f"<tr><th>{html.escape(lbl['source'])}</th><td>{_esc(report_data.source, max_len=80)}</td>"
            f"<th>{html.escape(lbl['status'])}</th><td>{_esc(status_label, max_len=40)}</td></tr>"
            f"<tr><th>{html.escape(lbl['risk'])}</th><td colspan=\"3\"><strong>{_esc(risk_label, max_len=32)}</strong> ({report_data.risk_score}/100)</td></tr>"
            f"<tr><th>{html.escape(lbl['summary'])}</th><td colspan=\"3\">{_esc(report_data.summary, max_len=400, defang_dots=False)}</td></tr>"
            f"<tr><th>{html.escape(lbl['tech'])}</th><td colspan=\"3\">{_esc(report_data.technical_analysis or '—', max_len=800)}</td></tr>"
            f"<tr><th>{html.escape(lbl['action'])}</th><td colspan=\"3\">{_esc(report_data.recommended_action or '—', max_len=500)}</td></tr>"
            f"<tr><th>{html.escape(lbl['notes'])}</th><td colspan=\"3\">{_esc(report_data.analyst_notes or '—', max_len=500)}</td></tr>"
            "</table>\n"
            f"<h2>{html.escape(lbl['sec_iocs'])}</h2>\n"
            f"{iocs_html}\n"
            f"<h2>{html.escape(lbl['sec_mitre'])}</h2>\n"
            f"{mitre_html}\n"
            f"<h2>{html.escape(lbl['sec_graph'])}</h2>\n"
            f"{graph_html}\n"
            f"<footer>{html.escape(lbl['footer'])}</footer>\n"
            "</body>\n"
            "</html>\n"
        )

    def export_html(self, path: str | Path, report_data: IncidentReportData, *, lang: str = "tr") -> Path:
        """Write self-contained UTF-8 HTML incident report to disk."""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.render_html(report_data, lang=lang), encoding="utf-8")
        return out

    def export_pdf(self, path: str | Path, report_data: IncidentReportData, *, lang: str = "tr") -> Path:
        """Render self-contained HTML offline to an A4 PDF via PySide6 QTextDocument + QPdfWriter."""
        from PySide6.QtCore import QMarginsF
        from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        html_doc = self.render_html(report_data, lang=lang)

        writer = QPdfWriter(str(out))
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        writer.setPageMargins(QMarginsF(14.0, 14.0, 14.0, 14.0), QPageLayout.Unit.Millimeter)
        writer.setResolution(96)
        writer.setTitle(f"Kalkan AI SOC Report - {sanitize_ui_text(report_data.incident_id, max_len=48)}")

        doc = QTextDocument()
        doc.setHtml(html_doc)
        doc.print_(writer)
        return out


__all__ = ["IncidentReportData", "IncidentReportExporter"]
