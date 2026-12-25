"""Offscreen unit tests for FAZ 4 / PAKET 3I: Interactive Relationship Graph & Offline HTML/PDF Reports."""
from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.resources import resource_path
from kalkan_ai.core.schemas import RiskLevel
from kalkan_ai.engines.incident_graph import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    IncidentGraphBuilder,
)
from kalkan_ai.engines.mitre_mapper import MitrePlaybookMapper
from kalkan_ai.reporting.incident_report_exporter import IncidentReportExporter
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg3iGraphAndReport(unittest.TestCase):
    """Zero-network deterministic offscreen unit tests for PAKET 3I."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3i_")
        self.tmp_dir = Path(self._tmp.name)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    # 1. Grafik Kurulumu, Defanged IOC, Komşu Olay & Düğüm Üst Sınırı
    def test_graph_builder_nodes_edges_defanging_and_truncation_limit(self) -> None:
        mapper = MitrePlaybookMapper()
        builder = IncidentGraphBuilder()
        record = {
            "id": "INC-3I-001",
            "risk_level": "CRITICAL",
            "risk_score": 95,
            "source": "IMAP",
            "summary": "Şifrenizi doğrulayın https://login.evil.example/sso",
            "related_ids": ["INC-3I-099"],
        }
        ioc_links = [
            {
                "ioc_type": "url",
                "value_norm": "https://login.evil.example/sso",
                "relation_type": "CONTAINS_IOC",
                "other_incident_ids": ["INC-3I-002"],
            },
            {
                "ioc_type": "ip",
                "value_norm": "198.51.100.42",
                "relation_type": "CONTAINS_IOC",
                "other_incident_ids": ["INC-3I-002"],
            },
        ]
        mitre = mapper.map_incident(record, ioc_links=ioc_links)
        gd = builder.build(record, ioc_links=ioc_links, mitre_matches=mitre)

        self.assertFalse(gd.truncated)
        types = gd.counts_by_type()
        self.assertEqual(types["incident"], 1)
        self.assertEqual(types["ioc"], 2)
        self.assertGreaterEqual(types["mitre"], 2)
        self.assertEqual(types["related_incident"], 2)
        self.assertGreater(len(gd.edges), 0)

        # Deterministic layout: building twice yields identical coordinates
        gd2 = builder.build(record, ioc_links=ioc_links, mitre_matches=mitre)
        self.assertEqual(gd, gd2)

        # All IOC labels & full details must be defanged
        ioc_nodes = [n for n in gd.nodes if n.node_type == "ioc"]
        for node in ioc_nodes:
            self.assertNotIn("https://login.evil.example", node.full_detail)
            self.assertIn("[.]", node.full_detail)

        # Excessive node count enforces MAX_GRAPH_NODES / MAX_GRAPH_EDGES & sets truncated=True
        many_iocs = [
            {
                "ioc_type": "ip",
                "value_norm": f"198.51.100.{i}",
                "other_incident_ids": [f"INC-NEIGHBOR-{i:03d}"],
            }
            for i in range(1, 70)
        ]
        capped = builder.build(record, ioc_links=many_iocs, mitre_matches=mitre)
        self.assertTrue(capped.truncated)
        self.assertLessEqual(len(capped.nodes), MAX_GRAPH_NODES)
        self.assertLessEqual(len(capped.edges), MAX_GRAPH_EDGES)

    # 2. HTML XSS / Enjeksiyon Kaçışı & Sıfır Harici Kaynak Güvenliği
    def test_html_report_escapes_xss_strips_bidi_and_has_zero_external_resources(self) -> None:
        exporter = IncidentReportExporter()
        malicious_record = {
            "id": "INC-XSS-01",
            "created_at": "2026-06-01T12:00:00Z",
            "source": "<script>alert(1)</script>IMAP",
            "status_code": "NEW",
            "risk_score": 90,
            "risk_level": "CRITICAL",
            "summary": "Alert\u202e\u200b <img src=x onerror=alert(1)> https://evil.example/x",
            "analyst_notes": "<b>note</b> <script>evil()</script>",
            "result": {
                "teknik_analiz": "<script>steal()</script> teknik özet",
                "onerilen_aksiyon": "Bağlantıyı açmayın",
            },
        }
        ioc_links = [
            {
                "ioc_type": "url",
                "value_norm": "https://evil.example/<script>x</script>",
                "relation_type": "CONTAINS_IOC",
                "approval_status": "PENDING",
            }
        ]
        data = exporter.build_report_data(malicious_record, ioc_links=ioc_links, demo_mode=False)
        html_out = exporter.render_html(data, lang="tr")

        # Raw XSS tags and BiDi/zero-width characters must NEVER appear unescaped
        self.assertNotIn("<script>", html_out.lower())
        self.assertNotIn("<img ", html_out.lower())
        self.assertNotIn("javascript:", html_out.lower())
        self.assertNotIn("\u202e", html_out)
        self.assertNotIn("\u200b", html_out)
        self.assertIn("&lt;script&gt;", html_out)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_out)

        # Zero external http(s) resource links (src=/href=/url() in rendered HTML)
        self.assertIsNone(re.search(r'(?i)(?:src|href)\s*=\s*["\']https?://', html_out))
        self.assertNotIn("https://evil.example", html_out)

        # HTML export writes UTF-8 file to temp directory
        out_html = exporter.export_html(self.tmp_dir / "xss_report.html", data, lang="tr")
        self.assertTrue(out_html.exists())
        self.assertGreater(out_html.stat().st_size, 500)

    # 3. Offscreen PDF Dışa Aktarım Doğrulaması (%PDF- İmzası & Boyut)
    def test_pdf_export_generates_valid_non_empty_pdf_offscreen(self) -> None:
        mapper = MitrePlaybookMapper()
        builder = IncidentGraphBuilder()
        exporter = IncidentReportExporter()
        record = {
            "id": "INC-PDF-01",
            "created_at": "2026-06-01T15:00:00Z",
            "source": "IMAP",
            "status_code": "INVESTIGATING",
            "risk_score": 88,
            "risk_level": "CRITICAL",
            "summary": "Acil şifre doğrulama https://phish.evil.example/login",
            "result": {"teknik_analiz": "Oltalama bağlantısı ve parola talebi."},
        }
        ioc_links = [{"ioc_type": "domain", "value_norm": "phish.evil.example", "relation_type": "CONTAINS_IOC"}]
        mitre = mapper.map_incident(record, ioc_links=ioc_links)
        gd = builder.build(record, ioc_links=ioc_links, mitre_matches=mitre)
        data = exporter.build_report_data(
            record,
            ioc_links=ioc_links,
            mitre_matches=mitre,
            playbook_progress={("T1566.002", "verify_url_offline"): True},
            graph_data=gd,
            demo_mode=False,
        )

        pdf_path = exporter.export_pdf(self.tmp_dir / "incident_report.pdf", data, lang="tr")
        self.assertTrue(pdf_path.exists())
        raw_bytes = pdf_path.read_bytes()
        self.assertGreater(len(raw_bytes), 1024)
        self.assertTrue(raw_bytes.startswith(b"%PDF-"), "Exported file must start with valid %PDF- header")

    # 4. Demo Modu Filigranı & Güncel MITRE/Playbook İlerlemesi
    def test_report_includes_playbook_progress_and_demo_mode_banner(self) -> None:
        mapper = MitrePlaybookMapper()
        exporter = IncidentReportExporter()
        record = {
            "id": "INC-DEMO-REP",
            "created_at": "2026-06-01T16:00:00Z",
            "source": "Demo E-posta",
            "status_code": "NEW",
            "risk_score": 92,
            "risk_level": "CRITICAL",
            "summary": "Oltalama bağlantısı https://login-verify.evil.example",
        }
        mitre = mapper.map_incident(record)
        self.assertTrue(len(mitre) >= 1)
        first_tech = mitre[0]
        first_step = first_tech.technique.playbook_steps[0]
        second_step = first_tech.technique.playbook_steps[1]
        progress = {
            (first_tech.technique_id, first_step.id): True,
            (first_tech.technique_id, second_step.id): True,
        }
        total_steps = sum(len(m.technique.playbook_steps) for m in mitre)

        data_demo = exporter.build_report_data(
            record,
            mitre_matches=mitre,
            playbook_progress=progress,
            demo_mode=True,
        )
        html_tr = exporter.render_html(data_demo, lang="tr")
        self.assertIn("DEMO MODU", html_tr)
        self.assertIn(f"2/{total_steps}", html_tr)
        self.assertIn("[x]", html_tr)

        html_en = exporter.render_html(data_demo, lang="en")
        self.assertIn("DEMO MODE", html_en)
        self.assertIn(f"2/{total_steps}", html_en)

        # Production report (demo_mode=False) must NOT show Demo banner
        data_prod = exporter.build_report_data(record, mitre_matches=mitre, demo_mode=False)
        self.assertNotIn("DEMO MODU", exporter.render_html(data_prod, lang="tr"))

    # 5. UI IncidentGraphView, Canlı Durum Korumalı i18n, Locale Paritesi & Offscreen Temizlik
    def test_alerts_page_graph_view_export_buttons_retranslate_and_locale_parity(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertGreaterEqual(len([k for k in tr_data if k.startswith("graph.")]), 8)
        self.assertGreaterEqual(len([k for k in tr_data if k.startswith("report.")]), 6)

        self.win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir), auto_check_status=False, enable_tray=False)
        ap = self.win.alerts_page
        self.assertEqual(ap.detail_tabs.count(), 6)
        self.assertFalse(ap.export_html_btn.isEnabled())
        self.assertFalse(ap.export_pdf_btn.isEnabled())

        # Enter Demo Mode -> select highest-risk incident -> graph populated + export enabled
        self.assertTrue(self.win.demo_controller.enter_demo())
        demo_inc = max(self.win.incident_repo.list_incidents(limit=10), key=lambda i: i.risk_score)
        ap.select_incident_by_id(demo_inc.id)
        self.app.processEvents()

        gv = ap.graph_view
        self.assertIsNotNone(gv.graph_data)
        assert gv.graph_data is not None
        self.assertGreaterEqual(len(gv.graph_data.nodes), 2)
        self.assertGreater(len(gv.scene.items()), 0)
        self.assertTrue(ap.export_html_btn.isEnabled())
        self.assertTrue(ap.export_pdf_btn.isEnabled())

        # Clicking a node updates read-only detail strip without launching URLs/commands
        gv._on_node_clicked(gv.graph_data.nodes[0])
        self.assertIn(demo_inc.id, gv.detail_strip_label.text())

        # Export HTML & PDF directly from AlertsPage while in Demo Mode -> Demo banner stamped
        out_html = ap.export_selected_report("html", file_path=str(self.tmp_dir / "ui_demo.html"))
        out_pdf = ap.export_selected_report("pdf", file_path=str(self.tmp_dir / "ui_demo.pdf"))
        self.assertIsNotNone(out_html)
        self.assertIsNotNone(out_pdf)
        assert out_html is not None and out_pdf is not None
        self.assertIn("DEMO MODU", out_html.read_text(encoding="utf-8"))
        self.assertTrue(out_pdf.read_bytes().startswith(b"%PDF-"))

        # Switch TR -> EN -> TR preserves graph nodes & tab/button labels
        self.win.i18n_controller.set_language("en")
        self.app.processEvents()
        self.assertIn("Relationship Graph", ap.detail_tabs.tabText(5))
        self.assertIn("Export HTML Report", ap.export_html_btn.text())
        self.assertIsNotNone(gv.graph_data)
        self.assertGreaterEqual(len(gv.graph_data.nodes), 2)

        self.win.i18n_controller.set_language("tr")
        self.app.processEvents()
        self.assertIn("İlişki Grafiği", ap.detail_tabs.tabText(5))
        self.assertGreaterEqual(len(gv.graph_data.nodes), 2)

        # Light/Dark theme transitions cleanly
        ap.apply_theme(DARK_TOKENS)
        ap.apply_theme(LIGHT_TOKENS)


if __name__ == "__main__":
    unittest.main()
