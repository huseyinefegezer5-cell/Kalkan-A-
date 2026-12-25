"""Unit & offscreen UI tests for PAKET 4D: Cross-Module Event Timeline Correlator."""
from __future__ import annotations

import hashlib
import os
import pathlib
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    IncidentRepository,
    InventoryRepository,
    IocRepository,
)
from kalkan_ai.services.timeline_correlator import (
    CorrelatedTimeline,
    TimelineCorrelator,
    TimelineEntry,
)
from kalkan_ai.ui.desktop.pages.alerts_page import AlertsPage


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class TestCrossModuleTimeline(unittest.TestCase):
    """Cross-module correlation, chronological sort, deduplication, cap, isolation, and AlertsPage UI."""

    def test_multi_module_correlation_chronological_order_and_temp_db_isolation(self) -> None:
        real_db = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "KalkanAI" / "soc_logs.sqlite3"
        real_before = hashlib.sha256(real_db.read_bytes()).hexdigest().upper() if real_db.is_file() else None

        with tempfile.TemporaryDirectory() as tmp:
            db_path = pathlib.Path(tmp) / "timeline_test.sqlite3"
            db = DatabaseManager(db_path)
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            inc_repo = IncidentRepository(db)
            ana_repo = AnalysisRepository(db)
            ioc_repo = IocRepository(db)
            inv_repo = InventoryRepository(db)

            # Seed 2 incidents + 1 analysis via real repositories sharing IP 185.199.110.42 & CVE-2024-3094
            inc1 = inc_repo.create(
                source="E-posta Tarama",
                risk_score=85,
                summary="Suspicious invoice from 185.199.110.42 mentioning CVE-2024-3094",
            )
            inc_repo.create(
                source="Mesaj Analizi",
                risk_score=95,
                summary="Follow-up payload referencing 185.199.110.42",
            )
            ana_repo.create(
                source_type="email",
                source_label="E-posta Tarama",
                raw_text_for_hash="Phishing email contacting http://185.199.110.42/login",
                risk_score=88,
                findings={"ioc": "185.199.110.42"},
            )

            extra_events = [
                {
                    "timestamp": "2026-12-26T12:00:00+00:00",
                    "channel": "Sysmon",
                    "event_id": 3,
                    "severity": "HIGH",
                    "message_preview": "Outbound connection to 185.199.110.42:443 by powershell.exe",
                    "record_id": "sysmon-3-1",
                }
            ]

            correlator = TimelineCorrelator(
                incident_repo=inc_repo,
                analysis_repo=ana_repo,
                ioc_repo=ioc_repo,
                inventory_repo=inv_repo,
            )
            timeline = correlator.correlate_incident(inc1.id, extra_events=extra_events)

            self.assertEqual(timeline.anchor_incident_id, inc1.id)
            self.assertIn("185.199.110.42", timeline.query_indicators)
            self.assertGreaterEqual(len(timeline.entries), 4)

            # Verify chronological order (oldest -> newest)
            timestamps = [e.timestamp for e in timeline.entries]
            self.assertEqual(timestamps, sorted(timestamps))
            modules = {e.source_module for e in timeline.entries}
            self.assertTrue({"email", "incident", "event_log"}.issubset(modules))

            # Isolated incident with no shared indicators returns clean empty timeline
            inc_iso = inc_repo.create(
                source="Manuel",
                risk_score=10,
                summary="Standalone benign alert with no indicators",
            )
            iso_tl = correlator.correlate_incident(inc_iso.id)
            self.assertEqual(iso_tl.entries, ())
            db.close()

        if real_before is not None:
            real_after = hashlib.sha256(real_db.read_bytes()).hexdigest().upper()
            self.assertEqual(real_before, real_after)

    def test_deduplication_and_max_entries_cap(self) -> None:
        correlator = TimelineCorrelator()
        dup_events = [
            {
                "timestamp": f"2026-12-25T10:{i % 60:02d}:00+00:00",
                "channel": "Sysmon",
                "event_id": 1,
                "severity": "MEDIUM",
                "message_preview": f"Process powershell.exe connecting to evil-domain.xyz #{i}",
                "record_id": f"rec-{i}",
            }
            for i in range(25)
        ]
        # Add exact duplicate of rec-0
        dup_events.append(dict(dup_events[0]))

        tl_full = correlator.correlate_indicators(["evil-domain.xyz"], extra_events=dup_events, max_entries=50)
        self.assertEqual(len(tl_full.entries), 25)  # duplicate merged cleanly
        self.assertFalse(tl_full.truncated)

        tl_capped = correlator.correlate_indicators(["evil-domain.xyz"], extra_events=dup_events, max_entries=10)
        self.assertEqual(len(tl_capped.entries), 10)
        self.assertTrue(tl_capped.truncated)
        self.assertEqual(tl_capped.total_matched, 25)

    def test_alerts_page_timeline_defanging_and_live_retranslate(self) -> None:
        _get_app()
        page = AlertsPage()
        page.retranslate_ui(I18nManager(language="tr"))

        tl = CorrelatedTimeline(
            anchor_incident_id="INC-UI-1",
            query_indicators=("https://evil-phish.xyz/login",),
            entries=(
                TimelineEntry(
                    timestamp="2026-12-25T09:00:00+00:00",
                    source_module="email",
                    event_type="analysis_record",
                    severity="HIGH",
                    title="E-posta Tarama",
                    summary="Link tespit edildi: https://evil-phish.xyz/login",
                    matched_indicators=("https://evil-phish.xyz/login",),
                    record_id="ANA-1",
                    correlation_reason="Ortak URL",
                ),
            ),
            truncated=False,
            total_matched=1,
        )
        page.set_correlated_timeline(tl)
        self.assertEqual(page.timeline_table.rowCount(), 1)
        self.assertEqual(page.timeline_table.item(0, 1).text(), "E-posta Tarama")
        self.assertIn("hxxps://evil-phish[.]xyz/login", page.timeline_table.item(0, 3).toolTip())
        self.assertNotIn("https://evil-phish.xyz", page.timeline_table.item(0, 4).toolTip())

        # Switch TR -> EN preserving timeline data
        page.retranslate_ui(I18nManager(language="en"))
        self.assertEqual(page.timeline_table.rowCount(), 1)
        self.assertEqual(page.timeline_table.item(0, 1).text(), "Email Scanner")
        self.assertIn("Timeline (1)", page.timeline_title_label.text())

        # Empty timeline shows localized empty state
        page.set_correlated_timeline(CorrelatedTimeline(anchor_incident_id="INC-EMPTY", query_indicators=(), entries=()))
        self.assertEqual(page.timeline_table.rowCount(), 0)
        self.assertIn("No cross-module timeline", page.timeline_status_label.text())
        page.deleteLater()


if __name__ == "__main__":
    unittest.main()
