"""PAKET 8A Security & Mini Red-Team Regression Tests:
- Evidence-safe multi-signal correlation (CVE_TEXT_MENTION vs verified evidence, 127.0.0.1/localhost exclusion, O(N^2) bounds)
- Clamped False-Positive Feedback Calibration (critical-factor immunity, hard clamping, tampering & actor defense, Demo isolation)
- Remaining live-QA EN RiskCard translations (`Manuel mesaj`, `Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.`) & TR/EN guide/UI.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CveRecord,
    IndicatorRecord,
    IocType,
    RiskFactor,
    RiskLevel,
)
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.runner import MigrationRunner
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.engines.fp_calibration import (
    FalsePositiveCalibrator,
    MAX_FACTOR_ADJUSTMENT,
    MAX_TOTAL_CALIBRATION_DEDUCTION,
    MAX_TRACKED_FACTORS,
    PROTECTED_CRITICAL_FACTORS,
    SETTINGS_KEY,
)
from kalkan_ai.engines.risk_scoring import RiskScoringEngine
from kalkan_ai.incidents.correlation_engine import (
    CorrelationEngine,
    MAX_CORRELATION_INDICATORS,
    is_excluded_correlation_indicator,
)
from kalkan_ai.services.timeline_correlator import (
    MAX_TIMELINE_ENTRIES,
    TimelineCorrelator,
)
from kalkan_ai.ui.desktop.helpers import localize_analysis_text
from kalkan_ai.ui.desktop.pages.alerts_page import AlertsPage
from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog


class TestPkg8aCorrelationAndCalibration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def _make_temp_db(self) -> tuple[tempfile.TemporaryDirectory, DatabaseManager]:
        td = tempfile.TemporaryDirectory()
        db = DatabaseManager(Path(td.name) / "test_8a.db")
        MigrationRunner(db).migrate(create_backup=False)
        return td, db

    # ------------------------------------------------------------------
    # RT-8A-01: Loopback / localhost / obfuscated bogon exclusion
    # ------------------------------------------------------------------
    def test_rt8a_01_loopback_localhost_and_obfuscated_indicators_excluded(self) -> None:
        excluded_samples = [
            "127.0.0.1",
            "127.0.0.53",
            "127.1.2.3",
            "127.1",
            "127.0.1",
            "2130706433",
            "0x7f000001",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "[::1]:8080",
            "localhost",
            "LOCALHOST",
            "api.localhost",
            "localhost.localdomain",
            "http://127.0.0.1:11434/api/generate",
            "https://localhost:8080/admin",
            "hxxp://localhost[.]localdomain/x",
            "127[.]0[.]0[.]1",
            "\u202e127.0.0.1",
            "",
        ]
        for sample in excluded_samples:
            self.assertTrue(
                is_excluded_correlation_indicator(sample),
                f"Expected loopback/local indicator to be excluded: {sample!r}",
            )

        # Legitimate external indicators must NOT be excluded
        allowed_samples = [
            "185.220.101.4",
            "https://evil-phish.xyz/login",
            "evil-localhost.com",
            "CVE-2024-12345",
            "a" * 64,
        ]
        for sample in allowed_samples:
            self.assertFalse(
                is_excluded_correlation_indicator(sample),
                f"Legitimate indicator was falsely excluded: {sample!r}",
            )

        # TimelineCorrelator must never correlate incidents via 127.0.0.1 or localhost
        correlator = TimelineCorrelator()
        tl = correlator.correlate_indicators(
            ["127.0.0.1", "localhost", "::1", "http://127.0.0.1:1234/v1"],
            extra_events=[
                {"timestamp": "2026-01-01T10:00:00Z", "summary": "Connected to 127.0.0.1 and localhost"}
            ],
        )
        self.assertEqual(tl.entries, ())
        self.assertEqual(tl.query_indicators, ())
        self.assertGreaterEqual(len(tl.excluded_indicators), 3)

    # ------------------------------------------------------------------
    # RT-8A-02: CVE_TEXT_MENTION vs Verified Evidence & REJECTED drop
    # ------------------------------------------------------------------
    def test_rt8a_02_cve_text_mention_never_escalates_and_rejected_dropped(self) -> None:
        td, db = self._make_temp_db()
        try:
            inc_repo = IncidentRepository(db)
            cve_repo = CveRepository(db)
            ioc_repo = IocRepository(db)
            corr = CorrelationEngine(inc_repo)

            cve_repo.upsert(CveRecord(
                cve_id="CVE-2026-8888",
                description="Test CVE for PAKET 8A",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                kev_listed=True,
            ))

            inc1 = inc_repo.create(source="Manuel mesaj", risk_score=65, summary="Mentions CVE-2026-8888")
            inc2 = inc_repo.create(source="E-posta", risk_score=70, summary="Also mentions CVE-2026-8888")

            # Link both via CVE_TEXT_MENTION only (unverified text reference)
            inc_repo.link_cve(
                incident_id=inc1.id,
                cve_id="CVE-2026-8888",
                relation_type="CVE_TEXT_MENTION",
                origin=AssociationOrigin.AUTO_DETECTED,
                approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
            )
            inc_repo.link_cve(
                incident_id=inc2.id,
                cve_id="CVE-2026-8888",
                relation_type="CVE_TEXT_MENTION",
                origin=AssociationOrigin.AUTO_DETECTED,
                approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
            )

            # Also add a REJECTED IOC link and a loopback IOC link (both must be ignored)
            ioc_bad = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="198.51.100.77")
            ioc_loop = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="127.0.0.1")
            lnk_rej, _ = inc_repo.link_indicator(
                incident_id=inc1.id,
                indicator_id=int(ioc_bad.id),
                relation_type="IOC_OBSERVED",
                approval_status=AssociationApprovalStatus.REJECTED,
            )
            inc_repo.link_indicator(
                incident_id=inc2.id,
                indicator_id=int(ioc_bad.id),
                relation_type="IOC_OBSERVED",
                approval_status=AssociationApprovalStatus.EVIDENCE_ONLY,
            )
            inc_repo.link_indicator(
                incident_id=inc1.id,
                indicator_id=int(ioc_loop.id),
                relation_type="IOC_OBSERVED",
            )
            inc_repo.link_indicator(
                incident_id=inc2.id,
                indicator_id=int(ioc_loop.id),
                relation_type="IOC_OBSERVED",
            )
            self.assertIsNotNone(lnk_rej)

            cluster = corr.build_incident_cluster_summary(inc1.id)
            self.assertFalse(cluster["standalone_proof"])
            self.assertEqual(cluster["signal_strength"], "LOW_MENTION_ONLY")
            self.assertEqual(cluster["verified_signal_count"], 0)
            self.assertEqual(cluster["verified_cve_incidents"], [])
            self.assertEqual(cluster["mention_only_cve_incidents"], [inc2.id])
            self.assertEqual(cluster["shared_ioc_incidents"], [])
            self.assertGreaterEqual(cluster["excluded_indicator_count"], 1)

            # Now add a verified IOC + verified CVE -> upgrades to HIGH (multi-signal verified)
            ioc_real = ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="evil-dropper.xyz")
            inc_repo.link_indicator(incident_id=inc1.id, indicator_id=int(ioc_real.id), relation_type="IOC_OBSERVED")
            inc_repo.link_indicator(incident_id=inc2.id, indicator_id=int(ioc_real.id), relation_type="IOC_OBSERVED")
            inc_repo.link_cve(
                incident_id=inc1.id,
                cve_id="CVE-2026-8888",
                relation_type="AFFECTED_SYSTEM",
                origin=AssociationOrigin.ANALYST_APPROVED,
                approval_status=AssociationApprovalStatus.APPROVED,
            )
            cluster2 = corr.build_incident_cluster_summary(inc1.id)
            self.assertEqual(cluster2["signal_strength"], "HIGH")
            self.assertGreaterEqual(cluster2["verified_signal_count"], 2)
            self.assertEqual(cluster2["verified_cve_incidents"], [inc2.id])
            self.assertEqual(cluster2["shared_ioc_incidents"], [inc2.id])
            self.assertFalse(cluster2["standalone_proof"])
        finally:
            td.cleanup()

    # ------------------------------------------------------------------
    # RT-8A-03: O(N^2) algorithmic DoS flooding defense
    # ------------------------------------------------------------------
    def test_rt8a_03_on2_flooding_stays_bounded_and_fast(self) -> None:
        correlator = TimelineCorrelator()
        huge_indicators = [f"evil-domain-{i}.xyz" for i in range(1500)]
        huge_events = [
            {
                "timestamp": f"2026-01-01T10:{i % 60:02d}:00Z",
                "summary": f"Observed evil-domain-{i % 50}.xyz in outbound traffic",
                "record_id": f"ev-{i}",
            }
            for i in range(1000)
        ]
        t0 = time.monotonic()
        tl = correlator.correlate_indicators(huge_indicators, extra_events=huge_events)
        elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 2.0, f"O(N^2) correlation took too long: {elapsed:.2f}s")
        self.assertTrue(tl.truncated)
        self.assertLessEqual(len(tl.query_indicators), MAX_CORRELATION_INDICATORS)
        self.assertLessEqual(len(tl.entries), MAX_TIMELINE_ENTRIES)

    # ------------------------------------------------------------------
    # RT-8A-04: False-Positive Calibration Clamping, Critical Immunity & Tampering
    # ------------------------------------------------------------------
    def test_rt8a_04_fp_calibration_clamping_critical_immunity_and_tamper_defense(self) -> None:
        td, db = self._make_temp_db()
        try:
            settings = SettingsRepository(db)
            cal = FalsePositiveCalibrator(settings)

            # 1. Automated / LLM actors must be rejected
            for bad_actor in ("", "system", "llm", "lm_studio", "auto_pipeline"):
                with self.assertRaises(PermissionError):
                    cal.record_false_positive(["urgency_language"], actor=bad_actor)

            # 2. Critical protected factors remain strictly immune even after 50 FP reports
            for _ in range(50):
                res = cal.record_false_positive(
                    ["clickfix_or_obfuscated_exec", "prompt_injection_active", "dangerous_attachment"],
                    actor="analyst_1",
                )
                self.assertEqual(res["recorded"], [])
                self.assertEqual(len(res["skipped_protected"]), 3)

            for p_code in ("clickfix_or_obfuscated_exec", "prompt_injection_active", "dangerous_attachment"):
                self.assertIn(p_code, PROTECTED_CRITICAL_FACTORS)
                self.assertEqual(cal.get_factor_adjustment(p_code), 0)

            # Scan containing any protected factor receives 0 deduction even if non-protected factors are calibrated
            for _ in range(20):
                cal.record_false_positive(
                    ["urgency_language", "external_link_info", "suspicious_tld", "shortened_url"],
                    actor="analyst_1",
                )
            self.assertEqual(cal.get_factor_adjustment("urgency_language"), MAX_FACTOR_ADJUSTMENT)

            adj_with_critical = cal.compute_calibration_deduction(
                [
                    RiskFactor(code="urgency_language", description_tr="u", points=15),
                    RiskFactor(code="clickfix_or_obfuscated_exec", description_tr="c", points=55),
                ],
                raw_score=70,
            )
            self.assertEqual(adj_with_critical.total_deduction, 0)
            self.assertTrue(adj_with_critical.blocked_by_critical_factor)

            # 3. Multiple non-protected factors clamp total deduction at MAX_TOTAL_CALIBRATION_DEDUCTION (15)
            adj_multi = cal.compute_calibration_deduction(
                [
                    RiskFactor(code="urgency_language", description_tr="u", points=15),
                    RiskFactor(code="external_link_info", description_tr="e", points=10),
                    RiskFactor(code="suspicious_tld", description_tr="t", points=20),
                    RiskFactor(code="shortened_url", description_tr="s", points=15),
                ],
                raw_score=60,
            )
            self.assertEqual(adj_multi.total_deduction, MAX_TOTAL_CALIBRATION_DEDUCTION)
            self.assertTrue(adj_multi.clamped)

            # RiskScoringEngine enforces the same hard cap even if someone passes 999 directly
            scored = RiskScoringEngine().score_factors(
                [RiskFactor(code="suspicious_tld", description_tr="t", points=40)],
                calibration_deduction=999,
            )
            self.assertEqual(scored["risk_score"], 40 - MAX_TOTAL_CALIBRATION_DEDUCTION)

            # 4. Tampered JSON in settings DB (huge counts, NaN, negative, protected keys, >100 keys)
            poisoned = {
                "factor_counts": {
                    "urgency_language": 999999999,
                    "clickfix_or_obfuscated_exec": 999999,
                    "neg_factor": -500,
                    "nan_factor": "NaN",
                    "inf_factor": "Infinity",
                    "bidi\u202efactor": 50,
                    **{f"flood_factor_{i}": 100 for i in range(250)},
                }
            }
            settings.set(SETTINGS_KEY, poisoned)
            cal.reload()
            self.assertLessEqual(len(cal._counts), MAX_TRACKED_FACTORS)
            self.assertEqual(cal.get_factor_adjustment("clickfix_or_obfuscated_exec"), 0)
            self.assertEqual(cal.get_factor_adjustment("urgency_language"), MAX_FACTOR_ADJUSTMENT)
            self.assertEqual(cal.get_factor_count("neg_factor"), 0)
        finally:
            td.cleanup()

    # ------------------------------------------------------------------
    # RT-8A-05: Demo Mode Isolation for Calibration
    # ------------------------------------------------------------------
    def test_rt8a_05_demo_mode_calibration_never_writes_prod_db(self) -> None:
        td_prod, db_prod = self._make_temp_db()
        td_demo, db_demo = self._make_temp_db()
        try:
            prod_settings = SettingsRepository(db_prod)
            demo_settings = SettingsRepository(db_demo)
            prod_cal = FalsePositiveCalibrator(prod_settings)
            demo_cal = FalsePositiveCalibrator(demo_settings)

            for _ in range(5):
                demo_cal.record_false_positive(["urgency_language"], actor="demo_analyst")

            prod_cal.reload()
            self.assertEqual(prod_cal.get_factor_count("urgency_language"), 0)
            self.assertEqual(demo_cal.get_factor_count("urgency_language"), 5)
        finally:
            td_prod.cleanup()
            td_demo.cleanup()

    # ------------------------------------------------------------------
    # RT-8A-06: Live-QA EN RiskCard fixes, BiDi/XSS safety, Guide & Alerts UI
    # ------------------------------------------------------------------
    def test_rt8a_06_en_riskcard_remaining_strings_guide_and_timeline_ui(self) -> None:
        self.assertEqual(localize_analysis_text("Manuel mesaj", lang="en"), "Manual message")
        self.assertEqual(
            localize_analysis_text("Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.", lang="en"),
            "Review the incident and independently verify the related source.",
        )

        card = RiskResultCard()
        try:
            card.set_language_texts(
                lang="en",
                empty_badge="NO EVENT",
                empty_title="Select an event",
                empty_placeholder="Details here",
                action_title="Recommended Action",
            )
            card.set_result({
                "durum": "SUPHELI",
                "risk_skoru": 45,
                "risk_level": "MEDIUM",
                "saldiri_kategorisi": "Manuel mesaj",
                "teknik_analiz": "Test <script>alert(1)</script>\u202e",
                "onerilen_aksiyon": "Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.",
                "risk_breakdown": [
                    {
                        "code": "fp_feedback_calibration",
                        "points": -4,
                        "description_tr": "Yanlış alarm geri bildirim kalibrasyonu (sınırlı risk indirimi)",
                    }
                ],
            })
            self.assertEqual(card.category_label.text(), "Manual message")
            self.assertEqual(
                card.action_text.text(),
                "Review the incident and independently verify the related source.",
            )
            rendered = card.detail_browser.toHtml()
            self.assertIn("False-positive feedback calibration (clamped risk reduction)", rendered)
            self.assertNotIn("<script>alert(1)</script>", rendered)
            self.assertNotIn("\u202e", rendered)
        finally:
            card.close()
            card.deleteLater()

        # Usage Guide TR & EN include PAKET 8A concepts
        dlg = SettingsDialog(i18n=I18nManager(language="tr"))
        try:
            tr_blob = "\n".join(f"{t.text()} {b.text()}" for _c, t, b, _k in dlg._guide_cards)
            self.assertIn("CVE_TEXT_MENTION", tr_blob)
            self.assertIn("127.0.0.1/localhost", tr_blob)
            self.assertIn("kalibrasyon", tr_blob.lower())

            dlg.retranslate_ui(I18nManager(language="en"))
            en_blob = "\n".join(f"{t.text()} {b.text()}" for _c, t, b, _k in dlg._guide_cards)
            self.assertIn("CVE_TEXT_MENTION", en_blob)
            self.assertIn("127.0.0.1/localhost", en_blob)
            self.assertIn("calibration", en_blob.lower())
        finally:
            dlg.close()
            dlg.deleteLater()

        # AlertsPage timeline renders signal strength & excluded count in TR and EN
        page = AlertsPage()
        try:
            tl = TimelineCorrelator.build_from_evidence(
                {"id": "INC-8A", "severity": "MEDIUM", "created_at": "2026-01-01T10:00:00Z", "summary": "Test"},
                ioc_links=[{"indicator_id": 1, "value_norm": "127.0.0.1", "ioc_type": "ip"}],
                cve_links=[{"cve_id": "CVE-2026-8888", "relation_type": "CVE_TEXT_MENTION"}],
            )
            page.retranslate_ui(I18nManager(language="tr"))
            page.set_correlated_timeline(tl)
            self.assertIn("Yalnızca Metin Referansı", page.timeline_status_label.text())
            self.assertIn("1 yerel adres dışlandı", page.timeline_status_label.text())

            page.retranslate_ui(I18nManager(language="en"))
            self.assertIn("Text Mention Only", page.timeline_status_label.text())
            self.assertIn("1 local host(s) excluded", page.timeline_status_label.text())
        finally:
            page.close()
            page.deleteLater()

        # Exact i18n parity
        tr_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((PROJECT_ROOT / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))


if __name__ == "__main__":
    unittest.main()
