"""PHASE 4 integration tests: single-pass AnalysisService pipeline, dedup, IOC correlation, IMAP & error resilience."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from kalkan_ai.core.exceptions import LocalLLMOfflineError
from kalkan_ai.core.schemas import IncidentStatus, IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.services import AnalysisService


class Phase4AnalysisPipelineIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase4_int.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_single_pass_eliminates_duplicate_prescan_and_allowlist_calls(self):
        msg = "HGS borcunuz var. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme"
        with patch.object(self.service.phishing_engine, "prescan", wraps=self.service.phishing_engine.prescan) as p_spy, \
             patch.object(self.email_repo, "list_allowlist", wraps=self.email_repo.list_allowlist) as a_spy:
            outcome = self.service.analyze_message(msg, source_type="manual", source_label="SMS")
        self.assertEqual(p_spy.call_count, 1)
        self.assertEqual(a_spy.call_count, 1)
        self.assertEqual(outcome.result["durum"], "TEHLIKELI")
        self.assertIsNotNone(outcome.incident_decision)
        self.assertTrue(outcome.incident_decision.created)

    def test_duplicate_identical_message_deduplicates_open_incident_and_suppresses_repeat_alert(self):
        msg = "HGS geçiş borcunuz bulunmaktadır. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme"
        first = self.service.analyze_message(msg, source_label="SMS-1")
        second = self.service.analyze_message(msg, source_label="SMS-2")

        self.assertEqual(len(self.analysis_repo.list_recent()), 2)
        self.assertEqual(len(self.incident_repo.list_incidents()), 1)
        self.assertTrue(first.incident_decision.created)
        self.assertFalse(first.incident_decision.deduplicated)
        self.assertIsNotNone(first.notification)

        self.assertFalse(second.incident_decision.created)
        self.assertTrue(second.incident_decision.deduplicated)
        self.assertEqual(second.incident_decision.incident.id, first.incident_decision.incident.id)
        self.assertIsNone(second.notification)
        self.assertIn("Tekrarlanan gözlem tekilleştirildi", second.incident_decision.incident.analyst_notes)

        # IOC observation count incremented to 2 for the shared domain
        dom = self.ioc_repo.get_indicator(IocType.DOMAIN, "hgs-borc.xyz")
        self.assertIsNotNone(dom)
        self.assertEqual(dom.seen_count, 2)

    def test_reemerged_message_after_resolved_creates_new_linked_incident(self):
        msg = "Acil UYAP dosya kapatma masrafı: https://uyap-odeme.xyz/pay"
        first = self.service.analyze_message(msg, source_label="SMS-1")
        inc1_id = first.incident_decision.incident.id
        self.service.incident_manager.transition_status(inc1_id, IncidentStatus.RESOLVED, analyst_notes="Kapatıldı")

        second = self.service.analyze_message(msg, source_label="SMS-2")
        inc2_id = second.incident_decision.incident.id
        self.assertNotEqual(inc1_id, inc2_id)
        self.assertTrue(second.incident_decision.created)
        self.assertIn(inc1_id, second.incident_decision.incident.related_ids)
        self.assertIn(inc2_id, self.incident_repo.get(inc1_id).related_ids)

    def test_cross_message_ioc_correlation_links_distinct_incidents_bidirectionally(self):
        msg1 = "Kargonuz bekliyor, hemen adres güncelleyin: hxxps://sahte-kargo[.]top/adres"
        msg2 = "Faturanız ödenmedi, hesabınız kapanacak: https://sahte-kargo.top/fatura"

        out1 = self.service.analyze_message(msg1, source_label="SMS-A")
        out2 = self.service.analyze_message(msg2, source_label="SMS-B")

        inc1 = out1.incident_decision.incident
        inc2 = out2.incident_decision.incident
        self.assertNotEqual(inc1.id, inc2.id)
        self.assertIn(inc1.id, inc2.related_ids)
        self.assertIn(inc2.id, self.incident_repo.get(inc1.id).related_ids)
        self.assertTrue(any(r.value_norm == "sahte-kargo.top" and r.seen_count == 2 for r in out2.ioc_report.recurring))
        self.assertFalse(out2.correlation.standalone_proof)

    def test_imap_email_uid_dedup_and_allowlist_vs_spoof_bypass(self):
        self.email_repo.add_allowlist_entry("kurum.com.tr")

        clean_allowlisted_mail = {
            "uid": "INBOX:101",
            "folder": "INBOX",
            "sender": "bildirim@kurum.com.tr",
            "subject": "Acil güncelleme",
            "source": "IMAP:INBOX",
            "content": "From: bildirim@kurum.com.tr\nSubject: Acil\n\nHemen kontrol edin: https://bilgi.xyz/panel",
        }
        out1 = self.service.analyze_email_message(clean_allowlisted_mail, use_llm=False)
        self.assertIsNotNone(out1)
        self.assertTrue(out1.result["beyaz_liste"])
        self.assertIsNone(out1.incident_decision)
        self.assertIsNone(out1.notification)

        # Second scan of same UID is skipped cleanly
        self.assertIsNone(self.service.analyze_email_message(clean_allowlisted_mail, use_llm=False))

        # Spoofed mail claiming allowlisted sender MUST bypass allowlist exemption and open incident
        spoofed_mail = {
            "uid": "INBOX:102",
            "folder": "INBOX",
            "sender": "bildirim@kurum.com.tr",
            "subject": "Şifre doğrulama",
            "source": "IMAP:INBOX",
            "content": (
                "From: bildirim@kurum.com.tr\n"
                "Reply-To: saldirgan@kotu.xyz\n"
                "Authentication-Results: mx.local; spf=fail\n"
                "Subject: Doğrulama\n\nHesabınızı doğrulayın."
            ),
        }
        out2 = self.service.analyze_email_message(spoofed_mail, use_llm=False)
        self.assertFalse(out2.result["beyaz_liste"])
        self.assertTrue(out2.result["beyaz_liste_engellendi_gerekce"])
        self.assertIsNotNone(out2.incident_decision)
        self.assertIsNotNone(out2.notification)

    def test_llm_offline_error_propagates_cleanly_without_partial_db_writes(self):
        mock_llm = Mock()
        mock_llm.chat_json.side_effect = LocalLLMOfflineError("LM Studio kapalı")
        svc = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
            llm_client=mock_llm,
        )
        with self.assertRaises(LocalLLMOfflineError):
            svc.analyze_message("Merhaba, haftalık toplantı notu.", use_llm=True)

        # Verify zero partial rows were written to analyses, incidents, or indicators
        self.assertEqual(len(self.analysis_repo.list_recent()), 0)
        self.assertEqual(len(self.incident_repo.list_incidents()), 0)
        self.assertEqual(self.ioc_repo.count_indicators(), 0)


if __name__ == "__main__":
    unittest.main()
