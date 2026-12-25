"""PHASE 4 unit tests: IncidentManager, CorrelationEngine, NotificationService, ReportingService, allowlist guards."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from kalkan_ai.core.schemas import IncidentStatus, IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.incidents import CorrelationEngine, IncidentManager
from kalkan_ai.services import (
    NotificationService,
    ReportingService,
    detect_allowlist_bypass_signals,
    extract_sender_address,
    match_allowlist,
)


class Phase4IncidentsAndServicesUnitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase4_unit.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.manager = IncidentManager(self.incident_repo, self.analysis_repo)

    def tearDown(self):
        self._tmp.cleanup()

    def test_incident_lifecycle_transitions_notes_and_audit(self):
        dec = self.manager.create_or_deduplicate(
            source="Manuel mesaj",
            risk_score=85,
            summary="Sahte HGS ödeme uyarısı",
        )
        self.assertTrue(dec.created)
        self.assertFalse(dec.deduplicated)
        inc_id = dec.incident.id
        self.assertEqual(dec.incident.status, IncidentStatus.NEW)

        # Valid transitions: NEW -> INVESTIGATING -> RESOLVED -> INVESTIGATING
        inc = self.manager.transition_status(inc_id, IncidentStatus.INVESTIGATING, analyst_notes="İnceleme başlatıldı")
        self.assertEqual(inc.status, IncidentStatus.INVESTIGATING)
        self.assertIn("İnceleme başlatıldı", inc.analyst_notes)

        inc = self.manager.add_note(inc_id, "Alan adı doğrulandı")
        self.assertEqual(inc.status, IncidentStatus.INVESTIGATING)
        self.assertIn("Alan adı doğrulandı", inc.analyst_notes)

        inc = self.manager.transition_status(inc_id, IncidentStatus.RESOLVED, analyst_notes="Kapatıldı")
        self.assertEqual(inc.status, IncidentStatus.RESOLVED)

        # Invalid direct transition: RESOLVED -> FALSE_POSITIVE must be rejected
        with self.assertRaises(ValueError):
            self.manager.transition_status(inc_id, IncidentStatus.FALSE_POSITIVE)

        # Valid reopen: RESOLVED -> INVESTIGATING -> FALSE_POSITIVE
        inc = self.manager.transition_status(inc_id, IncidentStatus.INVESTIGATING)
        inc, added_entry = self.manager.mark_false_positive(
            inc_id,
            reason="İç test mesajı",
            allowlist_entry="Guvenli@Kurum.COM.TR",
            email_repo=self.email_repo,
        )
        self.assertEqual(inc.status, IncidentStatus.FALSE_POSITIVE)
        self.assertEqual(added_entry, "guvenli@kurum.com.tr")
        self.assertEqual(len(self.email_repo.list_allowlist()), 1)

        with self.assertRaises(KeyError):
            self.manager.transition_status("INC-DOES-NOT-EXIST", IncidentStatus.RESOLVED)

        audits = self.analysis_repo.list_audit_logs(limit=20)
        actions = [a["action"] for a in audits]
        self.assertIn("incident_created", actions)
        self.assertIn("incident_status_changed", actions)

    def test_bulk_acknowledge_all_new_incidents(self):
        self.manager.create_or_deduplicate(source="S1", risk_score=70, summary="Olay 1")
        self.manager.create_or_deduplicate(source="S2", risk_score=65, summary="Olay 2")
        moved = self.manager.acknowledge_all_new(actor="analist")
        self.assertEqual(moved, 2)
        self.assertEqual(len(self.incident_repo.list_incidents(status=IncidentStatus.NEW)), 0)
        self.assertEqual(len(self.incident_repo.list_incidents(status=IncidentStatus.INVESTIGATING)), 2)

    def test_notification_service_tiers_suppression_and_listener_isolation(self):
        svc = NotificationService()
        received = []

        def broken_listener(_payload):
            raise RuntimeError("Simulated UI error")

        svc.register_listener(broken_listener)
        svc.register_listener(lambda p: received.append(p))

        # SAFE/LOW, allowlisted, and deduplicated must not emit notifications
        self.assertIsNone(svc.notify_analysis(source="S", risk_score=5, risk_level=RiskLevel.SAFE))
        self.assertIsNone(svc.notify_analysis(source="S", risk_score=20, risk_level=RiskLevel.LOW))
        self.assertIsNone(
            svc.notify_analysis(source="S", risk_score=85, risk_level=RiskLevel.CRITICAL, suppressed_by_allowlist=True)
        )
        self.assertIsNone(
            svc.notify_analysis(source="S", risk_score=85, risk_level=RiskLevel.CRITICAL, deduplicated=True)
        )

        # Actionable CRITICAL and MEDIUM notifications must succeed despite broken_listener
        p1 = svc.notify_analysis(source="IMAP:INBOX", risk_score=90, risk_level=RiskLevel.CRITICAL, incident_id="INC-1")
        p2 = svc.notify_analysis(source="Manuel", risk_score=40, risk_level=RiskLevel.MEDIUM, incident_id="INC-2")
        self.assertIsNotNone(p1)
        self.assertIsNotNone(p2)
        self.assertEqual(p1.level, "critical")
        self.assertEqual(p2.level, "medium")
        self.assertEqual(len(received), 2)
        self.assertEqual(len(svc.history()), 2)

    def test_reporting_service_summary_and_json_export_use_truthful_detection_metrics(self):
        a1 = self.analysis_repo.create(source_type="manual", source_label="M1", raw_text_for_hash="t1", risk_score=85)
        self.analysis_repo.create(source_type="manual", source_label="M2", raw_text_for_hash="t2", risk_score=5)
        self.incident_repo.create(source="M1", risk_score=85, summary="Kritik olay", analysis_id=a1.id)
        self.email_repo.add_allowlist_entry("kurum.com.tr")

        rep = ReportingService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        summary = rep.build_soc_summary()
        self.assertEqual(summary["toplam_analiz"], 2)
        self.assertEqual(summary["tespit_edilen_yuksek_ve_kritik"], 1)
        self.assertEqual(summary["guvenli_ve_dusuk_risk"], 1)
        self.assertEqual(summary["acik_olaylar"], 1)
        self.assertEqual(summary["beyaz_liste_sayisi"], 1)
        self.assertNotIn("engellenen", json.dumps(summary, ensure_ascii=False).lower())

        report_json = json.loads(rep.export_soc_report_json())
        self.assertEqual(len(report_json["analyses"]), 2)
        self.assertEqual(len(report_json["incidents"]), 1)

    def test_allowlist_sender_extraction_and_spoof_bypass_helpers(self):
        content = (
            "From: Destek <destek@kurum.com.tr>\n"
            "Reply-To: saldirgan@sahte.xyz\n"
            "Authentication-Results: mx.local; dkim=temperror\n"
            "Subject: Bilgi\n\nMerhaba."
        )
        sender = extract_sender_address(content)
        self.assertEqual(sender, "destek@kurum.com.tr")
        self.assertEqual(match_allowlist(sender, {"kurum.com.tr"}), "kurum.com.tr")
        bypass = detect_allowlist_bypass_signals({}, content)
        self.assertTrue(bypass)

        # Multi-From smuggling returns empty sender and triggers bypass signal
        smuggled = "From: a@kurum.com.tr\nFrom: b@sahte.xyz\nSubject: X\n\nMerhaba."
        self.assertEqual(extract_sender_address(smuggled), "")
        self.assertTrue(detect_allowlist_bypass_signals({}, smuggled))

        # Dangerous extension (.ps1 / .xlsm) in Attachment-Audit blocks allowlist exemption
        att_msg = (
            "From: destek@kurum.com.tr\nSubject: Rapor\n\n"
            "[Attachment-Audit] filename=rapor.xlsm | ext=.xlsm | size=100B | sha256=" + "a" * 64 + " | risk=DANGEROUS_EXT"
        )
        self.assertIn("ek dosya", detect_allowlist_bypass_signals({}, att_msg).lower())

    def test_correlation_engine_bidirectional_linking_without_standalone_proof(self):
        a1 = self.analysis_repo.create(source_type="manual", source_label="A1", raw_text_for_hash="msg1", risk_score=80)
        a2 = self.analysis_repo.create(source_type="manual", source_label="A2", raw_text_for_hash="msg2", risk_score=85)
        i1 = self.incident_repo.create(source="A1", risk_score=80, summary="Olay 1", analysis_id=a1.id)
        i2 = self.incident_repo.create(source="A2", risk_score=85, summary="Olay 2", analysis_id=a2.id)
        self.ioc_repo.record_observation(
            ioc_type=IocType.DOMAIN, value_norm="sahte-kampanya.xyz", analysis_id=a1.id, incident_id=i1.id, risk_level=RiskLevel.HIGH
        )
        rec2 = self.ioc_repo.record_observation(
            ioc_type=IocType.DOMAIN, value_norm="sahte-kampanya.xyz", analysis_id=a2.id, incident_id=i2.id, risk_level=RiskLevel.CRITICAL
        )
        corr = CorrelationEngine(self.incident_repo)
        linked_i2, summary = corr.correlate_and_link(incident=i2, persisted_iocs=[rec2])
        self.assertIn(i1.id, linked_i2.related_ids)
        self.assertIn(i2.id, self.incident_repo.get(i1.id).related_ids)
        self.assertFalse(summary.standalone_proof)


if __name__ == "__main__":
    unittest.main()
