"""PHASE 14.1 unit, integrity, rollback, and security tests for IOC <-> Incident <-> CVE evidence associations."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CveRecord,
    IocType,
    RiskLevel,
)
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import (
    DEFAULT_MIGRATIONS,
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
)
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.incidents.correlation_engine import CorrelationEngine
from kalkan_ai.incidents.incident_manager import IncidentManager
from kalkan_ai.services import AnalysisService


class TestPhase141EvidenceAssociations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_p14_1_")
        self.db_path = Path(self._tmp.name) / "soc_logs.sqlite3"
        self.db = DatabaseManager(self.db_path)
        self.migration_report = MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.correlation_engine = CorrelationEngine(self.incident_repo)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_incident_ioc_and_cve(self):
        analysis = self.analysis_repo.create(
            source_type="manual",
            source_label="Test",
            raw_text_for_hash="Acil https://sahte-giris.xyz/login CVE-2024-3094",
            risk_score=90,
            risk_level=RiskLevel.CRITICAL,
        )
        incident = self.incident_repo.create(
            source="Test",
            risk_score=90,
            summary=analysis.redacted_preview,
            risk_level=RiskLevel.CRITICAL,
            analysis_id=analysis.id,
        )
        indicator = self.ioc_repo.record_observation(
            ioc_type=IocType.DOMAIN,
            value_norm="sahte-giris.xyz",
            analysis_id=analysis.id,
            incident_id=incident.id,
            risk_level=RiskLevel.CRITICAL,
        )
        cve = CveRecord(
            cve_id="CVE-2024-3094",
            published="2024-03-29T17:15:00Z",
            cvss_score=10.0,
            cvss_severity="CRITICAL",
            cvss_version="3.1",
            description="XZ Utils backdoor",
        )
        self.cve_repo.upsert(cve)
        return analysis, incident, indicator, cve

    def test_migration_003_and_004_are_applied_and_idempotent(self) -> None:
        self.assertIn(3, self.migration_report.applied_versions)
        self.assertIn(4, self.migration_report.applied_versions)
        m1_to_4 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004)
        second = MigrationRunner(self.db, m1_to_4).migrate(create_backup=False)
        self.assertEqual(second.applied_versions, [])
        self.assertEqual(second.skipped_versions, [1, 2, 3, 4])

    def test_migration_004_upgrades_existing_v3_database_and_backfills_initial_origin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m004_upgrade_") as tmp:
            db = DatabaseManager(Path(tmp) / "v3.sqlite3")
            # First migrate ONLY through v3 (m001..m003)
            r3 = MigrationRunner(db, (MIGRATION_001, MIGRATION_002, MIGRATION_003)).migrate(create_backup=False)
            self.assertEqual(r3.applied_versions, [1, 2, 3])

            inc_repo = IncidentRepository(db)
            cve_repo = CveRepository(db)
            inc = inc_repo.create(source="LegacyV3", risk_score=80, summary="v3 olay", risk_level=RiskLevel.CRITICAL)
            cve_repo.upsert(CveRecord(cve_id="CVE-2024-3094", description="XZ"))

            # Insert a pre-m004 row directly (without initial_origin column)
            with db.connection() as conn:
                conn.execute(
                    """INSERT INTO incident_cve_links (
                        incident_id, cve_id, relation_type, origin, approval_status,
                        evidence_summary, evidence_source, evidence_sha256, confidence,
                        created_at, updated_at, approved_by, approved_at
                    ) VALUES (?, 'CVE-2024-3094', 'LLM_HYPOTHESIS', 'LLM_SUGGESTED', 'PENDING_REVIEW',
                              'v3 llm', 'lm_studio', '', 0.4,
                              '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z', '', '')""",
                    (inc.id,),
                )

            # Now upgrade strictly v3 -> v4 via MIGRATION_001..MIGRATION_004
            m1_to_4 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004)
            r4 = MigrationRunner(db, m1_to_4).migrate(create_backup=True)
            self.assertEqual(r4.applied_versions, [4])
            self.assertEqual(r4.skipped_versions, [1, 2, 3])
            self.assertIsNotNone(r4.backup)

            links = inc_repo.list_cve_links(inc.id)
            self.assertEqual(len(links), 1)
            self.assertEqual(links[0].origin, AssociationOrigin.LLM_SUGGESTED)
            self.assertEqual(links[0].initial_origin, AssociationOrigin.LLM_SUGGESTED)

    def test_ioc_incident_association_deduplication_and_provenance(self) -> None:
        analysis, incident, indicator, _ = self._seed_incident_ioc_and_cve()
        link1, created1 = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            relation_type="IOC_OBSERVED",
            origin=AssociationOrigin.AUTO_DETECTED,
            evidence_summary="Deterministik domain eşleşmesi: sahte-giris.xyz",
            evidence_source="ioc_engine",
            evidence_sha256=analysis.content_sha256,
            confidence=0.85,
        )
        self.assertTrue(created1)
        self.assertEqual(link1.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link1.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertEqual(link1.evidence_source, "ioc_engine")
        self.assertEqual(link1.evidence_sha256, analysis.content_sha256)
        self.assertTrue(bool(link1.created_at))

        # Second identical link must be deduplicated without creating a duplicate row
        link2, created2 = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            relation_type="IOC_OBSERVED",
            origin=AssociationOrigin.AUTO_DETECTED,
            evidence_summary="Tekrar deneme",
            evidence_source="ioc_engine",
        )
        self.assertFalse(created2)
        self.assertEqual(link2.id, link1.id)
        self.assertEqual(len(self.incident_repo.list_indicator_links(incident.id)), 1)

    def test_incident_cve_textual_mention_is_evidence_only_and_not_impact_proof(self) -> None:
        analysis, incident, _, _ = self._seed_incident_ioc_and_cve()
        _, cve_links = self.correlation_engine.record_evidence_associations(
            incident=incident,
            content_sha256=analysis.content_sha256,
            text_for_cve_mentions="Mesajda CVE-2024-3094 ve önbellekte olmayan CVE-2099-9999 geçiyor.",
            cve_repo=self.cve_repo,
            evidence_source="deterministic_text_extractor",
        )
        # Only locally cached CVE-2024-3094 is linked (zero external network calls)
        self.assertEqual(len(cve_links), 1)
        link = cve_links[0]
        self.assertEqual(link.cve_id, "CVE-2024-3094")
        self.assertEqual(link.relation_type, "CVE_TEXT_MENTION")
        self.assertEqual(link.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertFalse(link.is_confirmed_system_impact)

        # Duplicate call must not create a second link
        _, cve_links_repeat = self.correlation_engine.record_evidence_associations(
            incident=incident,
            content_sha256=analysis.content_sha256,
            text_for_cve_mentions="CVE-2024-3094",
            cve_repo=self.cve_repo,
        )
        self.assertEqual(len(cve_links_repeat), 1)
        self.assertEqual(len(self.incident_repo.list_cve_links(incident.id)), 1)
        self.assertEqual(len(self.incident_repo.list_incidents_for_cve("CVE-2024-3094")), 1)

    def test_invalid_foreign_key_references_are_rejected(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()
        with self.assertRaises(sqlite3.IntegrityError):
            self.incident_repo.link_indicator(
                incident_id="INC-NONEXISTENT",
                indicator_id=int(indicator.id),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.incident_repo.link_indicator(
                incident_id=incident.id,
                indicator_id=999999,
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.incident_repo.link_cve(
                incident_id=incident.id,
                cve_id="CVE-2099-0000",
            )

    def test_llm_suggestions_cannot_be_auto_approved_in_python_or_sqlite(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()

        # Python layer blocks LLM_SUGGESTED + APPROVED / EVIDENCE_ONLY
        for forbidden in (AssociationApprovalStatus.APPROVED, AssociationApprovalStatus.EVIDENCE_ONLY):
            with self.assertRaises(ValueError):
                self.incident_repo.link_cve(
                    incident_id=incident.id,
                    cve_id="CVE-2024-3094",
                    relation_type="LLM_HYPOTHESIS",
                    origin=AssociationOrigin.LLM_SUGGESTED,
                    approval_status=forbidden,
                )

        # Valid LLM suggestion defaults to PENDING_REVIEW
        llm_link, created = self.incident_repo.link_cve(
            incident_id=incident.id,
            cve_id="CVE-2024-3094",
            relation_type="LLM_HYPOTHESIS",
            origin=AssociationOrigin.LLM_SUGGESTED,
            evidence_summary="Model önerisi: olası CVE ilişkisi",
            evidence_source="lm_studio:qwen/qwen3.5-9b",
        )
        self.assertTrue(created)
        self.assertEqual(llm_link.origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(llm_link.approval_status, AssociationApprovalStatus.PENDING_REVIEW)
        self.assertEqual(llm_link.approved_by, "")
        self.assertFalse(llm_link.is_confirmed_system_impact)

        # Direct SQLite CHECK constraint also blocks LLM_SUGGESTED + APPROVED
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.connection() as conn:
                conn.execute(
                    """INSERT INTO incident_ioc_links (
                        incident_id, indicator_id, relation_type, origin, approval_status,
                        evidence_summary, evidence_source, evidence_sha256, confidence,
                        created_at, updated_at, approved_by, approved_at
                    ) VALUES (?, ?, 'LLM_IOC', 'LLM_SUGGESTED', 'APPROVED', '', 'llm', '', 0.5,
                              '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z', 'llm', '2026-12-24T00:00:00Z')""",
                    (incident.id, int(indicator.id)),
                )

        # Explicit analyst approval preserves initial_origin=LLM_SUGGESTED; LLM_HYPOTHESIS is NOT confirmed impact
        approved = self.incident_repo.review_cve_link(int(llm_link.id), approve=True, analyst="soc_analist")
        self.assertIsNotNone(approved)
        assert approved is not None
        self.assertEqual(approved.origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(approved.initial_origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(approved.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertEqual(approved.approved_by, "soc_analist")
        self.assertFalse(approved.is_confirmed_system_impact)

        # Only explicit impact relation types (AFFECTED_SYSTEM / CONFIRMED_EXPLOIT) approved by analyst are confirmed impact
        impact_link, _ = self.incident_repo.link_cve(
            incident_id=incident.id,
            cve_id="CVE-2024-3094",
            relation_type="AFFECTED_SYSTEM",
            origin=AssociationOrigin.AUTO_DETECTED,
            evidence_summary="Sürüm eşleşmesi doğrulandı",
            evidence_source="inventory_matcher",
        )
        self.assertFalse(impact_link.is_confirmed_system_impact)
        approved_impact = self.incident_repo.review_cve_link(int(impact_link.id), approve=True, analyst="soc_analist")
        assert approved_impact is not None
        self.assertEqual(approved_impact.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertTrue(approved_impact.is_confirmed_system_impact)

    def test_transaction_rollback_leaves_zero_orphan_associations(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()
        with self.assertRaises(RuntimeError):
            with self.db.transaction():
                self.incident_repo.link_indicator(
                    incident_id=incident.id,
                    indicator_id=int(indicator.id),
                    evidence_summary="Rollback testi",
                    evidence_source="test",
                )
                self.incident_repo.link_cve(
                    incident_id=incident.id,
                    cve_id="CVE-2024-3094",
                    evidence_summary="Rollback testi",
                    evidence_source="test",
                )
                raise RuntimeError("Simulated mid-transaction failure")

        self.assertEqual(self.incident_repo.list_indicator_links(incident.id), [])
        self.assertEqual(self.incident_repo.list_cve_links(incident.id), [])

    def test_evidence_summary_redacts_secrets_and_enforces_140_char_limit(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()
        raw_secret_body = (
            "api_key=SYNTH_SECRET_KEY_12345 Bearer SYNTH_BEARER_TOKEN_9999 "
            "parola: SecretPass99! doğrulama kodu: 654321 can.test@example.org "
            "TR33 0006 1005 1978 6457 8413 26 " + ("X" * 300)
        )
        link, _ = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            evidence_summary=raw_secret_body,
            evidence_source="test",
        )
        self.assertLessEqual(len(link.evidence_summary), 140)
        for secret in ("SYNTH_SECRET_KEY_12345", "SYNTH_BEARER_TOKEN_9999", "SecretPass99!", "654321", "can.test@example.org"):
            self.assertNotIn(secret, link.evidence_summary)

    def test_live_analysis_service_records_ioc_links_without_altering_deterministic_score(self) -> None:
        service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
        )
        msg = "Acil! Hesabınız askıya alınacak, hemen https://hesap-dogrula.xyz/giris adresinden şifrenizi girin."
        det_before = service.phishing_engine.prescan(msg)["risk_score"]
        outcome = service.analyze_message(msg, use_llm=False)

        self.assertEqual(outcome.analysis.risk_score, det_before)
        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        links = self.incident_repo.list_indicator_links(outcome.incident_decision.incident.id)
        self.assertGreaterEqual(len(links), 1)
        self.assertTrue(all(lnk.origin == AssociationOrigin.AUTO_DETECTED for lnk in links))
        self.assertTrue(all(lnk.approval_status == AssociationApprovalStatus.EVIDENCE_ONLY for lnk in links))

    def test_incident_manager_review_writes_atomic_audit_and_rolls_back_on_audit_failure(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()
        mgr = IncidentManager(self.incident_repo, self.analysis_repo, self.correlation_engine)

        ioc_link, _ = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            origin=AssociationOrigin.LLM_SUGGESTED,
            evidence_summary="Model IOC önerisi",
            evidence_source="lm_studio",
        )
        cve_link, _ = self.incident_repo.link_cve(
            incident_id=incident.id,
            cve_id="CVE-2024-3094",
            relation_type="LLM_HYPOTHESIS",
            origin=AssociationOrigin.LLM_SUGGESTED,
            evidence_summary="Model CVE önerisi",
            evidence_source="lm_studio",
        )

        # Simulated audit failure MUST roll back the link approval completely
        with patch.object(self.analysis_repo, "log_audit", side_effect=RuntimeError("audit write failed")):
            with self.assertRaises(RuntimeError):
                mgr.review_cve_link(int(cve_link.id), approve=True, actor="soc_analist")

        unchanged = self.incident_repo.list_cve_links(incident.id)[0]
        self.assertEqual(unchanged.origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(unchanged.approval_status, AssociationApprovalStatus.PENDING_REVIEW)

        # Successful review commits both link state AND audit_logs entry atomically
        reviewed_ioc = mgr.review_indicator_link(int(ioc_link.id), approve=True, actor="soc_analist", note="Doğrulandı")
        reviewed_cve = mgr.review_cve_link(int(cve_link.id), approve=False, actor="soc_analist", note="İlgisiz")
        self.assertEqual(reviewed_ioc.initial_origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(reviewed_ioc.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertEqual(reviewed_cve.initial_origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(reviewed_cve.approval_status, AssociationApprovalStatus.REJECTED)

        audits = self.analysis_repo.list_audit_logs(limit=20)
        actions = [a["action"] for a in audits]
        self.assertIn("incident_ioc_link_reviewed", actions)
        self.assertIn("incident_cve_link_reviewed", actions)

    def test_duplicate_evidence_upgrades_llm_suggestion_but_never_overwrites_analyst_decision(self) -> None:
        analysis, incident, indicator, _ = self._seed_incident_ioc_and_cve()

        # 1. Start with LLM_SUGGESTED
        llm_link, created = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            relation_type="IOC_OBSERVED",
            origin=AssociationOrigin.LLM_SUGGESTED,
            evidence_summary="LLM tahmini",
            evidence_source="lm_studio",
            confidence=0.3,
        )
        self.assertTrue(created)
        self.assertEqual(llm_link.initial_origin, AssociationOrigin.LLM_SUGGESTED)

        # 2. Deterministic AUTO_DETECTED arrives -> upgrades origin/status & confidence, preserves initial_origin!
        upgraded, created2 = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            relation_type="IOC_OBSERVED",
            origin=AssociationOrigin.AUTO_DETECTED,
            evidence_summary="Deterministik gözlem doğrulandı",
            evidence_source="ioc_engine",
            evidence_sha256=analysis.content_sha256,
            confidence=0.9,
        )
        self.assertFalse(created2)
        self.assertEqual(upgraded.id, llm_link.id)
        self.assertEqual(upgraded.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(upgraded.initial_origin, AssociationOrigin.LLM_SUGGESTED)
        self.assertEqual(upgraded.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertAlmostEqual(upgraded.confidence, 0.9)

        # 3. Analyst explicitly REJECTS the link -> subsequent AUTO_DETECTED MUST NOT overwrite it!
        rejected = self.incident_repo.review_indicator_link(int(upgraded.id), approve=False, analyst="soc_analist")
        assert rejected is not None
        self.assertEqual(rejected.approval_status, AssociationApprovalStatus.REJECTED)

        after_retry, created3 = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            relation_type="IOC_OBSERVED",
            origin=AssociationOrigin.AUTO_DETECTED,
            evidence_summary="Tekrar gelen gözlem",
            evidence_source="ioc_engine",
            confidence=1.0,
        )
        self.assertFalse(created3)
        self.assertEqual(after_retry.origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(after_retry.approval_status, AssociationApprovalStatus.REJECTED)
        self.assertEqual(after_retry.initial_origin, AssociationOrigin.LLM_SUGGESTED)

    def test_strict_validation_rejects_nan_inf_bad_sha256_bad_relation_and_redacts_source_actor(self) -> None:
        _, incident, indicator, _ = self._seed_incident_ioc_and_cve()

        for bad_conf in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                self.incident_repo.link_indicator(
                    incident_id=incident.id,
                    indicator_id=int(indicator.id),
                    confidence=bad_conf,
                )

        with self.assertRaises(ValueError):
            self.incident_repo.link_indicator(
                incident_id=incident.id,
                indicator_id=int(indicator.id),
                evidence_sha256="not-a-valid-sha256",
            )

        with self.assertRaises(ValueError):
            self.incident_repo.link_cve(
                incident_id=incident.id,
                cve_id="CVE-2024-3094",
                relation_type="BAD RELATION; DROP TABLE",
            )

        link, _ = self.incident_repo.link_indicator(
            incident_id=incident.id,
            indicator_id=int(indicator.id),
            evidence_source="api_key=SYNTH_KEY_8888 user@example.org",
            evidence_summary="parola: SynthPwd99",
        )
        self.assertNotIn("SYNTH_KEY_8888", link.evidence_source)
        self.assertNotIn("user@example.org", link.evidence_source)
        self.assertNotIn("SynthPwd99", link.evidence_summary)

        reviewed = self.incident_repo.review_indicator_link(
            int(link.id),
            approve=True,
            analyst="analist Bearer SYNTH_TOK_7777",
        )
        assert reviewed is not None
        self.assertNotIn("SYNTH_TOK_7777", reviewed.approved_by)

    def test_record_evidence_associations_is_atomic_and_upserts_do_not_cascade_delete_links(self) -> None:
        analysis, incident, indicator, cve = self._seed_incident_ioc_and_cve()

        # Standalone record_evidence_associations rolls back IOC link if CVE linking fails midway
        with patch.object(self.incident_repo, "link_cve", side_effect=RuntimeError("mid-batch failure")):
            with self.assertRaises(RuntimeError):
                self.correlation_engine.record_evidence_associations(
                    incident=incident,
                    persisted_iocs=[indicator],
                    content_sha256=analysis.content_sha256,
                    text_for_cve_mentions="CVE-2024-3094",
                    cve_repo=self.cve_repo,
                )
        self.assertEqual(self.incident_repo.list_indicator_links(incident.id), [])
        self.assertEqual(self.incident_repo.list_cve_links(incident.id), [])

        # Normal run creates both links
        self.correlation_engine.record_evidence_associations(
            incident=incident,
            persisted_iocs=[indicator],
            content_sha256=analysis.content_sha256,
            text_for_cve_mentions="CVE-2024-3094",
            cve_repo=self.cve_repo,
        )
        self.assertEqual(len(self.incident_repo.list_indicator_links(incident.id)), 1)
        self.assertEqual(len(self.incident_repo.list_cve_links(incident.id)), 1)

        # Updating CVE and IOC via repositories MUST NOT trigger ON DELETE CASCADE
        self.cve_repo.upsert(CveRecord(cve_id=cve.cve_id, description="Updated description", cvss_score=10.0))
        self.ioc_repo.record_observation(
            ioc_type=IocType.DOMAIN,
            value_norm="sahte-giris.xyz",
            analysis_id=analysis.id,
            incident_id=incident.id,
            risk_level=RiskLevel.CRITICAL,
        )
        self.assertEqual(len(self.incident_repo.list_indicator_links(incident.id)), 1)
        self.assertEqual(len(self.incident_repo.list_cve_links(incident.id)), 1)


if __name__ == "__main__":
    unittest.main()
