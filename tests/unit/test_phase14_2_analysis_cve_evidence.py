"""PHASE 14.2 unit & integration tests for AnalysisService local CVE mention evidence linking."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.core.schemas import (
    AssociationApprovalStatus,
    AssociationOrigin,
    CveRecord,
)
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.services import AnalysisService


class TestPhase142AnalysisServiceCveEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_p14_2_")
        self.db_path = Path(self._tmp.name) / "soc_logs.sqlite3"
        self.db = DatabaseManager(self.db_path)
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.email_repo = EmailRepository(self.db)

        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2024-3094",
                published="2024-03-29T17:15:00Z",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
                cvss_version="3.1",
                description="XZ Utils backdoor test record",
            )
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_service(self, *, with_cve_repo: bool = True) -> AnalysisService:
        kwargs = dict(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        if with_cve_repo:
            kwargs["cve_repo"] = self.cve_repo
        return AnalysisService(**kwargs)

    def test_ioc_and_local_cve_both_linked_without_altering_deterministic_score(self) -> None:
        service = self._build_service(with_cve_repo=True)
        msg = (
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için hemen "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin."
        )
        det_before = service.phishing_engine.prescan(msg)["risk_score"]

        outcome = service.analyze_message(msg, use_llm=False)

        self.assertEqual(outcome.analysis.risk_score, det_before)
        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        incident_id = outcome.incident_decision.incident.id

        ioc_links = self.incident_repo.list_indicator_links(incident_id)
        cve_links = self.incident_repo.list_cve_links(incident_id)
        self.assertGreaterEqual(len(ioc_links), 1)
        self.assertEqual(len(cve_links), 1)

        link = cve_links[0]
        self.assertEqual(link.cve_id, "CVE-2024-3094")
        self.assertEqual(link.relation_type, "CVE_TEXT_MENTION")
        self.assertEqual(link.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertFalse(link.is_confirmed_system_impact)
        self.assertEqual(link.evidence_sha256, outcome.analysis.content_sha256)

    def test_cve_linked_even_when_zero_iocs_extracted(self) -> None:
        service = self._build_service(with_cve_repo=True)
        # No URL, domain, IP, or SHA-256 hash — only phishing/urgency/credential cues + local CVE mention
        msg = (
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!"
        )
        det_before = service.phishing_engine.prescan(msg)["risk_score"]

        outcome = service.analyze_message(msg, use_llm=False)

        self.assertEqual(outcome.analysis.risk_score, det_before)
        self.assertIsNotNone(outcome.ioc_report)
        assert outcome.ioc_report is not None
        self.assertEqual(len(outcome.ioc_report.persisted), 0)
        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        incident_id = outcome.incident_decision.incident.id

        self.assertEqual(self.incident_repo.list_indicator_links(incident_id), [])
        cve_links = self.incident_repo.list_cve_links(incident_id)
        self.assertEqual(len(cve_links), 1)

        link = cve_links[0]
        self.assertEqual(link.cve_id, "CVE-2024-3094")
        self.assertEqual(link.relation_type, "CVE_TEXT_MENTION")
        self.assertEqual(link.origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(link.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertFalse(link.is_confirmed_system_impact)

    def test_unlisted_local_cve_does_not_create_link(self) -> None:
        service = self._build_service(with_cve_repo=True)
        msg = (
            "ACİL GÜVENLİK UYARISI: Hesabınız askıya alınmadan önce CVE-2099-9999 "
            "için şifrenizi ve doğrulama kodunuzu hemen paylaşın!"
        )

        outcome = service.analyze_message(msg, use_llm=False)

        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        self.assertEqual(self.incident_repo.list_cve_links(outcome.incident_decision.incident.id), [])

    def test_repeat_analysis_and_multiple_mentions_do_not_create_duplicates_or_overwrite_analyst_review(self) -> None:
        service = self._build_service(with_cve_repo=True)
        msg = (
            "ACİL GÜVENLİK UYARISI: cve-2024-3094 ve CVE-2024-3094 nedeniyle "
            "hesabınız bloke edilmeden önce şifrenizi ve doğrulama kodunuzu hemen paylaşın!"
        )

        first = service.analyze_message(msg, use_llm=False)
        self.assertIsNotNone(first.incident_decision)
        assert first.incident_decision is not None
        incident_id = first.incident_decision.incident.id

        links_after_first = self.incident_repo.list_cve_links(incident_id)
        self.assertEqual(len(links_after_first), 1)
        first_link_id = links_after_first[0].id
        assert first_link_id is not None

        # Re-analyze identical message -> deduplicated onto same incident, zero duplicate CVE link rows
        second = service.analyze_message(msg, use_llm=False)
        self.assertIsNotNone(second.incident_decision)
        assert second.incident_decision is not None
        self.assertTrue(second.incident_decision.deduplicated)
        self.assertEqual(second.incident_decision.incident.id, incident_id)

        links_after_second = self.incident_repo.list_cve_links(incident_id)
        self.assertEqual(len(links_after_second), 1)
        self.assertEqual(links_after_second[0].id, first_link_id)

        # Analyst rejects the link -> subsequent repeat analysis MUST preserve analyst decision & initial_origin
        reviewed = service.incident_manager.review_cve_link(
            int(first_link_id),
            approve=False,
            actor="soc_analist",
            note="İlgisiz metin referansı",
        )
        self.assertEqual(reviewed.origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(reviewed.initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(reviewed.approval_status, AssociationApprovalStatus.REJECTED)

        service.analyze_message(msg, use_llm=False)
        links_after_third = self.incident_repo.list_cve_links(incident_id)
        self.assertEqual(len(links_after_third), 1)
        self.assertEqual(links_after_third[0].origin, AssociationOrigin.ANALYST_APPROVED)
        self.assertEqual(links_after_third[0].initial_origin, AssociationOrigin.AUTO_DETECTED)
        self.assertEqual(links_after_third[0].approval_status, AssociationApprovalStatus.REJECTED)
        self.assertFalse(links_after_third[0].is_confirmed_system_impact)

    def test_cve_text_mention_is_never_confirmed_system_impact_even_if_approved(self) -> None:
        service = self._build_service(with_cve_repo=True)
        msg = (
            "ACİL GÜVENLİK UYARISI: Hesabınız bloke edilmeden önce CVE-2024-3094 "
            "doğrulaması için şifrenizi ve tek kullanımlık doğrulama kodunuzu hemen paylaşın!"
        )
        outcome = service.analyze_message(msg, use_llm=False)
        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        links = self.incident_repo.list_cve_links(outcome.incident_decision.incident.id)
        self.assertEqual(len(links), 1)
        self.assertFalse(links[0].is_confirmed_system_impact)

        # Even if an analyst approves a CVE_TEXT_MENTION link, relation_type is still NOT an impact relation
        approved = service.incident_manager.review_cve_link(
            int(links[0].id),
            approve=True,
            actor="soc_analist",
        )
        self.assertEqual(approved.relation_type, "CVE_TEXT_MENTION")
        self.assertEqual(approved.approval_status, AssociationApprovalStatus.APPROVED)
        self.assertFalse(approved.is_confirmed_system_impact)

    def test_backward_compatible_constructor_without_cve_repo_still_works(self) -> None:
        # Legacy constructor call omitting cve_repo entirely
        service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
        )
        msg = (
            "ACİL GÜVENLİK UYARISI: CVE-2024-3094 nedeniyle hesabınız askıya alınacak, "
            "hemen şifrenizi ve doğrulama kodunuzu paylaşın!"
        )
        outcome = service.analyze_message(msg, use_llm=False)

        self.assertIsNotNone(outcome.incident_decision)
        assert outcome.incident_decision is not None
        self.assertEqual(self.incident_repo.list_cve_links(outcome.incident_decision.incident.id), [])

    def test_uow_rolls_back_all_writes_if_cve_linking_fails(self) -> None:
        service = self._build_service(with_cve_repo=True)
        msg = (
            "Acil! CVE-2024-3094 yaması için https://hesap-dogrula.xyz/giris "
            "adresinden şifrenizi girin."
        )
        with patch.object(self.incident_repo, "link_cve", side_effect=RuntimeError("simulated cve link failure")):
            with self.assertRaises(RuntimeError):
                service.analyze_message(msg, use_llm=False)

        self.assertEqual(self.analysis_repo.list_recent(limit=10), [])
        self.assertEqual(self.incident_repo.list_incidents(limit=10), [])
        self.assertEqual(self.ioc_repo.find_recurring(min_seen=1, limit=10), [])


if __name__ == "__main__":
    unittest.main()
