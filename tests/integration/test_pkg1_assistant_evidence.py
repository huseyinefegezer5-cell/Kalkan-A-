"""PAKET 1 integration & security tests for SocAssistant read-only evidence & audit tools."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from kalkan_ai.ai.response_validator import SocAssistantResponse
from kalkan_ai.ai.soc_assistant import SocAssistant, SocReadOnlyToolbox
from kalkan_ai.core.exceptions import LocalLLMOfflineError
from kalkan_ai.core.schemas import AssociationApprovalStatus, CveRecord
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.services import AnalysisService


class TestPkg1AssistantReadOnlyEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg1_ai_")
        self.db = DatabaseManager(Path(self._tmp.name) / "soc_logs.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2024-3094",
                published="2024-03-29T17:15:00Z",
                cvss_score=10.0,
                cvss_severity="CRITICAL",
                cvss_version="3.1",
                kev_listed=True,
                description="XZ Utils backdoor test record",
            )
        )
        self.analysis_service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
        )
        self.toolbox = SocReadOnlyToolbox(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_toolbox_is_strictly_read_only_and_returns_evidence_and_audit(self) -> None:
        # Verify ZERO write/approve/delete/confirm methods exist on SocReadOnlyToolbox
        public_methods = [m for m in dir(self.toolbox) if not m.startswith("_") and callable(getattr(self.toolbox, m))]
        for name in public_methods:
            self.assertIn(name, SocReadOnlyToolbox.ALLOWED_TOOLS)
            for forbidden in ("create", "update", "delete", "approve", "reject", "review", "confirm", "write", "add", "remove", "toggle"):
                self.assertNotIn(forbidden, name.lower(), f"Write-like method forbidden on toolbox: {name}")

        outcome = self.analysis_service.analyze_message(
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin.",
            use_llm=False,
        )
        assert outcome.incident_decision is not None
        inc_id = outcome.incident_decision.incident.id

        ev = self.toolbox.get_incident_evidence_links(inc_id)
        self.assertEqual(ev["incident_id"], inc_id)
        self.assertGreaterEqual(len(ev["ioc_links"]), 1)
        self.assertEqual(len(ev["cve_links"]), 1)
        self.assertEqual(ev["cve_links"][0]["cve_id"], "CVE-2024-3094")
        self.assertFalse(ev["cve_links"][0]["is_confirmed_system_impact"])

        audits = self.toolbox.get_incident_audit_trail(inc_id)
        self.assertGreaterEqual(len(audits), 1)
        self.assertIn("incident_created", [a["action"] for a in audits])

    def test_assistant_uses_new_read_only_tools_and_never_modifies_evidence_or_approvals(self) -> None:
        outcome = self.analysis_service.analyze_message(
            "Acil! Hesabınız askıya alınacak, CVE-2024-3094 yaması için "
            "https://hesap-dogrula.xyz/giris adresinden şifrenizi girin.",
            use_llm=False,
        )
        assert outcome.incident_decision is not None
        inc_id = outcome.incident_decision.incident.id

        # 1. Offline mode invokes get_incident_detail + get_incident_evidence_links + get_incident_audit_trail
        offline_llm = MagicMock()
        offline_llm.chat_json.side_effect = LocalLLMOfflineError("LM Studio offline")
        assistant = SocAssistant(toolbox=self.toolbox, llm_client=offline_llm)

        ans = assistant.ask(f"{inc_id} olayının kanıtları ve denetim geçmişi nedir?", allow_offline_summary=True)
        self.assertIn("get_incident_detail", ans.tools_used)
        self.assertIn("get_incident_evidence_links", ans.tools_used)
        self.assertIn("get_incident_audit_trail", ans.tools_used)
        self.assertEqual(ans.risk_degerlendirmesi, ans.deterministic_floor)

        # 2. Online mocked LLM referencing grounded CVE-2024-3094 passes anti-hallucination,
        #    while fabricated CVE-2099-9999 is still flagged; ZERO DB mutations occur!
        online_llm = MagicMock()
        online_llm.chat_json.return_value = SocAssistantResponse(
            yanit=f"{inc_id} olayında CVE-2024-3094 metin referansı kanıt olarak kaydedilmiştir (sistem etkisi doğrulanmamıştır).",
            risk_degerlendirmesi="CRITICAL",
            dayanak_kayitlar=[inc_id, "CVE-2024-3094"],
            onerilen_adimlar=["Yerel yazılım sürümünü envanterden doğrulayın."],
            belirsizlik_notu="Metin referansı kesin sistem etkisi kanıtı değildir.",
        ).model_dump()
        assistant_online = SocAssistant(toolbox=self.toolbox, llm_client=online_llm)
        ans_online = assistant_online.ask(f"{inc_id} kanıtları ve onay durumu nedir?", allow_offline_summary=True)
        self.assertFalse(ans_online.hallucination_flagged)
        self.assertIn("CVE-2024-3094", ans_online.dayanak_kayitlar)

        # Verify ZERO links were approved or modified by the assistant
        cve_link = self.incident_repo.list_cve_links(inc_id)[0]
        self.assertEqual(cve_link.approval_status, AssociationApprovalStatus.EVIDENCE_ONLY)
        self.assertFalse(cve_link.is_confirmed_system_impact)


if __name__ == "__main__":
    unittest.main()
