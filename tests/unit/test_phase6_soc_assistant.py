"""PHASE 6 unit tests: SocAssistantResponse schema, SocReadOnlyToolbox, dedup cache, length bounds."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from kalkan_ai.ai import (
    SocAssistant,
    SocAssistantResponse,
    SocReadOnlyToolbox,
    validate_chat_content,
)
from kalkan_ai.ai.soc_assistant import MAX_CONTEXT_CHARS, MAX_QUESTION_CHARS
from kalkan_ai.core.schemas import CveRecord, IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    IocRepository,
)


class Phase6SocAssistantUnitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase6_unit.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.toolbox = SocReadOnlyToolbox(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_soc_assistant_response_schema_validation_and_aliases(self):
        valid = validate_chat_content(
            '{"yanit":"Açık kritik olay mevcut.","risk_degerlendirmesi":"Kritik","dayanak_kayitlar":["INC-20261223-AAA111"],"onerilen_adimlar":["Doğrulayın"],"belirsizlik_notu":""}',
            "stop",
            SocAssistantResponse,
        )
        self.assertEqual(valid["risk_degerlendirmesi"], "CRITICAL")
        self.assertEqual(valid["dayanak_kayitlar"], ["INC-20261223-AAA111"])

        with self.assertRaises(ValueError):
            validate_chat_content('{"yanit":"   ","risk_degerlendirmesi":"SAFE"}', "stop", SocAssistantResponse)
        with self.assertRaises(ValueError):
            validate_chat_content('{"yanit":"Test","risk_degerlendirmesi":"UNKNOWN_TIER"}', "stop", SocAssistantResponse)

    def test_minimal_readonly_tool_selection_and_pii_masking(self):
        anl = self.analysis_repo.create(
            source_type="manual",
            source_label="SMS",
            raw_text_for_hash="IBAN TR330006100519786457841326 TCKN 12345678901 https://hgs-borc.xyz/pay",
            risk_score=85,
        )
        inc = self.incident_repo.create(source="SMS", risk_score=85, summary=anl.redacted_preview, analysis_id=anl.id)
        self.ioc_repo.record_observation(
            ioc_type=IocType.DOMAIN, value_norm="hgs-borc.xyz", analysis_id=anl.id, incident_id=inc.id, risk_level=RiskLevel.CRITICAL
        )
        self.cve_repo.upsert(
            CveRecord(cve_id="CVE-2026-5555", cvss_score=9.8, cvss_severity="CRITICAL", kev_listed=True, description="RCE")
        )

        mock_llm = Mock()
        mock_llm.chat_json.return_value = {
            "yanit": f"{inc.id} numaralı kritik olay tespit edildi.",
            "risk_degerlendirmesi": "CRITICAL",
            "dayanak_kayitlar": [inc.id],
            "onerilen_adimlar": ["Bağlantıyı açmayın ve resmi kanaldan doğrulayın."],
            "belirsizlik_notu": "",
        }
        assistant = SocAssistant(toolbox=self.toolbox, llm_client=mock_llm)
        ans = assistant.ask(f"{inc.id} olayının durumu nedir?")

        self.assertIn("get_soc_overview", ans.tools_used)
        self.assertIn("get_incident_detail", ans.tools_used)
        # Should NOT needlessly call CVE search for an incident-only question
        self.assertNotIn("search_cached_cves", ans.tools_used)
        self.assertEqual(ans.risk_degerlendirmesi, "CRITICAL")
        self.assertEqual(ans.dayanak_kayitlar, (inc.id,))
        # Verify raw IBAN/TCKN never entered the LLM prompt
        sent_prompt = mock_llm.chat_json.call_args.args[0]
        self.assertNotIn("TR330006100519786457841326", sent_prompt)
        self.assertNotIn("12345678901", sent_prompt)

    def test_repeat_question_uses_cache_and_invalidates_when_db_changes_or_ttl_expires(self):
        t = {"now": 1000.0}
        mock_llm = Mock()
        mock_llm.chat_json.return_value = {
            "yanit": "Şu an açık olay bulunmuyor.",
            "risk_degerlendirmesi": "BILGI",
            "dayanak_kayitlar": [],
            "onerilen_adimlar": ["İzlemeye devam edin."],
            "belirsizlik_notu": "",
        }
        assistant = SocAssistant(
            toolbox=self.toolbox,
            llm_client=mock_llm,
            cache_ttl_seconds=60.0,
            clock_fn=lambda: t["now"],
        )

        a1 = assistant.ask("Açık olay özeti nedir?")
        self.assertFalse(a1.from_cache)
        self.assertEqual(mock_llm.chat_json.call_count, 1)

        # Identical question within TTL -> cache hit, ZERO redundant LLM call!
        a2 = assistant.ask("  açık   olay özeti nedir? ")
        self.assertTrue(a2.from_cache)
        self.assertEqual(mock_llm.chat_json.call_count, 1)

        # DB state changes (new incident added) -> context hash changes -> fresh LLM call!
        self.incident_repo.create(source="SMS", risk_score=80, summary="Yeni kritik olay")
        a3 = assistant.ask("Açık olay özeti nedir?")
        self.assertFalse(a3.from_cache)
        self.assertEqual(mock_llm.chat_json.call_count, 2)

        # Advance clock beyond TTL -> cache expires -> fresh LLM call!
        t["now"] = 1200.0
        a4 = assistant.ask("Açık olay özeti nedir?")
        self.assertFalse(a4.from_cache)
        self.assertEqual(mock_llm.chat_json.call_count, 3)

    def test_very_long_question_and_large_context_are_strictly_bounded(self):
        for i in range(15):
            self.incident_repo.create(source=f"Source-{i}", risk_score=70, summary=f"Uzun özet {i} " * 10)
        mock_llm = Mock()
        mock_llm.chat_json.return_value = {
            "yanit": "Özet oluşturuldu.",
            "risk_degerlendirmesi": "HIGH",
            "dayanak_kayitlar": [],
            "onerilen_adimlar": ["Kontrol edin."],
            "belirsizlik_notu": "",
        }
        assistant = SocAssistant(toolbox=self.toolbox, llm_client=mock_llm)
        giant_question = "Açık olaylar ve analizler nelerdir? " + ("detay " * 1500)
        self.assertGreater(len(giant_question), MAX_QUESTION_CHARS)

        ans = assistant.ask(giant_question)
        self.assertIn("kırpıldı", ans.belirsizlik_notu)
        sent_prompt = mock_llm.chat_json.call_args.args[0]
        self.assertLessEqual(len(sent_prompt), MAX_QUESTION_CHARS + MAX_CONTEXT_CHARS + 1500)


if __name__ == "__main__":
    unittest.main()
