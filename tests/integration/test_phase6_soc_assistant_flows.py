"""PHASE 6 integration tests: offline fallback, timeout, broken JSON 1x repair, and zero DB mutation."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import requests

from kalkan_ai.ai import LocalLMStudioClient, SocAssistant, SocReadOnlyToolbox
from kalkan_ai.core.exceptions import LocalLLMOfflineError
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


class Phase6SocAssistantIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "phase6_int.sqlite3"
        self.db = DatabaseManager(self.db_path)
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.toolbox = SocReadOnlyToolbox(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
        )
        # Seed a real incident through AnalysisService (deterministic path)
        self.analysis_service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        self.seed_outcome = self.analysis_service.analyze_message(
            "HGS borcunuz var. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme",
            source_label="SMS",
            use_llm=False,
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _snapshot_all_table_counts(self) -> dict[str, int]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            tables = (
                "analyses", "incidents", "indicators", "indicator_observations",
                "cve_records", "email_scans", "allowlist", "audit_logs", "settings",
            )
            return {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in tables}
        finally:
            conn.close()

    def test_lm_studio_offline_and_timeout_preserve_db_and_keep_deterministic_analysis_working(self):
        counts_before = self._snapshot_all_table_counts()

        mock_http = Mock()
        mock_http.post.side_effect = requests.ConnectionError("LM Studio closed")
        client = LocalLMStudioClient(base_url="http://127.0.0.1:1234/v1", http_provider=lambda: mock_http)
        assistant = SocAssistant(toolbox=self.toolbox, llm_client=client)

        # 1. Offline graceful deterministic summary
        ans_offline = assistant.ask("Açık olaylar nedir?", allow_offline_summary=True)
        self.assertFalse(ans_offline.llm_used)
        self.assertTrue(ans_offline.llm_offline)
        self.assertEqual(ans_offline.risk_degerlendirmesi, "CRITICAL")
        self.assertIn("Toplam analiz: 1", ans_offline.yanit)

        # 2. Strict mode raises LocalLLMOfflineError cleanly
        with self.assertRaises(LocalLLMOfflineError):
            assistant.ask("Açık olaylar nedir?", allow_offline_summary=False)

        # 3. Timeout handled cleanly and NEVER cached
        mock_http.post.side_effect = requests.Timeout("Model timed out")
        ans_timeout = assistant.ask("Açık olaylar nedir?", allow_offline_summary=True)
        self.assertTrue(ans_timeout.llm_offline)
        self.assertIn("saniye", ans_timeout.offline_reason)

        # DB counts are 100% untouched by all LLM errors
        self.assertEqual(self._snapshot_all_table_counts(), counts_before)

        # Deterministic analysis pipeline continues operating normally while LM Studio is offline!
        new_outcome = self.analysis_service.analyze_message(
            "UYAP dosya kapatma masrafı: https://uyap-odeme.top/pay",
            source_label="SMS-Offline",
            use_llm=False,
        )
        self.assertEqual(new_outcome.result["durum"], "TEHLIKELI")

    def test_broken_json_triggers_at_most_one_format_repair_and_never_mutates_db(self):
        counts_before = self._snapshot_all_table_counts()
        inc_id = self.seed_outcome.incident_decision.incident.id

        broken_resp = Mock(status_code=200)
        broken_resp.raise_for_status.return_value = None
        broken_resp.json.return_value = {"output": [{"type": "message", "content": "{not valid json"}], "stats": {}}

        valid_payload = {
            "yanit": f"{inc_id} kritik riskli HGS oltalama olayıdır.",
            "risk_degerlendirmesi": "CRITICAL",
            "dayanak_kayitlar": [inc_id],
            "onerilen_adimlar": ["Bağlantıya tıklamayın."],
            "belirsizlik_notu": "",
        }
        repaired_resp = Mock(status_code=200)
        repaired_resp.raise_for_status.return_value = None
        repaired_resp.json.return_value = {
            "output": [{"type": "message", "content": json.dumps(valid_payload, ensure_ascii=False)}],
            "stats": {},
        }

        mock_http = Mock()
        mock_http.post.side_effect = [broken_resp, repaired_resp]
        client = LocalLMStudioClient(base_url="http://127.0.0.1:1234/v1", http_provider=lambda: mock_http)
        assistant = SocAssistant(toolbox=self.toolbox, llm_client=client)

        ans = assistant.ask(f"{inc_id} olayını özetle")
        self.assertEqual(mock_http.post.call_count, 2)
        self.assertTrue(ans.llm_used)
        self.assertEqual(ans.risk_degerlendirmesi, "CRITICAL")
        self.assertEqual(self._snapshot_all_table_counts(), counts_before)

        # If repair ALSO returns broken/missing fields -> stop after 2 calls (NO 3rd retry)
        missing_field_resp = Mock(status_code=200)
        missing_field_resp.raise_for_status.return_value = None
        missing_field_resp.json.return_value = {"output": [{"type": "message", "content": '{"risk_degerlendirmesi":"HIGH"}'}], "stats": {}}

        mock_http2 = Mock()
        mock_http2.post.side_effect = [broken_resp, missing_field_resp, repaired_resp]
        client2 = LocalLMStudioClient(base_url="http://127.0.0.1:1234/v1", http_provider=lambda: mock_http2)
        assistant2 = SocAssistant(toolbox=self.toolbox, llm_client=client2)
        with self.assertRaises(ValueError):
            assistant2.ask(f"{inc_id} olayını özetle", allow_offline_summary=False)
        self.assertEqual(mock_http2.post.call_count, 2)
        self.assertEqual(self._snapshot_all_table_counts(), counts_before)


if __name__ == "__main__":
    unittest.main()
