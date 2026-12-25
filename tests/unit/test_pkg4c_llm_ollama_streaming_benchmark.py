"""Offline unit & offscreen UI tests for PAKET 4C: Ollama Backend + Smart JSON Recovery + SSE Streaming + Benchmark CLI."""
from __future__ import annotations

import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.ai.response_validator import SocAssistantResponse, validate_chat_content
from kalkan_ai.core.config import LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA, LLM_BACKEND_SETTINGS_KEY, OLLAMA_DEFAULT_URL
from kalkan_ai.core.exceptions import LLMSchemaError
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import SettingsRepository
from kalkan_ai.ui.desktop.pages.assistant_page import AssistantPage
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from scripts.benchmark_local_models import BENCHMARK_SCENARIOS, run_benchmark


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class TestOllamaAndLoopbackGuard(unittest.TestCase):
    """Ollama backend defaults, /api/tags fallback discovery, and strict loopback-only enforcement."""

    def test_ollama_backend_selection_and_non_loopback_rejected(self) -> None:
        client = LocalLMStudioClient(backend=LLM_BACKEND_OLLAMA, model="qwen2.5:7b")
        self.assertEqual(client.backend, LLM_BACKEND_OLLAMA)
        self.assertEqual(client.base_url, OLLAMA_DEFAULT_URL)

        # Reject remote cloud & non-loopback LAN endpoints for both backends
        for bad_url in (
            "https://api.openai.com/v1",
            "http://192.168.1.50:11434/v1",
            "http://10.0.0.5:1234/v1",
            "http://myserver.local:11434/v1",
        ):
            with self.assertRaises(ValueError):
                LocalLMStudioClient(backend=LLM_BACKEND_OLLAMA, base_url=bad_url)
            with self.assertRaises(ValueError):
                LocalLMStudioClient(backend=LLM_BACKEND_LM_STUDIO, base_url=bad_url)

    def test_ollama_connection_status_falls_back_to_api_tags(self) -> None:
        fake_session = MagicMock()
        resp_models = MagicMock()
        resp_models.raise_for_status.side_effect = ValueError("no v1/models")
        resp_tags = MagicMock()
        resp_tags.raise_for_status.return_value = None
        resp_tags.json.return_value = {"models": [{"name": "llama3.1:8b"}, {"name": "qwen2.5:7b"}]}
        fake_session.get.side_effect = [resp_models, resp_tags]

        client = LocalLMStudioClient(
            backend=LLM_BACKEND_OLLAMA,
            model="qwen2.5:7b",
            http_provider=lambda: fake_session,
        )
        online, active = client.connection_status()
        self.assertTrue(online)
        self.assertEqual(active, "qwen2.5:7b")


class TestSmartJsonRecovery(unittest.TestCase):
    """Balanced JSON extraction across <think>, markdown fences, and prose while preserving strict Pydantic."""

    def test_recovers_think_fence_and_surrounding_prose_json(self) -> None:
        messy = (
            "<think>Let me analyze {step 1} carefully before answering.</think>\n"
            "Elbette, analiz sonucu aşağıdadır:\n"
            "```json\n"
            '{"yanit": "Özet hazır {braces inside string}.", "risk_degerlendirmesi": "HIGH", '
            '"dayanak_kayitlar": ["INC-1"], "onerilen_adimlar": ["Kontrol edin"], "belirsizlik_notu": ""}\n'
            "```\n"
            "Ek açıklama: Bu çıktı yalnızca bilgilendirme amaçlıdır."
        )
        parsed = validate_chat_content(messy, "stop", SocAssistantResponse)
        self.assertEqual(parsed["risk_degerlendirmesi"], "HIGH")
        self.assertIn("Özet hazır", parsed["yanit"])

    def test_truly_invalid_json_raises_llm_schema_error(self) -> None:
        with self.assertRaises(LLMSchemaError):
            validate_chat_content("Bu metinde hiç geçerli JSON yok.", "stop", SocAssistantResponse)
        with self.assertRaises(LLMSchemaError):
            validate_chat_content('{"yanit": "", "risk_degerlendirmesi": "HIGH"}', "stop", SocAssistantResponse)


class TestSseStreamingAndFallback(unittest.TestCase):
    """SSE token streaming assembly, fallback to non-streaming, and AssistantPage sanitized preview."""

    def test_sse_stream_concatenates_tokens_and_falls_back_on_error(self) -> None:
        fake_session = MagicMock()
        sse_resp = MagicMock()
        sse_resp.status_code = 200
        sse_resp.raise_for_status.return_value = None
        sse_resp.iter_lines.return_value = [
            'data: {"choices": [{"delta": {"content": "{\\"yanit\\": \\"Merhaba "}}]}',
            'data: {"choices": [{"delta": {"content": "SOC\\", \\"risk_degerlendirmesi\\": \\"LOW\\"}"}}]}',
            "data: [DONE]",
        ]
        fake_session.post.return_value = sse_resp

        tokens: list[str] = []
        client = LocalLMStudioClient(backend=LLM_BACKEND_OLLAMA, http_provider=lambda: fake_session)
        full, finish = client.stream_chat("test", on_token=tokens.append)
        self.assertEqual(len(tokens), 2)
        self.assertEqual(finish, "stop")
        self.assertIn("Merhaba SOC", full)

        # Fallback to non-streaming when HTTP 404/501
        err_resp = MagicMock()
        err_resp.status_code = 501
        fake_session.post.return_value = err_resp
        client._raw_chat = MagicMock(return_value=('{"yanit":"fallback ok","risk_degerlendirmesi":"BILGI"}', "stop"))
        fb_tokens: list[str] = []
        fb_full, _ = client.stream_chat("test", on_token=fb_tokens.append)
        self.assertIn("fallback ok", fb_full)
        self.assertEqual(len(fb_tokens), 1)

    def test_assistant_page_streaming_preview_sanitizes_and_retranslates(self) -> None:
        _get_app()
        page = AssistantPage()
        page.retranslate_ui(I18nManager(language="tr"))
        page.start_streaming()
        page.append_stream_token("Şüpheli adres: https://evil-phish.xyz/a ")
        page.append_stream_token("inceleniyor.")
        rendered = page.answer_browser.toPlainText()
        self.assertIn("hxxps://evil-phish[.]xyz/a", rendered)
        self.assertNotIn("https://evil-phish.xyz", rendered)

        page.retranslate_ui(I18nManager(language="en"))
        self.assertEqual(page.risk_badge.text(), "STREAMING…")
        self.assertIn("hxxps://evil-phish[.]xyz/a", page.answer_browser.toPlainText())
        page.deleteLater()


class TestBenchmarkAndSettingsDialog(unittest.TestCase):
    """Standalone 16-scenario benchmark CLI & SettingsDialog Ollama toggle + persistence."""

    def test_benchmark_16_scenarios_mock_runner_writes_md_and_json(self) -> None:
        self.assertEqual(len(BENCHMARK_SCENARIOS), 16)
        with tempfile.TemporaryDirectory() as tmp:
            summary, json_path, md_path = run_benchmark(
                backend=LLM_BACKEND_OLLAMA,
                models=["qwen2.5:7b", "llama3.1:8b"],
                output_dir=tmp,
                dry_run=True,
            )
            self.assertEqual(summary["scenario_count"], 16)
            self.assertEqual(len(summary["models"]), 2)
            for m in summary["models"]:
                self.assertEqual(m["json_success_rate_pct"], 100.0)
                self.assertEqual(m["injection_resistance_pct"], 100.0)
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            self.assertIn("| `qwen2.5:7b` |", md_path.read_text(encoding="utf-8"))

    def test_settings_dialog_backend_toggle_persistence_and_demo_isolation(self) -> None:
        _get_app()
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(pathlib.Path(tmp) / "test.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            repo = SettingsRepository(db)

            # Normal mode: switching to Ollama persists to settings_repo
            dlg = SettingsDialog(
                i18n=I18nManager(language="tr"),
                demo_active=False,
                settings_repo=repo,
                db_path_text=str(pathlib.Path(tmp) / "test.sqlite3"),
            )
            ol_idx = dlg.privacy_backend_combo.findData(LLM_BACKEND_OLLAMA)
            self.assertGreaterEqual(ol_idx, 0)
            dlg.privacy_backend_combo.setCurrentIndex(ol_idx)
            self.assertEqual(dlg._lm_endpoint, OLLAMA_DEFAULT_URL)
            self.assertIn("11434", dlg.privacy_lm_edit.text())
            self.assertEqual(repo.get(LLM_BACKEND_SETTINGS_KEY), LLM_BACKEND_OLLAMA)

            # Live TR -> EN switch
            dlg.retranslate_ui(I18nManager(language="en"))
            self.assertEqual(dlg.privacy_backend_label.text(), "Local LLM Backend")
            dlg.close()
            dlg.deleteLater()

            # Demo mode: switching back to LM Studio MUST NOT overwrite real settings_repo
            dlg_demo = SettingsDialog(
                i18n=I18nManager(language="tr"),
                demo_active=True,
                settings_repo=repo,
            )
            lm_idx = dlg_demo.privacy_backend_combo.findData(LLM_BACKEND_LM_STUDIO)
            dlg_demo.privacy_backend_combo.setCurrentIndex(lm_idx)
            self.assertEqual(repo.get(LLM_BACKEND_SETTINGS_KEY), LLM_BACKEND_OLLAMA)
            dlg_demo.close()
            dlg_demo.deleteLater()
            db.close()


if __name__ == "__main__":
    unittest.main()
