"""End-to-end offscreen tests verifying all 10 Kalkan AI v1.4.0 audit wiring & UI fixes."""
from __future__ import annotations

import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

import kalkan_ai
from kalkan_ai.core.config import (
    AppConfig,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
    LLM_BACKEND_SETTINGS_KEY,
    OLLAMA_DEFAULT_URL,
)
from kalkan_ai.endpoint.network_process_hunter import NetworkProcessHunter
from kalkan_ai.endpoint.system_inventory import CollectionStatus, CommandResult
from kalkan_ai.engines.file_static_analyzer import FileStaticAnalyzer
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine
from kalkan_ai.ui.desktop.main_window import APP_VERSION, KalkanWindow
from kalkan_ai.ui.desktop.theme.stylesheet import build_stylesheet
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS
from scripts.benchmark_local_models import run_benchmark


def _get_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    app.setStyleSheet(build_stylesheet(LIGHT_TOKENS))
    return app


class TestV140AuditWiring(unittest.TestCase):
    """Verify all 10 runtime wiring, UI layout, isolation, and security fixes for v1.4.0."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_app()

    def test_1_and_7_ollama_backend_live_wiring_persistence_and_topbar_sidebar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            win.refresh_status = MagicMock()

            dlg = win.open_settings_dialog()
            self.app.processEvents()
            ol_idx = dlg.privacy_backend_combo.findData(LLM_BACKEND_OLLAMA)
            self.assertGreaterEqual(ol_idx, 0)
            dlg.privacy_backend_combo.setCurrentIndex(ol_idx)
            self.app.processEvents()

            # Live llm_client, settings_repo, model_status, TopBar & Sidebar updated immediately
            self.assertEqual(win.llm_client.backend, LLM_BACKEND_OLLAMA)
            self.assertEqual(win.llm_client.base_url, OLLAMA_DEFAULT_URL)
            self.assertEqual(win.settings_repo.get(LLM_BACKEND_SETTINGS_KEY), LLM_BACKEND_OLLAMA)
            self.assertEqual(win.model_status.current.backend_label, "Ollama")
            self.assertIn("Ollama", win.topbar.model_pill.toolTip())
            self.assertIn("11434", win.sidebar.status_sub.text())
            win.refresh_status.assert_called()
            dlg.close()
            win.close()
            self.app.processEvents()

            # Restarting KalkanWindow reloads persisted Ollama backend automatically
            win2 = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            self.assertEqual(win2.llm_client.backend, LLM_BACKEND_OLLAMA)
            self.assertEqual(win2.llm_client.base_url, OLLAMA_DEFAULT_URL)
            self.assertEqual(win2.model_status.current.backend_label, "Ollama")
            win2.close()

    def test_2_soc_assistant_streaming_wired_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)

            def fake_chat_json(prompt, schema, **kwargs):
                on_tok = kwargs.get("on_token")
                if on_tok is not None:
                    on_tok("Canlı akış: https://evil-stream.xyz/a ")
                    on_tok("tamamlandı.")
                return {
                    "yanit": "Doğrulandı.",
                    "risk_degerlendirmesi": "LOW",
                    "dayanak_kayitlar": [],
                    "onerilen_adimlar": ["Kontrol edin"],
                    "belirsizlik_notu": "",
                }

            win.llm_client.chat_json = fake_chat_json
            win.busy_registry.set_busy("assistant", True)
            win.assistant_page.start_streaming()
            ans = win.soc_assistant.ask(
                "Açık olayların özeti nedir?",
                allow_offline_summary=True,
                on_token=win._assistant_stream_token.emit,
            )
            self.app.processEvents()
            self.assertTrue(ans.llm_used)
            # Streaming preview was sanitized and defanged live in AssistantPage
            self.assertIn("hxxps://evil-stream[.]xyz/a", win.assistant_page.answer_browser.toPlainText())
            win.busy_registry.set_busy("assistant", False)
            win.close()
            self.app.processEvents()

    def test_3_and_4_timeline_live_correlation_and_1280x720_no_clipping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            win.resize(1280, 720)
            win.show()
            self.app.processEvents()

            inc1 = win.incident_repo.create(
                source="E-posta Tarama",
                risk_score=85,
                summary="Alert touching 185.199.110.42",
            )
            win.incident_repo.create(
                source="Mesaj Analizi",
                risk_score=90,
                summary="Second incident on 185.199.110.42",
            )
            win.analysis_repo.create(
                source_type="email",
                source_label="E-posta Tarama",
                raw_text_for_hash="Phish from http://185.199.110.42/pay",
                risk_score=88,
                findings={"ioc": "185.199.110.42"},
            )

            win.navigate_to("alerts")
            win._load_incident_evidence_and_audit(inc1.id)
            ap = win.alerts_page
            self.assertEqual(ap.detail_tabs.count(), 6)
            ap.detail_tabs.setCurrentIndex(5)
            ap.set_graph_timeline_mode(1)
            self.app.processEvents()

            # Full cross-module correlation populated (3+ entries)
            self.assertGreaterEqual(ap.timeline_table.rowCount(), 3)
            # Full-height view (no 10px vertical splitter crushing!)
            self.assertGreaterEqual(ap.timeline_table.height(), 60)

            ap.set_graph_timeline_mode(0)
            self.app.processEvents()
            self.assertGreaterEqual(ap.graph_view.height(), 80)

            # Switch TR -> EN preserves mode & timeline rows
            ap.set_graph_timeline_mode(1)
            win.i18n_controller.set_language("en")
            self.app.processEvents()
            self.assertEqual(ap.graph_timeline_stack.currentIndex(), 1)
            self.assertGreaterEqual(ap.timeline_table.rowCount(), 3)
            self.assertIn("Timeline", ap.timeline_mode_btn.text())
            win.close()
            self.app.processEvents()

    def test_5_and_6_demo_rule_isolation_and_settings_dialog_width_and_en_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            dlg = win.open_settings_dialog()
            dlg.select_category(1)
            self.app.processEvents()

            # Compact button row fits comfortably (< 480px total)
            total_btn_w = (
                dlg.rules_toggle_button.width()
                + dlg.rules_import_button.width()
                + dlg.rules_export_button.width()
            )
            self.assertLess(total_btn_w, 480)

            # EN retranslation updates default rules_status_label cleanly
            win.i18n_controller.set_language("en")
            self.app.processEvents()
            self.assertIn("Sigma-Lite rule engine", dlg.rules_status_label.text())

            # Demo Mode shares in-memory rule engine between SettingsDialog and EndpointSocController
            self.assertTrue(win.demo_controller.enter_demo())
            self.app.processEvents()
            demo_engine = win.endpoint_soc.get_rule_engine()
            self.assertTrue(demo_engine.demo_mode)
            self.assertIs(dlg.rule_engine, demo_engine)
            self.assertFalse((pathlib.Path(tmp) / "custom_rules.json").exists())
            win.demo_controller.exit_demo()
            dlg.close()
            win.close()
            self.app.processEvents()

    def test_7_sigma_lite_process_file_and_email_targets(self) -> None:
        engine = CustomRuleEngine(rules_path=None, demo_mode=True)

        # Process target (NetworkProcessHunter)
        conns = json.dumps([
            {
                "LocalAddress": "192.168.1.10",
                "LocalPort": 50000,
                "RemoteAddress": "93.184.216.34",
                "RemotePort": 443,
                "State": "Established",
                "OwningProcess": 777,
            }
        ])
        procs = json.dumps([
            {
                "ProcessId": 777,
                "Name": "dropper.exe",
                "ExecutablePath": "C:\\Users\\Public\\dropper.exe",
                "ParentProcessId": 100,
            }
        ])
        hunter = NetworkProcessHunter(
            platform_name="win32",
            ps_runner=lambda cid: CommandResult(
                status=CollectionStatus.COLLECTED,
                stdout=conns if cid == "active_tcp_connections" else procs,
            ),
            rule_engine=engine,
        )
        rep = hunter.hunt()
        self.assertEqual(rep.matched_connections, 1)
        self.assertIn("KALKAN-PROC-007", rep.rows[0].match_summary)

        # File target (FileStaticAnalyzer)
        with tempfile.TemporaryDirectory() as tmp:
            f_path = pathlib.Path(tmp) / "macro_doc.txt"
            f_path.write_text("Sub AutoOpen()\nMsgBox 1\nEnd Sub", encoding="utf-8")
            analyzer = FileStaticAnalyzer(custom_rule_engine=engine)
            f_rep = analyzer.analyze(f_path)
            self.assertTrue(any(m.rule_id == "KALKAN-FILE-008" for m in f_rep.rule_matches))
            self.assertIn(f_rep.risk_level, {"HIGH", "CRITICAL"})

        # Email target (AnalysisService)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            outcome = win.analysis_service.analyze_email_message(
                {
                    "uid": "uid-sigma-1",
                    "subject": "Urgent wire transfer verification",
                    "sender": "billing@example.com",
                    "content": "Please verify your account via https://example.com/verify",
                    "folder": "INBOX",
                },
                use_llm=False,
            )
            self.assertIsNotNone(outcome)
            assert outcome is not None
            self.assertTrue(any(m["rule_id"] == "KALKAN-MAIL-009" for m in outcome.result.get("sigma_lite_matches", [])))
            win.close()
            self.app.processEvents()

    def test_8_and_9_benchmark_dry_run_rejects_remote_url_and_version_is_1_4_0(self) -> None:
        self.assertTrue(kalkan_ai.__version__.startswith(("1.4.", "1.5.", "1.6.", "2.0.")))
        self.assertTrue(APP_VERSION.startswith(("1.4.", "1.5.", "1.6.", "2.0.")))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                run_benchmark(
                    backend=LLM_BACKEND_LM_STUDIO,
                    base_url="https://api.openai.com/v1",
                    models=["test-model"],
                    output_dir=tmp,
                    dry_run=True,
                )

    def test_10_live_ui_polish_graph_fit_zoom_settings_sidebar_offline_pill_and_locales(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=pathlib.Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            win.resize(1280, 720)
            win.show()
            self.app.processEvents()

            # 1 & 2. Graph zoom buttons >= 32px, detail strip strictly below canvas, fit_graph fits all nodes
            inc = win.incident_repo.create(
                source="E-posta Tarama",
                risk_score=90,
                summary="Phishing attempt with 185.199.110.42 and invoice link",
            )
            win.navigate_to("alerts")
            win.alerts_page.set_records([
                {
                    "id": inc.id,
                    "source": inc.source,
                    "risk_score": 90,
                    "risk_level": "CRITICAL",
                    "status_code": "NEW",
                    "summary": inc.summary,
                    "result": {"risk_score": 90, "risk_level": "CRITICAL", "flags": ["Phishing URL"]},
                }
            ])
            win.alerts_page.select_incident_by_id(inc.id)
            win.alerts_page.set_incident_evidence(
                inc.id,
                ioc_links=[
                    {
                        "id": 1,
                        "indicator_id": 10,
                        "value": "185.199.110.42",
                        "indicator_type": "ip",
                        "relation_type": "CONTAINS",
                        "origin": "AUTO_EXTRACT",
                        "initial_origin": "AUTO_EXTRACT",
                        "confidence": 0.9,
                        "approval_status": "PENDING",
                        "linked_incident_count": 1,
                        "other_incident_ids": [],
                        "evidence_summary": "IP found in header",
                    }
                ],
                cve_links=[],
                audit_logs=[],
            )
            ap = win.alerts_page
            ap.detail_tabs.setCurrentIndex(5)
            ap.set_graph_timeline_mode(0)
            self.app.processEvents()
            gv = ap.graph_view
            self.assertGreaterEqual(gv.zoom_in_btn.minimumWidth(), 32)
            self.assertGreaterEqual(gv.zoom_out_btn.minimumWidth(), 32)
            self.assertGreaterEqual(gv.detail_strip_label.y(), gv.view.y() + gv.view.height())

            gv.fit_graph()
            self.app.processEvents()
            bounds = gv.scene.itemsBoundingRect()
            self.assertFalse(bounds.isNull())
            mapped = gv.view.mapFromScene(bounds).boundingRect()
            vp = gv.view.viewport().rect()
            self.assertGreaterEqual(mapped.left(), vp.left() - 6)
            self.assertGreaterEqual(mapped.top(), vp.top() - 6)
            self.assertLessEqual(mapped.right(), vp.right() + 6)
            self.assertLessEqual(mapped.bottom(), vp.bottom() + 6)

            # 3. Pill buttons keep stable width between Graph and Timeline modes
            w_graph_0 = ap.graph_mode_btn.width()
            w_tl_0 = ap.timeline_mode_btn.width()
            ap.set_graph_timeline_mode(1)
            self.app.processEvents()
            self.assertEqual(ap.graph_mode_btn.width(), w_graph_0)
            self.assertEqual(ap.timeline_mode_btn.width(), w_tl_0)

            # 4. SettingsDialog left category list hides horizontal scrollbar
            dlg = win.open_settings_dialog()
            self.app.processEvents()
            self.assertEqual(
                dlg.category_list.horizontalScrollBarPolicy(),
                Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
            )
            dlg.close()

            # 5. Offline TopBar shows active backend name instead of stale model name + neutral local AI copy
            win.refresh_status = MagicMock()
            win._apply_llm_backend(LLM_BACKEND_OLLAMA)
            win.model_status.set_result(False, "qwen/qwen3.5-9b", "offline")
            self.app.processEvents()
            self.assertIn("Ollama", win.topbar.model_label.text())
            self.assertNotIn("qwen", win.topbar.model_label.text().lower())
            self.assertNotIn("LM Studio", win.phishing_page.privacy_hint.text())
            self.assertNotIn("LM Studio", win.assistant_page.subtitle_label.text())

            # 6. Event Log Kanal column >= 115px so PowerShell is not truncated
            self.assertGreaterEqual(win.endpoint_page.evlog_table.columnWidth(1), 115)

            # 7. tr.json / en.json 100% key, non-empty, and placeholder parity
            import re
            root = pathlib.Path(__file__).resolve().parents[2]
            tr = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
            en = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
            self.assertEqual(set(tr.keys()), set(en.keys()))
            self.assertFalse([k for k, v in tr.items() if not isinstance(v, str) or not v.strip()])
            self.assertFalse([k for k, v in en.items() if not isinstance(v, str) or not v.strip()])
            ph_re = re.compile(r"\{[a-zA-Z0-9_]+\}")
            self.assertFalse([k for k in tr if set(ph_re.findall(tr[k])) != set(ph_re.findall(en[k]))])

            win.close()
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
