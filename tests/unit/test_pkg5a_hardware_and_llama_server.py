"""Offscreen unit tests for PAKET 5A: Hardware Profile & Managed `llama-server`."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import QApplication

from kalkan_ai.ai.llama_server_manager import (
    DEFAULT_MODEL_CATALOG,
    DownloadCancelledError,
    DownloadSecurityError,
    IntegrityVerificationError,
    LlamaServerManager,
    ModelManifestEntry,
    build_server_command,
    download_verified_file,
    generate_session_api_key,
    validate_download_url,
    validate_manifest_entry,
)
from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.core.config import (
    AppConfig,
    LLM_BACKEND_LLAMA_SERVER,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
)
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.endpoint.hardware_probe import RawHardwareSnapshot
from kalkan_ai.services.hardware_profile import (
    HardwareProfileService,
    TIER_LIGHT,
    TIER_MEDIUM,
    TIER_STRONG,
    classify_hardware,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from tests.qt_cleanup import cleanup_qt_widgets


class _FakeStreamResponse:
    def __init__(self, chunks: list[bytes], *, status_code: int = 200, headers: dict[str, str] | None = None):
        self._chunks = chunks
        self.status_code = status_code
        self.headers = headers or {"Content-Length": str(sum(len(c) for c in chunks))}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 8192):
        for c in self._chunks:
            yield c

    def close(self) -> None:
        pass


class TestPkg5aHardwareProfile(unittest.TestCase):
    def test_hardware_tiers_light_medium_strong_and_injectable_service(self):
        light_snap = RawHardwareSnapshot(
            total_ram_gb=8.0,
            available_ram_gb=3.5,
            gpu_name="Intel UHD Graphics",
            gpu_vram_gb=0.5,
            gpu_vendor="intel",
            cpu_cores=4,
        )
        light_prof = classify_hardware(light_snap)
        self.assertEqual(light_prof.tier, TIER_LIGHT)
        self.assertEqual(light_prof.label_tr, "Hafif")
        self.assertIn("1.5B–3B", light_prof.recommended_model_range)

        med_snap = RawHardwareSnapshot(
            total_ram_gb=16.0,
            available_ram_gb=10.0,
            gpu_name="NVIDIA GeForce RTX 4060",
            gpu_vram_gb=8.0,
            gpu_vendor="nvidia",
            cpu_cores=8,
        )
        med_prof = HardwareProfileService(probe_fn=lambda: med_snap).detect()
        self.assertEqual(med_prof.tier, TIER_MEDIUM)
        self.assertEqual(med_prof.label_tr, "Orta")
        self.assertIn("4B–9B", med_prof.recommended_model_range)
        self.assertEqual(med_prof.recommended_quantization, "Q4_K_M")

        strong_snap = RawHardwareSnapshot(
            total_ram_gb=32.0,
            available_ram_gb=24.0,
            gpu_name="NVIDIA GeForce RTX 4090",
            gpu_vram_gb=24.0,
            gpu_vendor="nvidia",
            cpu_cores=16,
        )
        strong_prof = HardwareProfileService(probe_fn=lambda: strong_snap).detect()
        self.assertEqual(strong_prof.tier, TIER_STRONG)
        self.assertEqual(strong_prof.label_tr, "Güçlü")
        self.assertIn("14B+", strong_prof.recommended_model_range)
        self.assertEqual(strong_prof.to_dict()["tier"], TIER_STRONG)


class TestPkg5aLlamaServerSecurityAndDownloads(unittest.TestCase):
    def test_command_builder_enforces_loopback_and_session_key(self):
        key1 = generate_session_api_key()
        key2 = generate_session_api_key()
        self.assertNotEqual(key1, key2)
        self.assertGreaterEqual(len(key1), 24)

        cmd = build_server_command(
            "llama-server.exe",
            "model.gguf",
            host="127.0.0.1",
            port=18080,
            api_key=key1,
            ctx_size=4096,
            gpu_layers=32,
        )
        self.assertIn("--host", cmd)
        self.assertEqual(cmd[cmd.index("--host") + 1], "127.0.0.1")
        self.assertEqual(cmd[cmd.index("--api-key") + 1], key1)

        # Reject 0.0.0.0 and external hosts
        for bad_host in ("0.0.0.0", "::", "192.168.1.5", "example.com"):
            with self.assertRaises(ValueError):
                build_server_command("llama-server.exe", "model.gguf", host=bad_host, port=18080, api_key=key1)

        # LocalLMStudioClient supports llama_server on loopback and rejects remote URLs
        client = LocalLMStudioClient(
            backend=LLM_BACKEND_LLAMA_SERVER,
            base_url="http://127.0.0.1:18080/v1",
            api_key=key1,
        )
        self.assertEqual(client.backend, LLM_BACKEND_LLAMA_SERVER)
        with self.assertRaises(ValueError):
            LocalLMStudioClient(backend=LLM_BACKEND_LLAMA_SERVER, base_url="http://10.0.0.5:8080/v1")

    def test_download_security_sha256_mismatch_redirect_cancel_and_success(self):
        # URL allowlist + HTTPS enforcement
        for bad_url in (
            "http://huggingface.co/model.gguf",
            "https://evil.example.com/model.gguf",
            "https://127.0.0.1/model.gguf",
            "https://user:pass@huggingface.co/model.gguf",
        ):
            with self.assertRaises(DownloadSecurityError):
                validate_download_url(bad_url)

        for entry in DEFAULT_MODEL_CATALOG:
            validate_manifest_entry(entry)

        valid_url = "https://huggingface.co/Qwen/test/resolve/main/test.gguf"
        payload = b"KALKAN-GGUF-TEST-PAYLOAD-12345"
        good_sha = hashlib.sha256(payload).hexdigest()
        bad_sha = "0" * 64

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. 3xx redirect blocked (SSRF guard)
            sess_302 = MagicMock()
            sess_302.get.return_value = _FakeStreamResponse([], status_code=302)
            with self.assertRaises(DownloadSecurityError):
                download_verified_file(valid_url, tmp_dir / "redir.gguf", expected_sha256=good_sha, session=sess_302)
            self.assertEqual(list(tmp_dir.glob("*")), [])

            # 2. SHA-256 mismatch deletes partial file and never creates destination
            sess_bad = MagicMock()
            sess_bad.get.return_value = _FakeStreamResponse([payload[:10], payload[10:]])
            dest_bad = tmp_dir / "corrupt.gguf"
            with self.assertRaises(IntegrityVerificationError):
                download_verified_file(valid_url, dest_bad, expected_sha256=bad_sha, session=sess_bad)
            self.assertFalse(dest_bad.exists())
            self.assertEqual(list(tmp_dir.glob("*.part")), [])

            # 3. Cancellation cleans up partial file immediately
            cancel_ev = threading.Event()
            sess_cancel = MagicMock()
            sess_cancel.get.return_value = _FakeStreamResponse([payload[:10], payload[10:]])

            def _progress_cancel(done_b: int, _tot: int) -> None:
                if done_b >= 10:
                    cancel_ev.set()

            dest_cancel = tmp_dir / "cancelled.gguf"
            with self.assertRaises(DownloadCancelledError):
                download_verified_file(
                    valid_url,
                    dest_cancel,
                    expected_sha256=good_sha,
                    session=sess_cancel,
                    on_progress=_progress_cancel,
                    cancel_event=cancel_ev,
                )
            self.assertFalse(dest_cancel.exists())
            self.assertEqual(list(tmp_dir.glob("*.part")), [])

            # 4. Exact SHA-256 succeeds and atomically moves into dest_path
            sess_ok = MagicMock()
            sess_ok.get.return_value = _FakeStreamResponse([payload[:12], payload[12:]])
            progress_calls: list[tuple[int, int]] = []
            dest_ok = tmp_dir / "ok.gguf"
            result_path = download_verified_file(
                valid_url,
                dest_ok,
                expected_sha256=good_sha,
                session=sess_ok,
                on_progress=lambda d, t: progress_calls.append((d, t)),
            )
            self.assertEqual(result_path, dest_ok)
            self.assertEqual(dest_ok.read_bytes(), payload)
            self.assertEqual(list(tmp_dir.glob("*.part")), [])
            self.assertGreaterEqual(len(progress_calls), 2)

    def test_manager_start_shell_false_health_and_terminate_kill_on_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            fake_bin = tmp_dir / "llama-server.exe"
            fake_model = tmp_dir / "model.gguf"
            fake_bin.write_bytes(b"MZ")
            fake_model.write_bytes(b"GGUF")

            captured_calls: list[tuple[list[str], dict]] = []
            fake_proc = MagicMock()
            fake_proc.pid = 0  # avoid real OS job attach on mock PID
            fake_proc.poll.return_value = None
            fake_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="llama-server", timeout=0.2), 0]

            def _popen(cmd, **kwargs):
                captured_calls.append((list(cmd), dict(kwargs)))
                return fake_proc

            fake_http = MagicMock()
            health_resp = MagicMock()
            health_resp.status_code = 200
            fake_http.get.return_value = health_resp

            mgr = LlamaServerManager(
                models_dir=tmp_dir,
                binary_path=fake_bin,
                popen_factory=_popen,
                http_session=fake_http,
            )
            st = mgr.start(fake_model)
            self.assertTrue(st.running)
            self.assertTrue(st.healthy)
            self.assertEqual(st.host, "127.0.0.1")
            self.assertGreaterEqual(st.port, 1024)
            self.assertEqual(len(captured_calls), 1)
            cmd, kwargs = captured_calls[0]
            self.assertIs(kwargs.get("shell"), False)
            self.assertEqual(cmd[cmd.index("--host") + 1], "127.0.0.1")
            self.assertEqual(cmd[cmd.index("--api-key") + 1], mgr.api_key)

            # Stop triggers terminate() -> timeout -> kill() fallback cleanly
            self.assertTrue(mgr.stop(timeout=0.2))
            fake_proc.terminate.assert_called_once()
            fake_proc.kill.assert_called_once()
            self.assertFalse(mgr.is_running())


class TestPkg5aUiAndCloseEventIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_settings_dialog_3_backends_retranslate_and_window_close_stops_llama_server(self):
        i18n = I18nManager()
        dlg = SettingsDialog(i18n=i18n)
        try:
            backends = [dlg.privacy_backend_combo.itemData(i) for i in range(dlg.privacy_backend_combo.count())]
            self.assertEqual(backends, [LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA, LLM_BACKEND_LLAMA_SERVER])
            idx_ls = dlg.privacy_backend_combo.findData(LLM_BACKEND_LLAMA_SERVER)
            self.assertIn("llama-server", dlg.privacy_backend_combo.itemText(idx_ls))
            i18n.set_language("en")
            dlg.retranslate_ui(i18n)
            self.assertEqual(dlg.privacy_backend_combo.itemText(idx_ls), "Managed Local Engine (llama-server)")
            self.assertEqual(dlg.hardware_profile_title.text(), "Hardware Profile:")
        finally:
            cleanup_qt_widgets(dlg)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig(data_dir=Path(tmp))
            win = KalkanWindow(config=cfg, auto_check_status=False, enable_tray=False)
            try:
                win.llama_server_manager.stop = MagicMock(return_value=True)
                win._apply_llm_backend(LLM_BACKEND_LLAMA_SERVER)
                self.assertEqual(win.llm_client.backend, LLM_BACKEND_LLAMA_SERVER)
                ev = QCloseEvent()
                win.closeEvent(ev)
                self.assertTrue(ev.isAccepted())
                win.llama_server_manager.stop.assert_called_once()
            finally:
                cleanup_qt_widgets(win)


if __name__ == "__main__":
    unittest.main()
