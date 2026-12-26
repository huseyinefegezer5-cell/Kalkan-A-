"""8-Vector Self-Security & Red-Team Hardening Regression Tests (PAKET 5E)."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.ai.llama_server_manager import (
    DownloadSecurityError,
    LlamaServerManager,
    build_server_command,
    generate_session_api_key,
    validate_download_url,
)
from kalkan_ai.database import DatabaseManager
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.migrations.runner import MigrationRunner
from kalkan_ai.database.repositories.watchlist_repo import WatchlistRepository
from kalkan_ai.intelligence.scheduled_intel_sync import (
    IntelSyncSecurityError,
    fetch_verified_json,
    validate_intel_sync_url,
)
from kalkan_ai.rules.custom_rule_engine import RuleValidationError, validate_pattern
from kalkan_ai.services.ioc_importer import IocImporter
from kalkan_ai.services.watchlist_service import MAX_WATCHLIST_CANDIDATES, WatchlistService


class TestPkg5eRedTeamHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_vector1_and_6_command_option_injection_devnull_and_key_redaction(self) -> None:
        key = generate_session_api_key()
        for bad_mod in ("-evil.gguf", "--host=0.0.0.0", "model\n.gguf", "model\r.gguf", "model\x00.gguf"):
            with self.assertRaises(ValueError):
                build_server_command("llama-server.exe", bad_mod, host="127.0.0.1", port=18080, api_key=key)
        for bad_bin in ("-bin.exe", "bin\n.exe"):
            with self.assertRaises(ValueError):
                build_server_command(bad_bin, "model.gguf", host="127.0.0.1", port=18080, api_key=key)

        with tempfile.TemporaryDirectory() as tmp:
            bin_p = Path(tmp) / "llama-server.exe"
            mod_p = Path(tmp) / "model.gguf"
            bin_p.write_bytes(b"bin")
            mod_p.write_bytes(b"gguf")

            captured_kwargs: dict = {}

            class _FakeProc:
                pid = 42424

                def poll(self):
                    return None

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

            def _fake_popen(cmd, **kwargs):
                captured_kwargs.update(kwargs)
                return _FakeProc()

            mgr = LlamaServerManager(models_dir=tmp, binary_path=bin_p, popen_factory=_fake_popen)
            try:
                mgr.start(mod_p, port=18123)
                self.assertFalse(captured_kwargs["shell"])
                self.assertEqual(captured_kwargs["stdout"], subprocess.DEVNULL)
                self.assertEqual(captured_kwargs["stderr"], subprocess.DEVNULL)
                redacted = mgr.redacted_last_command
                self.assertIn("--api-key", redacted)
                self.assertEqual(redacted[redacted.index("--api-key") + 1], "***REDACTED***")
                self.assertNotIn(mgr.api_key, redacted)
            finally:
                mgr.stop()

    def test_vector2_and_3_ssrf_non443_port_crlf_and_response_size_cap(self) -> None:
        for bad_dl in (
            "https://huggingface.co:8443/model.gguf",
            "https://huggingface.co/model.gguf\r\nX-Injected: 1",
            "https://huggingface.co:444/model.gguf",
        ):
            with self.assertRaises(DownloadSecurityError):
                validate_download_url(bad_dl)

        for bad_sync in (
            "https://services.nvd.nist.gov:8443/rest/json/cves/2.0",
            "https://www.cisa.gov/feed.json\r\nInjected: 1",
        ):
            with self.assertRaises(IntelSyncSecurityError):
                validate_intel_sync_url(bad_sync)

        # Oversized JSON response is rejected and closed
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.content = b"x" * 4096
        fake_resp.raise_for_status = MagicMock()
        fake_resp.json.return_value = {"ok": True}
        fake_session = MagicMock()
        fake_session.get.return_value = fake_resp
        with self.assertRaises(ValueError):
            fetch_verified_json(
                "https://www.cisa.gov/feed.json",
                session=fake_session,
                max_bytes=1024,
            )
        fake_resp.close.assert_called_once()

    def test_vector4_multilevel_redos_and_csv_formula_metadata_sanitization(self) -> None:
        # Multi-level nested quantifiers must be rejected
        for evil_rx in (
            "regex:((a+))+",
            "regex:((?:[a-z]+)+)*",
            "regex:(a(b*)+)+",
            "regex:([0-9]{1,})+",
        ):
            with self.assertRaises(RuleValidationError, msg=f"Should reject {evil_rx}"):
                validate_pattern(evil_rx)

        # Legitimate non-nested regex continues to pass
        self.assertEqual(validate_pattern(r"regex:\bpowershell\s+-enc\b"), r"regex:\bpowershell\s+-enc\b")

        # CSV metadata formula injection & BiDi neutralization
        csv_text = (
            "type,value,verdict,description,tags\n"
            "ipv4,198.51.100.77,=HYPERLINK(\"http://evil\"),+cmd|' /C calc'!A0\u202e,=tag1;@tag2\n"
        )
        res = IocImporter().parse_csv_text(csv_text)
        self.assertEqual(res.valid_count, 1)
        rec = res.valid_records[0]
        self.assertFalse(rec.verdict.startswith(("=", "+", "-", "@")))
        self.assertFalse(rec.description.startswith(("=", "+", "-", "@")))
        self.assertNotIn("\u202e", rec.description)
        for tag in rec.tags:
            self.assertFalse(tag.startswith(("=", "+", "-", "@")))

    def test_vector5_watchlist_read_path_no_ddl_on_missing_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "empty.sqlite3")
            try:
                repo = WatchlistRepository(db)
                self.assertIsNone(repo.get(1))
                self.assertEqual(repo.list_entries(), [])
                self.assertEqual(repo.find_active_by_values([("ipv4", "198.51.100.1")]), [])
                # Verify table was NOT implicitly created by read calls
                with db.connection() as conn:
                    row = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ioc_watchlist'"
                    ).fetchone()
                self.assertIsNone(row)
            finally:
                db.close()

    def test_vector7_and_8_i18n_parity_and_watchlist_flood_concurrency(self) -> None:
        root = Path(__file__).resolve().parents[2]
        tr_data = json.loads((root / "kalkan_ai" / "locales" / "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads((root / "kalkan_ai" / "locales" / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "wl.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            try:
                svc = WatchlistService(WatchlistRepository(db), cooldown_seconds=120.0)
                svc.add_ioc("198.51.100.88", severity="CRITICAL")

                # Candidate flood cap: IOC placed beyond MAX_WATCHLIST_CANDIDATES is ignored
                flood = [f"10.0.{i // 250}.{i % 250}" for i in range(MAX_WATCHLIST_CANDIDATES + 5)] + ["198.51.100.88"]
                self.assertEqual(svc.match_iocs(flood, source="flood_test"), [])

                # Concurrent threads hitting same IOC should trigger exactly 1 unsuppressed alert
                unsuppressed: list[int] = []
                lock = threading.Lock()

                def _worker():
                    hits = svc.match_iocs(["198.51.100.88"], source="concurrent_test")
                    with lock:
                        unsuppressed.extend(1 for h in hits if not h.suppressed_by_cooldown)

                threads = [threading.Thread(target=_worker) for _ in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5.0)
                self.assertEqual(sum(unsuppressed), 1)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
