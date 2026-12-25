"""PHASE 12.1 Stage 3 (W5-01) deterministic portable data-dir and Credential Manager isolation tests.

Strictly uses isolated temporary directories and mocked keyring — NEVER touches live DB or real Windows Credential Manager.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.core.config import (
    INSTALLED_KEYRING_SERVICE,
    PORTABLE_KEYRING_PREFIX,
    PORTABLE_MARKER_FILENAME,
    AppConfig,
    compute_keyring_service,
    default_data_dir,
    detect_portable_mode,
)
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.runner import MigrationRunner
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.email.email_connector import (
    ImapConfig,
    delete_imap_profile,
    load_imap_profile,
    save_imap_profile,
)


class _FakeKeyringStore:
    """In-memory mock replacement for Windows Credential Manager (keyring)."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def set_password(self, service: str, username: str, password: str) -> None:
        self.store[(service, username)] = password

    def get_password(self, service: str, username: str) -> str | None:
        return self.store.get((service, username))

    def delete_password(self, service: str, username: str) -> None:
        self.store.pop((service, username), None)


class TestPhase121PortableIsolation(unittest.TestCase):
    """Verify strict data-dir, SQLite, and Credential Manager separation between installed and portable modes."""

    def test_installed_mode_preserves_localappdata_and_default_keyring_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_local = Path(tmp) / "LocalAppData"
            fake_env = {"LOCALAPPDATA": str(fake_local)}
            exe_path = Path(tmp) / "ProgramFiles" / "Kalkan AI" / "Kalkan AI.exe"

            # Frozen WITHOUT portable.mode -> strictly installed mode
            is_port, port_dir = detect_portable_mode(frozen=True, executable_path=exe_path, env=fake_env)
            self.assertFalse(is_port)
            self.assertIsNone(port_dir)

            resolved = default_data_dir(frozen=True, executable_path=exe_path, env=fake_env)
            self.assertEqual(resolved, fake_local / "KalkanAI")

            service = compute_keyring_service(resolved, is_portable=False, env=fake_env)
            self.assertEqual(service, INSTALLED_KEYRING_SERVICE)

    def test_portable_mode_with_marker_uses_exe_data_dir_and_distinct_keyring_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_local = Path(tmp) / "LocalAppData"
            fake_env = {"LOCALAPPDATA": str(fake_local)}
            portable_root = Path(tmp) / "USB_Kalkan_Portable"
            portable_root.mkdir(parents=True)
            (portable_root / PORTABLE_MARKER_FILENAME).write_text("portable\n", encoding="utf-8")
            exe_path = portable_root / "Kalkan AI.exe"

            is_port, port_dir = detect_portable_mode(frozen=True, executable_path=exe_path, env=fake_env)
            self.assertTrue(is_port)
            self.assertEqual(port_dir, portable_root / "data")

            resolved = default_data_dir(frozen=True, executable_path=exe_path, env=fake_env)
            self.assertEqual(resolved, portable_root / "data")

            cfg = AppConfig(data_dir=resolved, is_portable=True)
            self.assertEqual(cfg.db_path, portable_root / "data" / "soc_logs.sqlite3")
            self.assertEqual(cfg.imap_profile_path, portable_root / "data" / "imap_profile.json")
            self.assertTrue(cfg.keyring_service.startswith(PORTABLE_KEYRING_PREFIX))
            self.assertNotEqual(cfg.keyring_service, INSTALLED_KEYRING_SERVICE)
            # Deterministic across repeated calls
            self.assertEqual(
                cfg.keyring_service,
                compute_keyring_service(portable_root / "data", is_portable=True, env=fake_env),
            )

            # A second portable copy in a different folder gets a distinct keyring service
            other_data = Path(tmp) / "Other_Portable" / "data"
            self.assertNotEqual(
                cfg.keyring_service,
                compute_keyring_service(other_data, is_portable=True, env=fake_env),
            )

    def test_kalkan_data_dir_env_override_isolates_profile_and_keyring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            custom_dir = Path(tmp) / "custom_profile"
            fake_env = {"LOCALAPPDATA": str(Path(tmp) / "LocalAppData"), "KALKAN_DATA_DIR": str(custom_dir)}

            is_port, port_dir = detect_portable_mode(frozen=False, env=fake_env)
            self.assertTrue(is_port)
            self.assertEqual(port_dir, custom_dir)
            self.assertEqual(default_data_dir(frozen=False, env=fake_env), custom_dir)

            svc = compute_keyring_service(custom_dir, is_portable=True, env=fake_env)
            self.assertTrue(svc.startswith(PORTABLE_KEYRING_PREFIX))
            self.assertNotEqual(svc, INSTALLED_KEYRING_SERVICE)

    def test_mock_keyring_and_sqlite_full_cross_isolation_between_installed_and_portable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_local = Path(tmp) / "LocalAppData"
            fake_env = {"LOCALAPPDATA": str(fake_local)}
            installed_cfg = AppConfig(data_dir=fake_local / "KalkanAI", is_portable=False)
            portable_cfg = AppConfig(data_dir=Path(tmp) / "Portable" / "data", is_portable=True)

            installed_cfg.ensure_data_dir()
            portable_cfg.ensure_data_dir()
            self.assertTrue(portable_cfg.data_dir.is_dir())

            # 1. SQLite cross-isolation
            inst_db = DatabaseManager(installed_cfg.db_path)
            port_db = DatabaseManager(portable_cfg.db_path)
            MigrationRunner(inst_db).migrate(create_backup=False)
            MigrationRunner(port_db).migrate(create_backup=False)

            inst_repo = AnalysisRepository(inst_db)
            port_repo = AnalysisRepository(port_db)
            inst_repo.create(
                source_type="manual",
                source_label="installed-only",
                raw_text_for_hash="kurulu kayit",
                risk_score=10,
            )
            self.assertEqual(inst_repo.count_total(), 1)
            self.assertEqual(port_repo.count_total(), 0)

            port_repo.create(
                source_type="manual",
                source_label="portable-only",
                raw_text_for_hash="portable kayit",
                risk_score=75,
            )
            self.assertEqual(inst_repo.count_total(), 1)
            self.assertEqual(port_repo.count_total(), 1)

            # 2. Credential Manager (mock keyring) cross-isolation
            fake_kr = _FakeKeyringStore()
            inst_service = compute_keyring_service(installed_cfg.data_dir, is_portable=False, env=fake_env)
            port_service = compute_keyring_service(portable_cfg.data_dir, is_portable=True, env=fake_env)
            self.assertEqual(inst_service, INSTALLED_KEYRING_SERVICE)
            self.assertNotEqual(port_service, INSTALLED_KEYRING_SERVICE)

            imap_inst = ImapConfig(host="imap.example.com", port=993, username="user@example.com", password="InstalledDummyPass1")
            imap_port = ImapConfig(host="imap.example.com", port=993, username="user@example.com", password="PortableDummyPass2")

            with patch("kalkan_ai.email.email_connector.keyring", fake_kr):
                save_imap_profile(installed_cfg.imap_profile_path, imap_inst, imap_inst.password, service_name=inst_service)
                save_imap_profile(portable_cfg.imap_profile_path, imap_port, imap_port.password, service_name=port_service)

                loaded_inst = load_imap_profile(installed_cfg.imap_profile_path, service_name=inst_service)
                loaded_port = load_imap_profile(portable_cfg.imap_profile_path, service_name=port_service)
                self.assertEqual(loaded_inst["password"], "InstalledDummyPass1")
                self.assertEqual(loaded_port["password"], "PortableDummyPass2")

                # Deleting portable profile MUST NOT affect installed profile or installed keyring entry
                delete_imap_profile(portable_cfg.imap_profile_path, "user@example.com", service_name=port_service)
                self.assertFalse(portable_cfg.imap_profile_path.exists())
                self.assertTrue(installed_cfg.imap_profile_path.exists())
                still_inst = load_imap_profile(installed_cfg.imap_profile_path, service_name=inst_service)
                self.assertEqual(still_inst["password"], "InstalledDummyPass1")

    def test_unwritable_or_blocked_portable_data_dir_raises_without_silent_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Case A: a regular file blocks `<exe_dir>/data`
            blocked_path = Path(tmp) / "data"
            blocked_path.write_text("blocker", encoding="utf-8")
            cfg_blocked = AppConfig(data_dir=blocked_path, is_portable=True)
            with self.assertRaises(OSError):
                cfg_blocked.ensure_data_dir()

            # Case B: PermissionError on mkdir -> raises cleanly, never silently falls back
            readonly_target = Path(tmp) / "locked" / "data"
            cfg_denied = AppConfig(data_dir=readonly_target, is_portable=True)
            with patch.object(Path, "mkdir", side_effect=PermissionError("Access denied")):
                with self.assertRaises(PermissionError):
                    cfg_denied.ensure_data_dir()


if __name__ == "__main__":
    unittest.main()
