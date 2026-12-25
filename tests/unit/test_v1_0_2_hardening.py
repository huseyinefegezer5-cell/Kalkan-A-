"""Unit and regression tests for v1.0.2 VM-QA fixes (Single-Instance, SQLite WAL/busy_timeout, ISS AppMutex, IMAP UI)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

import desktop_app
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.single_instance import (
    DEFAULT_MUTEX_NAME,
    DEFAULT_WINDOW_TITLE,
    SingleInstanceGuard,
    bring_existing_window_to_front,
)
from kalkan_ai.ui.desktop import main_window
from kalkan_ai.ui.desktop.pages.email_page import EmailScanPage
from kalkan_ai.ui.desktop.theme.stylesheet import build_stylesheet
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestV102Hardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    def test_single_instance_mutex_blocks_second_acquire_and_releases_cleanly(self) -> None:
        unique_name = f"KalkanAI_Test_Mutex_{uuid.uuid4().hex}"
        first = SingleInstanceGuard(unique_name)
        second = SingleInstanceGuard(unique_name)
        try:
            self.assertTrue(first.acquire())
            self.assertTrue(first.is_acquired)
            # Second guard on the same named mutex must fail on Windows
            if os.name == "nt":
                self.assertFalse(second.acquire())
                self.assertFalse(second.is_acquired)
        finally:
            second.release()
            first.release()

        # After release, a new guard can acquire again cleanly
        third = SingleInstanceGuard(unique_name)
        try:
            self.assertTrue(third.acquire())
            self.assertTrue(third.is_acquired)
        finally:
            third.release()

    def test_single_instance_noop_on_non_windows(self) -> None:
        with patch("kalkan_ai.single_instance.sys.platform", "linux"):
            guard = SingleInstanceGuard("KalkanAI_Linux_Test")
            self.assertTrue(guard.acquire())
            self.assertFalse(bring_existing_window_to_front(DEFAULT_WINDOW_TITLE))
            guard.release()
            self.assertFalse(guard.is_acquired)

    def test_desktop_launch_exits_cleanly_without_touching_db_when_already_running(self) -> None:
        fake_guard = MagicMock()
        fake_guard.acquire.return_value = False
        with (
            patch.object(desktop_app, "SingleInstanceGuard", return_value=fake_guard),
            patch.object(desktop_app, "bring_existing_window_to_front", return_value=True) as mock_focus,
            patch.object(desktop_app, "main") as mock_main,
            patch.object(main_window, "KalkanWindow") as mock_window,
        ):
            with self.assertRaises(SystemExit) as ctx:
                desktop_app._launch_desktop()
            self.assertEqual(ctx.exception.code, 0)
            mock_focus.assert_called_once_with(DEFAULT_WINDOW_TITLE)
            mock_main.assert_not_called()
            mock_window.assert_not_called()

    def test_desktop_launch_shows_turkish_messagebox_when_window_not_found(self) -> None:
        fake_guard = MagicMock()
        fake_guard.acquire.return_value = False
        with (
            patch.object(desktop_app, "SingleInstanceGuard", return_value=fake_guard),
            patch.object(desktop_app, "bring_existing_window_to_front", return_value=False),
            patch("desktop_app.QMessageBox") as mock_qmb,
        ):
            mock_box = MagicMock()
            mock_qmb.return_value = mock_box
            with self.assertRaises(SystemExit) as ctx:
                desktop_app._launch_desktop()
            self.assertEqual(ctx.exception.code, 0)
            mock_box.exec.assert_called_once()
            args = mock_qmb.call_args.args
            self.assertIn("Zaten Çalışıyor", args[1])

    def test_main_shows_turkish_error_dialog_on_startup_sqlite_operational_error(self) -> None:
        fake_guard = MagicMock()
        fake_guard.acquire.return_value = True
        with (
            patch.object(main_window, "KalkanWindow", side_effect=sqlite3.OperationalError("database is locked")),
            patch.object(main_window, "_show_startup_message") as mock_msg,
        ):
            with self.assertRaises(SystemExit) as ctx:
                main_window.main(single_instance=fake_guard)
            self.assertEqual(ctx.exception.code, 1)
            mock_msg.assert_called_once()
            title = mock_msg.call_args.args[1]
            body = mock_msg.call_args.args[2]
            self.assertIn("Veritabanı", title)
            self.assertIn("database is locked", body)

    def test_database_manager_resilience_timeout_busy_timeout_before_wal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_db_res_") as tmp:
            db_path = Path(tmp) / "test.sqlite3"
            mgr = DatabaseManager(db_path)
            self.assertEqual(mgr.timeout, 30.0)

            conn = mgr.open_connection()
            try:
                busy = int(conn.execute("PRAGMA busy_timeout").fetchone()[0])
                journal = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                fk = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
                self.assertEqual(busy, 10000)
                self.assertEqual(journal, "wal")
                self.assertEqual(fk, 1)
            finally:
                conn.close()

            # Verify execution order: busy_timeout MUST precede journal_mode = WAL
            executed: list[str] = []
            real_connect = sqlite3.connect

            class _RecordingConn:
                def __init__(self, inner):
                    self._inner = inner

                @property
                def row_factory(self):
                    return self._inner.row_factory

                @row_factory.setter
                def row_factory(self, val):
                    self._inner.row_factory = val

                def execute(self, sql, *args, **kwargs):
                    executed.append(str(sql).strip())
                    return self._inner.execute(sql, *args, **kwargs)

                def close(self):
                    return self._inner.close()

            def _fake_connect(*args, **kwargs):
                self.assertEqual(kwargs.get("timeout"), 30.0)
                return _RecordingConn(real_connect(*args, **kwargs))

            with patch("kalkan_ai.database.connection.sqlite3.connect", side_effect=_fake_connect):
                rec_conn = mgr.open_connection()
                rec_conn.close()

            idx_busy = next(i for i, s in enumerate(executed) if "busy_timeout = 10000" in s)
            idx_wal = next(i for i, s in enumerate(executed) if "journal_mode = WAL" in s)
            self.assertLess(idx_busy, idx_wal)

    def test_inno_setup_defines_app_mutex(self) -> None:
        iss_text = (PROJECT_ROOT / "installer" / "KalkanAI.iss").read_text(encoding="utf-8-sig")
        self.assertIn(f"AppMutex={DEFAULT_MUTEX_NAME}", iss_text)

    def test_email_page_inputs_have_descender_safe_height_and_dark_spinbox_arrows(self) -> None:
        page = EmailScanPage()
        for widget in (
            page.imap_provider,
            page.imap_host,
            page.imap_user,
            page.imap_password,
            page.imap_folder,
            page.imap_port,
            page.imap_limit,
        ):
            self.assertGreaterEqual(widget.minimumHeight(), 40)

        dark_qss = build_stylesheet(DARK_TOKENS)
        light_qss = build_stylesheet(LIGHT_TOKENS)
        self.assertIn("QSpinBox::up-arrow", dark_qss)
        self.assertIn("QSpinBox::down-arrow", dark_qss)
        self.assertIn("chevron-up-dark.svg", dark_qss)
        self.assertIn("chevron-down-dark.svg", dark_qss)
        self.assertIn("QComboBox::down-arrow", dark_qss)
        self.assertIn("chevron-up-light.svg", light_qss)
        self.assertIn("chevron-down-light.svg", light_qss)
        for asset in (
            "chevron-up-dark.svg",
            "chevron-down-dark.svg",
            "chevron-up-light.svg",
            "chevron-down-light.svg",
        ):
            self.assertTrue((PROJECT_ROOT / "assets" / asset).is_file())


if __name__ == "__main__":
    unittest.main()
