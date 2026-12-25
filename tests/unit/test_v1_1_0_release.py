"""Faz 3 / v1.1.0 release readiness tests: portable single-instance isolation, SOC Assistant BiDi cleaning, version sync."""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from kalkan_ai.ai.soc_assistant import SocReadOnlyToolbox
from kalkan_ai.core.schemas import IocType
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    IocRepository,
    ThreatIntelRepository,
)
from kalkan_ai.single_instance import (
    DEFAULT_MUTEX_NAME,
    DEFAULT_WINDOW_TITLE,
    SingleInstanceGuard,
    bring_existing_window_to_front,
    build_scoped_mutex_name,
)
from kalkan_ai.ui.desktop.main_window import APP_VERSION

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestV110Release(unittest.TestCase):
    """Covers Faz 3 (TD-05 portable mutex, executable check, SOC Assistant BiDi cleaning, v1.1.0 checks)."""

    def test_scoped_mutex_name_deterministic_and_isolates_portable_data_dirs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_v11_m1_") as dir_a, tempfile.TemporaryDirectory(
            prefix="kalkan_v11_m2_"
        ) as dir_b:
            name_a1 = build_scoped_mutex_name(dir_a)
            name_a2 = build_scoped_mutex_name(Path(dir_a))
            name_b = build_scoped_mutex_name(dir_b)

            self.assertRegex(name_a1, r"^Local\\KalkanAI_Desktop_[0-9a-f]{8}$")
            self.assertEqual(name_a1, name_a2)
            self.assertNotEqual(name_a1, name_b)
            self.assertEqual(build_scoped_mutex_name(None), DEFAULT_MUTEX_NAME)

            guard_a = SingleInstanceGuard(data_dir=dir_a)
            guard_b = SingleInstanceGuard(data_dir=dir_b)
            guard_a_dup = SingleInstanceGuard(data_dir=dir_a)
            try:
                self.assertTrue(guard_a.acquire())
                # Independent portable directory acquires cleanly without collision
                self.assertTrue(guard_b.acquire())
                # Same data_dir second instance is blocked on Windows
                if os.name == "nt":
                    self.assertFalse(guard_a_dup.acquire())
            finally:
                guard_a_dup.release()
                guard_b.release()
                guard_a.release()

    def test_bring_existing_window_to_front_verifies_executable_with_safe_fallback(self) -> None:
        fake_user32 = MagicMock()
        fake_user32.FindWindowW.return_value = 12345
        fake_user32.IsIconic.return_value = False
        fake_user32.EnumWindows.return_value = 1

        def _set_other_pid(_hwnd, pid_ptr):
            pid_ptr._obj.value = os.getpid() + 777
            return 1

        fake_user32.GetWindowThreadProcessId.side_effect = _set_other_pid

        # 1. Different executable -> rejected (never focuses wrong app window)
        with (
            patch("kalkan_ai.single_instance.sys.platform", "win32"),
            patch("kalkan_ai.single_instance._get_user32", return_value=fake_user32),
            patch("kalkan_ai.single_instance._get_process_executable_path", return_value=r"C:\Windows\notepad.exe"),
        ):
            self.assertFalse(bring_existing_window_to_front(DEFAULT_WINDOW_TITLE))
            fake_user32.SetForegroundWindow.assert_not_called()

        # 2. Matching executable -> restored & focused
        with (
            patch("kalkan_ai.single_instance.sys.platform", "win32"),
            patch("kalkan_ai.single_instance._get_user32", return_value=fake_user32),
            patch("kalkan_ai.single_instance._get_process_executable_path", return_value=sys.executable),
        ):
            self.assertTrue(bring_existing_window_to_front(DEFAULT_WINDOW_TITLE))
            fake_user32.SetForegroundWindow.assert_called_once_with(12345)

        # 3. Access denied (None) -> safe fallback still focuses window
        fake_user32.SetForegroundWindow.reset_mock()
        with (
            patch("kalkan_ai.single_instance.sys.platform", "win32"),
            patch("kalkan_ai.single_instance._get_user32", return_value=fake_user32),
            patch("kalkan_ai.single_instance._get_process_executable_path", return_value=None),
        ):
            self.assertTrue(bring_existing_window_to_front(DEFAULT_WINDOW_TITLE))
            fake_user32.SetForegroundWindow.assert_called_once_with(12345)

    def test_soc_assistant_toolbox_strips_zero_width_and_bidi_from_ioc_intel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_v11_soc_") as tmp:
            db = DatabaseManager(Path(tmp) / "soc.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            analysis_repo = AnalysisRepository(db)
            incident_repo = IncidentRepository(db)
            ioc_repo = IocRepository(db)
            cve_repo = CveRepository(db)
            ti_repo = ThreatIntelRepository(db)

            ind = ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="bidi-test.example")
            imp = ti_repo.create_feed_import(
                feed_name="feed\u200b\u202e.csv",
                feed_format="CSV",
                file_sha256="e" * 64,
                record_count=1,
            )
            ti_repo.add_feed_entry(
                feed_import_id=int(imp["id"]),
                indicator_id=int(ind.id),
                verdict="MALICIOUS",
                confidence=0.9,
                summary="Zararlı\u200b\u200c\u200d\u202e\u2066\u2069\ufeff özet",
                tags=["c2\u200b", "phish\u202e"],
            )
            ti_repo.upsert_enrichment(
                indicator_id=int(ind.id),
                source_key="virustotal",
                verdict="MALICIOUS",
                confidence=0.85,
                summary="VT\u200b\u202e\u2067: 8 motor",
                expires_at="2030-01-01T00:00:00+00:00",
            )

            toolbox = SocReadOnlyToolbox(
                analysis_repo=analysis_repo,
                incident_repo=incident_repo,
                ioc_repo=ioc_repo,
                cve_repo=cve_repo,
                threat_intel_repo=ti_repo,
            )
            res = toolbox.lookup_ioc_intelligence("bidi-test.example", ioc_type="domain")
            self.assertTrue(res["matched"])
            serialized = json.dumps(res, ensure_ascii=False)
            for ch in ("\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202e", "\u2066", "\u2067", "\u2069", "\ufeff"):
                self.assertNotIn(ch, serialized)
            self.assertIn("Zararlı özet", res["offline_feed_entries"][0]["summary"])
            self.assertIn("VT: 8 motor", res["external_enrichments"][0]["summary"])

    def test_v1_1_0_release_readiness_metadata(self) -> None:
        self.assertGreaterEqual(tuple(int(x) for x in APP_VERSION.split(".")[:3]), (1, 1, 0))
        self.assertTrue((PROJECT_ROOT / "docs" / "RELEASE_NOTES_v1.1.0.md").exists())
        sums_path = PROJECT_ROOT / "release" / "SHA256SUMS_v1.1.0.txt"
        self.assertTrue(sums_path.exists())
        sums_text = sums_path.read_text(encoding="utf-8")
        self.assertRegex(sums_text, r"[0-9A-F]{64}  KalkanAI_Setup_v1\.1\.0\.exe")
        self.assertRegex(sums_text, r"[0-9A-F]{64}  KalkanAI_Portable_v1\.1\.0\.zip")


if __name__ == "__main__":
    unittest.main()
