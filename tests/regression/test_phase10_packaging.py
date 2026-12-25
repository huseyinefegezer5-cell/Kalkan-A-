"""PHASE 10 packaging, Windows 11 identity, Inno Setup safety, and data-preservation tests."""
from __future__ import annotations

import os
import re
import struct
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from kalkan_ai.ui.desktop.main_window import (
    APP_USER_MODEL_ID,
    APP_VERSION,
    _configure_windows_app_id,
    _load_app_icon,
)
from tests.qt_cleanup import cleanup_qt_widgets

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TestPhase10Packaging(unittest.TestCase):
    """Static and runtime verification of PHASE 10 installer & Windows 11 packaging guarantees."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    @classmethod
    def tearDownClass(cls) -> None:
        cleanup_qt_widgets()

    def test_kalkan_logo_ico_has_multi_resolution_layers(self) -> None:
        ico_path = PROJECT_ROOT / "assets" / "kalkan-logo.ico"
        self.assertTrue(ico_path.exists(), "assets/kalkan-logo.ico bulunamadı")
        data = ico_path.read_bytes()
        reserved, img_type, count = struct.unpack("<HHH", data[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(img_type, 1)
        self.assertGreaterEqual(count, 6)
        sizes = []
        for idx in range(count):
            offset = 6 + idx * 16
            w, h = data[offset], data[offset + 1]
            sizes.append((256 if w == 0 else w, 256 if h == 0 else h))
        for expected in ((16, 16), (32, 32), (48, 48), (256, 256)):
            self.assertIn(expected, sizes)

    def test_spec_includes_icon_version_info_and_required_hidden_imports(self) -> None:
        spec_text = (PROJECT_ROOT / "Kalkan AI.spec").read_text(encoding="utf-8")
        self.assertIn("icon=['assets/kalkan-logo.ico']", spec_text)
        self.assertIn("version='installer/version_info.txt'", spec_text)
        self.assertIn("PySide6.QtSvg", spec_text)
        self.assertIn("keyring.backends.Windows", spec_text)
        self.assertIn("upx=False", spec_text)
        self.assertIn("console=False", spec_text)

    def test_version_info_file_matches_release_metadata(self) -> None:
        vi_path = PROJECT_ROOT / "installer" / "version_info.txt"
        self.assertTrue(vi_path.exists())
        text = vi_path.read_text(encoding="utf-8")
        ver_match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?", APP_VERSION)
        self.assertIsNotNone(ver_match, f"APP_VERSION geçerli SemVer biçiminde olmalı: {APP_VERSION!r}")
        assert ver_match is not None
        parts = (int(ver_match.group(1)), int(ver_match.group(2)), int(ver_match.group(3)), 0)
        numeric_str = ".".join(str(p) for p in parts)
        self.assertIn(f"filevers={parts}", text)
        self.assertIn(f"prodvers={parts}", text)
        self.assertIn(f"StringStruct('FileVersion', '{numeric_str}')", text)
        self.assertIn("StringStruct('OriginalFilename', 'Kalkan AI.exe')", text)
        self.assertIn(f"StringStruct('ProductVersion', '{APP_VERSION}')", text)

    def test_inno_setup_script_is_turkish_non_admin_and_never_deletes_user_data(self) -> None:
        iss_path = PROJECT_ROOT / "installer" / "KalkanAI.iss"
        self.assertTrue(iss_path.exists())
        raw = iss_path.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "KalkanAI.iss Türkçe karakterler için UTF-8 BOM içermeli")
        text = raw.decode("utf-8-sig")

        self.assertIn('PrivilegesRequired=lowest', text)
        self.assertIn('PrivilegesRequiredOverridesAllowed=dialog', text)
        self.assertIn('compiler:Languages\\Turkish.isl', text)
        self.assertIn('CloseApplications=yes', text)
        self.assertIn('SetupIconFile=..\\assets\\kalkan-logo.ico', text)
        self.assertIn('AppUserModelID: "{#MyAppUserModelId}"', text)
        self.assertIn(APP_USER_MODEL_ID, text)
        self.assertIn('{autodesktop}\\{#MyAppName}', text)
        self.assertIn('{autoprograms}\\{#MyAppName}\\{#MyAppName}', text)
        self.assertIn('{uninstallexe}', text)

        # Veri koruma kuralı: [UninstallDelete] veya DelTree kullanıcı veritabanını ASLA silmemeli
        self.assertNotIn("[UninstallDelete]", text)
        self.assertNotRegex(text, re.compile(r"DelTree\s*\(.*KalkanAI", re.IGNORECASE))
        self.assertNotRegex(text, re.compile(r"DeleteFile\s*\(.*soc_logs", re.IGNORECASE))

    def test_installer_turkish_info_files_document_lm_studio_and_data_safety(self) -> None:
        before = PROJECT_ROOT / "installer" / "INFO_BEFORE_TR.txt"
        after = PROJECT_ROOT / "installer" / "INFO_AFTER_TR.txt"
        for path in (before, after):
            self.assertTrue(path.exists())
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), f"{path.name} UTF-8 BOM içermeli")

        before_text = before.read_text(encoding="utf-8-sig")
        after_text = after.read_text(encoding="utf-8-sig")
        self.assertIn("soc_logs.sqlite3", before_text)
        self.assertIn("YÖNETİCİ YETKİSİ GEREKTİRMEZ", before_text)
        self.assertIn("http://127.0.0.1:1234/v1", after_text)
        self.assertIn("qwen/qwen3.5-9b", after_text)
        self.assertIn("%LOCALAPPDATA%\\KalkanAI\\soc_logs.sqlite3", after_text)

    def test_batch_scripts_use_crlf_and_never_force_admin(self) -> None:
        for name in ("run_kalkan.bat", "build_exe.bat", "build_installer.bat"):
            path = PROJECT_ROOT / name
            self.assertTrue(path.exists(), f"{name} bulunamadı")
            raw = path.read_bytes()
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{name} CRLF satır sonu kullanmalı")
            text = raw.decode("utf-8").lower()
            self.assertNotIn("runas", text, f"{name} yönetici yetkisi zorlamamalı")

    def test_windows_app_user_model_id_and_icon_loader(self) -> None:
        icon = _load_app_icon()
        self.assertFalse(icon.isNull(), "Uygulama simgesi yüklenebilmeli")

        with patch("kalkan_ai.ui.desktop.main_window.sys.platform", "linux"):
            self.assertFalse(_configure_windows_app_id())

        fake_ctypes = MagicMock()
        with patch("kalkan_ai.ui.desktop.main_window.sys.platform", "win32"):
            with patch.dict("sys.modules", {"ctypes": fake_ctypes}):
                self.assertTrue(_configure_windows_app_id("KalkanAI.Test"))
                fake_ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID.assert_called_once_with(
                    "KalkanAI.Test"
                )


if __name__ == "__main__":
    unittest.main()
