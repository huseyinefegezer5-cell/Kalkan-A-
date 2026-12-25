"""PHASE 12 Wave 2 security & data-privacy regression test suite.

Covers:
- W2-01 (P1): NVD & CISA KEV redirect rejection (`allow_redirects=False`) preventing SSRF bypass & apiKey leakage.
- W2-02 (P1): PySide6 QLabel PlainText enforcement preventing RichText/HTML injection in RiskResultCard & AssistantPage.
- W2-03 (P1): Streamlit session log & export PII redaction parity with Desktop SQLite logs.
- W2-04 (P1): OTP, password, Bearer token, and API key masking in `redact_sensitive_preview`.
- Baseline security invariants: SQL injection resistance, CSV formula neutralization, zero-network URL/phishing analysis,
  attachment path-traversal safety, and endpoint PowerShell allowlist (`shell=False`).
"""
from __future__ import annotations

import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from kalkan_ai.core.sanitization import redact_sensitive_preview, sanitize_csv_cell
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.migrations.runner import MigrationRunner
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.incident_repo import IncidentRepository
from kalkan_ai.endpoint.system_inventory import run_allowlisted_powershell
from kalkan_ai.engines.attachment_analyzer import audit_mime_attachment
from kalkan_ai.engines.phishing_engine import PhishingEngine
from kalkan_ai.intelligence.cisa_kev_client import CisaKevApiError, CisaKevClient
from kalkan_ai.intelligence.nvd_client import NvdApiError, NvdClient
from tests.qt_cleanup import cleanup_qt_widgets


class _FakePart:
    def __init__(self, filename: str, ctype: str = "application/octet-stream", payload: bytes = b"dummy"):
        self._filename = filename
        self._ctype = ctype
        self._payload = payload

    def get_filename(self):
        return self._filename

    def get_content_type(self):
        return self._ctype

    def get_payload(self, decode: bool = False):
        return self._payload if decode else self._payload.decode("latin1")


class TestPhase12Wave2SecurityAudit(unittest.TestCase):
    """Security regression tests for verified PHASE 12 Wave 2 findings and core invariants."""

    def tearDown(self) -> None:
        cleanup_qt_widgets()

    # --- W2-01 (P1): SSRF Redirect Bypass & apiKey Leakage ---
    def test_w2_01_nvd_client_disables_redirects_and_rejects_3xx(self) -> None:
        captured_kwargs: list[dict] = []
        redirect_resp = Mock()
        redirect_resp.status_code = 302
        redirect_resp.headers = {"Location": "https://evil.example/steal-key"}
        redirect_resp.raise_for_status.return_value = None
        redirect_resp.json.return_value = {"vulnerabilities": []}

        mock_http = Mock()

        def fake_get(_url, **kwargs):
            captured_kwargs.append(dict(kwargs))
            return redirect_resp

        mock_http.get.side_effect = fake_get
        secret_key = "SUPER-SECRET-NVD-KEY-999"
        client = NvdClient(api_key=secret_key, max_retries=0, http_provider=lambda: mock_http)

        with self.assertRaises(NvdApiError) as ctx:
            client.fetch_cves("CVE-2024-3094")

        self.assertEqual(len(captured_kwargs), 1)
        self.assertIs(captured_kwargs[0].get("allow_redirects"), False)
        self.assertNotIn(secret_key, str(ctx.exception))
        self.assertNotIn("evil.example", str(ctx.exception))

    def test_w2_01_cisa_kev_client_disables_redirects_and_rejects_3xx(self) -> None:
        captured_kwargs: list[dict] = []
        redirect_resp = Mock()
        redirect_resp.status_code = 301
        redirect_resp.headers = {"Location": "https://attacker.invalid/kev.json"}
        redirect_resp.raise_for_status.return_value = None
        redirect_resp.json.return_value = {"vulnerabilities": []}

        mock_http = Mock()

        def fake_get(_url, **kwargs):
            captured_kwargs.append(dict(kwargs))
            return redirect_resp

        mock_http.get.side_effect = fake_get
        client = CisaKevClient(max_retries=0, http_provider=lambda: mock_http)

        with self.assertRaises(CisaKevApiError) as ctx:
            client.fetch_kev(force_refresh=True)

        self.assertEqual(len(captured_kwargs), 1)
        self.assertIs(captured_kwargs[0].get("allow_redirects"), False)
        self.assertNotIn("attacker.invalid", str(ctx.exception))

    # --- W2-02 (P1): PySide6 QLabel PlainText Enforcement against RichText/HTML Injection ---
    def test_w2_02_pyside6_dynamic_labels_enforce_plaintext_format(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication

        from kalkan_ai.ui.desktop.pages.assistant_page import AssistantPage
        from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        card = RiskResultCard()
        self.assertEqual(card.banner_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(card.category_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(card.method_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(card.action_text.textFormat(), Qt.TextFormat.PlainText)

        payload_html = '<b>SAHTE</b><a href="https://evil.invalid">Tikla</a><img src="http://evil.invalid/x.png">'
        card.set_result(
            {
                "risk_skoru": 85,
                "risk_level": "CRITICAL",
                "durum": "TEHLIKELI",
                "saldiri_kategorisi": payload_html,
                "analiz_yontemi": payload_html,
                "onerilen_aksiyon": payload_html,
                "beyaz_liste_engellendi_gerekce": payload_html,
                "beyaz_liste_eslesmesi": "<script>alert(1)</script>",
                "teknik_analiz": payload_html,
                "tespit_edilen_taktikler": [payload_html],
                "on_tarama": {"flags": [payload_html]},
            }
        )
        # SafeTextView must keep raw HTML escaped and zero-click locked
        self.assertFalse(card.detail_browser.openExternalLinks())
        self.assertFalse(card.detail_browser.openLinks())
        rendered = card.detail_browser.toHtml()
        self.assertNotIn('<a href="https://evil.invalid">', rendered)
        self.assertNotIn('<img src="http://evil.invalid/x.png">', rendered)

        asst = AssistantPage()
        self.assertEqual(asst.meta_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(asst.guard_label.textFormat(), Qt.TextFormat.PlainText)
        card.close()
        asst.close()

    # --- W2-03 (P1): Streamlit Session Logs PII Redaction ---
    def test_w2_03_streamlit_source_uses_redact_sensitive_preview_for_logs(self) -> None:
        st_path = Path(__file__).resolve().parents[2] / "kalkan_ai" / "ui" / "web" / "streamlit_app.py"
        src = st_path.read_text(encoding="utf-8")
        self.assertIn("redact_sensitive_preview", src)
        self.assertNotIn('"özet": subject[:140]', src)

    # --- W2-04 (P1): OTP, Password, Bearer Token, API Key Masking in redact_sensitive_preview ---
    def test_w2_04_redact_sensitive_preview_masks_otp_passwords_and_tokens(self) -> None:
        otp_sample = "Banka doğrulama kodu: 482910 ve OTP: 739104 kimseyle paylaşmayın"
        red_otp = redact_sensitive_preview(otp_sample, max_len=200)
        self.assertNotIn("482910", red_otp)
        self.assertNotIn("739104", red_otp)
        self.assertIn("[OTP-MASKED]", red_otp)

        secret_sample = "Authorization: Bearer sk_live_abc1234567890 api_key=MYSECRETKEY99 parola: VerySecretPass!"
        red_sec = redact_sensitive_preview(secret_sample, max_len=200)
        self.assertNotIn("sk_live_abc1234567890", red_sec)
        self.assertNotIn("MYSECRETKEY99", red_sec)
        self.assertNotIn("VerySecretPass!", red_sec)
        self.assertIn("[SECRET-MASKED]", red_sec)

    # --- Core Security Invariants Verification ---
    def test_sql_injection_payloads_never_corrupt_cve_or_incident_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "sqli_test.sqlite3")
            MigrationRunner(db).migrate(create_backup=False)
            cve_repo = CveRepository(db)
            inc_repo = IncidentRepository(db)

            payloads = [
                "' OR '1'='1",
                "CVE-2024-3094'; DROP TABLE cve_records; --",
                "admin' UNION SELECT sql FROM sqlite_master --",
            ]
            for p in payloads:
                self.assertEqual(cve_repo.search_cached(p), [])
                self.assertIsNone(cve_repo.get(p))
                self.assertIsNone(inc_repo.get(p))
            # Verify tables still intact
            self.assertEqual(cve_repo.count_cached(), 0)
            self.assertEqual(inc_repo.get_status_counts()["total"], 0)

    def test_csv_formula_injection_all_prefixes_and_leading_whitespace(self) -> None:
        for payload in (
            "=CMD|' /C calc'!A0",
            "+SUM(1,2)",
            "-2+3+cmd|' /C calc'!A0",
            "@SUM(1+1)*cmd|' /C calc'!A0",
            "\t=1+1",
            "\r=1+1",
            "   =HYPERLINK(\"http://evil.invalid\")",
            "\n\t+1+1",
        ):
            sanitized = sanitize_csv_cell(payload)
            self.assertTrue(sanitized.startswith("'"), f"Failed to neutralize CSV formula: {payload!r} -> {sanitized!r}")

    def test_url_and_phishing_analysis_make_zero_network_or_dns_calls(self) -> None:
        engine = PhishingEngine()
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("Socket forbidden")), \
             patch.object(requests.Session, "request", side_effect=AssertionError("HTTP forbidden")):
            res = engine.prescan(
                "Acil! Hesabiniz bloke oldu: hxxps://e-devlet-giris[.]xyz/login?u=1 "
                "ve http://user@198.51.100.25/pay.exe"
            )
        self.assertGreaterEqual(res["risk_score"], 60)

    def test_attachment_path_traversal_filename_is_sanitized_in_memory(self) -> None:
        part = _FakePart(r"..\..\Windows\System32\fatura.pdf.exe", "application/x-msdownload", b"MZ\x90\x00")
        audit_line = audit_mime_attachment(part)
        self.assertNotIn("..", audit_line)
        self.assertNotIn("System32", audit_line)
        self.assertIn("fatura.pdf.exe", audit_line)
        self.assertIn("DANGEROUS_EXT", audit_line)
        self.assertIn("DOUBLE_EXT", audit_line)

    def test_endpoint_powershell_rejects_unallowlisted_command_and_uses_shell_false(self) -> None:
        with self.assertRaises(ValueError):
            run_allowlisted_powershell("net_adapters; whoami", platform_name="win32")

        captured: dict = {}

        def fake_runner(argv, **kwargs):
            captured["argv"] = argv
            captured["kwargs"] = kwargs
            proc = Mock()
            proc.returncode = 0
            proc.stdout = b"[]"
            proc.stderr = b""
            return proc

        res = run_allowlisted_powershell("net_adapters", platform_name="win32", runner=fake_runner)
        self.assertEqual(res.status.value, "collected")
        self.assertIs(captured["kwargs"].get("shell"), False)
        self.assertIsInstance(captured["argv"], list)


if __name__ == "__main__":
    unittest.main()
