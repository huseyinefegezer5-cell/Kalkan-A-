"""Offscreen unit tests for FAZ 2 / PAKET 3C: Safe Link Unshortener + SSL Summary & Homograph Detector."""
from __future__ import annotations

import io
import json
import os
import socket
import ssl
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QDialog

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.resources import resource_path
from kalkan_ai.engines.homograph_detector import HomographDetector
from kalkan_ai.intelligence.url_unshortener import (
    MAX_HOPS,
    RedirectHop,
    SafeUrlUnshortener,
    SslCertSummary,
    SsrfBlockedError,
    UnshortenResult,
    parse_ssl_peer_cert,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from kalkan_ai.ui.desktop.widgets.url_inspector_dialog import UrlInspectorDialog
from tests.qt_cleanup import cleanup_qt_widgets


class _FakeSocket:
    """In-memory socket speaking raw HTTP/1.1 responses for zero-network http.client tests."""

    def __init__(self, raw_response: bytes, peer_cert: dict[str, Any] | None = None):
        self._raw_response = raw_response
        self._peer_cert = peer_cert
        self.sent_chunks: list[bytes] = []
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent_chunks.append(bytes(data))

    def makefile(self, mode: str = "rb", *_args: Any, **_kwargs: Any) -> io.BytesIO:
        return io.BytesIO(self._raw_response)

    def getpeercert(self) -> dict[str, Any] | None:
        return self._peer_cert

    def close(self) -> None:
        self.closed = True


class _FakeSSLContext:
    """Strict mock SSLContext recording server_hostname and enforcing check_hostname/CERT_REQUIRED."""

    def __init__(self, *, peer_cert: dict[str, Any] | None = None):
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED
        self.peer_cert = peer_cert
        self.wrapped_calls: list[tuple[Any, str | None]] = []

    def wrap_socket(self, sock: _FakeSocket, *, server_hostname: str | None = None) -> _FakeSocket:
        self.wrapped_calls.append((sock, server_hostname))
        if self.peer_cert is not None:
            sock._peer_cert = self.peer_cert
        return sock


def _http_response(status: int, reason: str, headers: dict[str, str] | None = None) -> bytes:
    lines = [f"HTTP/1.1 {status} {reason}"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    lines.append("Content-Length: 0")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("ascii")


def _dns_entry(ip: str, port: int = 443) -> tuple[Any, ...]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)


class TestPkg3cUrlHomograph(unittest.TestCase):
    """Zero-network deterministic offscreen tests for PAKET 3C."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3c_")
        self.cfg = AppConfig(data_dir=Path(self._tmp.name))
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    def _wait_for(self, predicate, *, timeout_s: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        self.app.processEvents()
        return bool(predicate())

    # 1. Homograph & Punycode Tespiti
    def test_homograph_punycode_cyrillic_greek_and_clean_ascii(self) -> None:
        # Punycode xn-- decoding of Cyrillic 'а' + Latin 'pple.com'
        puny_apple = "аpple.com".encode("idna").decode("ascii")  # U+0430 + pple.com
        self.assertTrue(puny_apple.startswith("xn--"))
        rep_puny = HomographDetector.analyze(f"https://{puny_apple}/login")
        self.assertTrue(rep_puny.is_punycode)
        self.assertFalse(rep_puny.malformed_punycode)
        self.assertTrue(rep_puny.mixed_scripts)
        self.assertIn("Cyrillic", rep_puny.detected_scripts)
        self.assertIn("Latin", rep_puny.detected_scripts)
        self.assertEqual(len(rep_puny.confusable_chars), 1)
        self.assertEqual(rep_puny.confusable_chars[0].index, 0)
        self.assertEqual(rep_puny.confusable_chars[0].code_point, "U+0430")
        self.assertEqual(rep_puny.confusable_chars[0].looks_like, "a")
        self.assertIsNotNone(rep_puny.brand_match)
        assert rep_puny.brand_match is not None
        self.assertEqual(rep_puny.brand_match.target_brand, "apple.com")
        self.assertTrue(rep_puny.brand_match.exact_skeleton_match)
        self.assertEqual(rep_puny.risk_level, "CRITICAL")

        # Direct Unicode mixed Latin + Cyrillic brand spoofing (pаypal.com)
        rep_cyr = HomographDetector.analyze("https://p\u0430ypal.com/signin")
        self.assertTrue(rep_cyr.mixed_scripts)
        self.assertEqual(rep_cyr.confusable_chars[0].code_point, "U+0430")
        self.assertIsNotNone(rep_cyr.brand_match)
        assert rep_cyr.brand_match is not None
        self.assertEqual(rep_cyr.brand_match.target_brand, "paypal.com")
        self.assertEqual(rep_cyr.risk_level, "CRITICAL")

        # Greek homoglyph mixed script (gοοgle.com with Greek omicron U+03BF)
        rep_greek = HomographDetector.analyze("https://g\u03bf\u03bfgle.com/auth")
        self.assertTrue(rep_greek.mixed_scripts)
        self.assertIn("Greek", rep_greek.detected_scripts)
        self.assertEqual(len(rep_greek.confusable_chars), 2)
        self.assertEqual(rep_greek.confusable_chars[0].code_point, "U+03BF")
        self.assertEqual(rep_greek.confusable_chars[0].looks_like, "o")
        self.assertIsNotNone(rep_greek.brand_match)
        assert rep_greek.brand_match is not None
        self.assertEqual(rep_greek.brand_match.target_brand, "google.com")

        # Malformed punycode never raises
        rep_bad = HomographDetector.analyze("https://xn----invalid---punycode---9999999999.example/x")
        self.assertTrue(rep_bad.is_punycode)
        self.assertTrue(rep_bad.malformed_punycode)
        self.assertEqual(rep_bad.risk_level, "HIGH")

        # Innocent ASCII domains produce zero false positives
        for clean_url in ("https://example.com/docs", "https://apple.com/tr", "https://github.com/python"):
            rep_clean = HomographDetector.analyze(clean_url)
            self.assertFalse(rep_clean.is_punycode, clean_url)
            self.assertFalse(rep_clean.mixed_scripts, clean_url)
            self.assertEqual(rep_clean.confusable_chars, (), clean_url)
            self.assertIsNone(rep_clean.brand_match, clean_url)
            self.assertEqual(rep_clean.risk_level, "SAFE", clean_url)

    # 2. SSRF Engel Matrisi
    def test_ssrf_blocks_all_private_local_cgnat_mapped_and_invalid_targets_without_opening_sockets(self) -> None:
        connect_spy = MagicMock(side_effect=AssertionError("Socket MUST NOT be opened for blocked targets!"))
        resolver_spy = MagicMock(return_value=[_dns_entry("93.184.216.34", 80)])
        unshortener = SafeUrlUnshortener(resolver=resolver_spy, connect_fn=connect_spy)

        blocked_urls = (
            "http://127.0.0.1/test",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://172.16.0.5/admin",
            "http://192.168.1.10/router",
            "http://100.64.0.1/cgnat",
            "http://[::1]/local",
            "http://[fc00::1]/ula",
            "http://[fe80::1]/linklocal",
            "http://[::ffff:127.0.0.1]/mapped-loopback",
            "http://[::ffff:169.254.169.254]/mapped-metadata",
            "file:///etc/passwd",
            "http://example.com:8080/test",
            "https://user:pass@example.com/secret",
        )
        for bad_url in blocked_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(SsrfBlockedError):
                    unshortener.unshorten(bad_url)
        connect_spy.assert_not_called()

        # DNS returning a mix of public + private IP must reject the hop before any socket is created
        mixed_dns = MagicMock(return_value=[_dns_entry("93.184.216.34", 443), _dns_entry("127.0.0.1", 443)])
        unshortener_mixed = SafeUrlUnshortener(resolver=mixed_dns, connect_fn=connect_spy)
        with self.assertRaises(SsrfBlockedError):
            unshortener_mixed.unshorten("https://dual-dns.example/path")
        connect_spy.assert_not_called()

    # 3. DNS Rebinding & Sabitlenmiş IP TLS SNI Doğrulaması (+ 405 -> GET Range Fallback)
    def test_pinned_ip_connection_preserves_tls_sni_and_cert_verification(self) -> None:
        connect_calls: list[tuple[tuple[str, int], float]] = []
        fake_cert = {
            "subject": ((("commonName", "short.example"),),),
            "issuer": ((("organizationName", "Demo CA"),), (("commonName", "Demo Root"),)),
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Dec 31 23:59:59 2030 GMT",
            "subjectAltName": (("DNS", "short.example"), ("DNS", "www.short.example")),
        }
        created_contexts: list[_FakeSSLContext] = []
        created_sockets: list[_FakeSocket] = []

        # First call returns 405 Method Not Allowed to HEAD; second call returns 200 OK to GET Range: bytes=0-0
        responses = [
            _http_response(405, "Method Not Allowed"),
            _http_response(200, "OK"),
        ]

        def fake_resolver(host: str, port: int, *_args: Any) -> list[Any]:
            self.assertEqual(host, "short.example")
            return [_dns_entry("93.184.216.34", port)]

        def fake_connect(address: tuple[str, int], timeout: float = 5.0) -> _FakeSocket:
            connect_calls.append((address, timeout))
            sock = _FakeSocket(responses.pop(0), peer_cert=fake_cert)
            created_sockets.append(sock)
            return sock

        def fake_ctx_factory() -> _FakeSSLContext:
            ctx = _FakeSSLContext(peer_cert=fake_cert)
            created_contexts.append(ctx)
            return ctx

        unshortener = SafeUrlUnshortener(
            resolver=fake_resolver,
            connect_fn=fake_connect,
            ssl_context_factory=fake_ctx_factory,
        )
        result = unshortener.unshorten("https://short.example/go")

        # Socket connected directly to pinned validated IP, NOT hostname
        self.assertEqual(len(connect_calls), 2)
        self.assertEqual(connect_calls[0][0], ("93.184.216.34", 443))
        self.assertEqual(connect_calls[1][0], ("93.184.216.34", 443))

        # TLS verification stayed enabled and server_hostname received the original domain (SNI)
        self.assertEqual(len(created_contexts), 2)
        for ctx in created_contexts:
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(ctx.wrapped_calls[0][1], "short.example")

        # First request was HEAD, fallback was GET with Range: bytes=0-0 and Host: short.example
        wire_head = b"".join(created_sockets[0].sent_chunks).decode("ascii", errors="replace")
        wire_get = b"".join(created_sockets[1].sent_chunks).decode("ascii", errors="replace")
        self.assertTrue(wire_head.startswith("HEAD /go HTTP/1.1"))
        self.assertIn("Host: short.example", wire_head)
        self.assertTrue(wire_get.startswith("GET /go HTTP/1.1"))
        self.assertIn("Range: bytes=0-0", wire_get)

        self.assertEqual(result.final_url, "https://short.example/go")
        self.assertEqual(len(result.hops), 1)
        self.assertEqual(result.hops[0].method, "GET")
        self.assertEqual(result.hops[0].status_code, 200)
        self.assertIsNotNone(result.ssl_summary)
        assert result.ssl_summary is not None
        self.assertEqual(result.ssl_summary.subject_cn, "short.example")
        self.assertEqual(result.ssl_summary.san_count, 2)
        self.assertFalse(result.ssl_summary.is_expired)

    # 4. Yönlendirme Zinciri, 2. Hop SSRF Tuzağı, Döngü, Max Hop & SSL Özeti
    def test_redirect_chain_hop_ssrf_loop_max_hops_and_ssl_parsing(self) -> None:
        fake_cert = {
            "subject": ((("commonName", "landing.example"),),),
            "issuer": ((("organizationName", "Trusted Test CA"),),),
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Dec 31 23:59:59 2030 GMT",
            "subjectAltName": (("DNS", "landing.example"),),
        }
        dns_map = {
            "bit.example": "93.184.216.34",
            "landing.example": "93.184.216.35",
        }
        chain_responses = [
            _http_response(301, "Moved Permanently", {"Location": "/step2"}),
            _http_response(302, "Found", {"Location": "https://landing.example/final"}),
            _http_response(200, "OK"),
        ]

        unshortener = SafeUrlUnshortener(
            resolver=lambda h, p, *_: [_dns_entry(dns_map[h], p)],
            connect_fn=lambda addr, timeout=5.0: _FakeSocket(chain_responses.pop(0), peer_cert=fake_cert),
            ssl_context_factory=lambda: _FakeSSLContext(peer_cert=fake_cert),
        )
        res = unshortener.unshorten("http://bit.example/start")
        self.assertEqual(len(res.hops), 3)
        self.assertEqual(res.hops[0].url, "http://bit.example/start")
        self.assertEqual(res.hops[1].url, "http://bit.example/step2")
        self.assertEqual(res.hops[2].url, "https://landing.example/final")
        self.assertEqual(res.final_url, "https://landing.example/final")
        self.assertIsNotNone(res.ssl_summary)
        assert res.ssl_summary is not None
        self.assertEqual(res.ssl_summary.subject_cn, "landing.example")
        self.assertEqual(res.ssl_summary.issuer, "Trusted Test CA")

        # 2nd hop SSRF trap: public hop redirects to cloud metadata IP 169.254.169.254
        ssrf_connect_count = 0

        def ssrf_trap_connect(_addr: tuple[str, int], timeout: float = 5.0) -> _FakeSocket:
            nonlocal ssrf_connect_count
            ssrf_connect_count += 1
            return _FakeSocket(
                _http_response(302, "Found", {"Location": "http://169.254.169.254/latest/meta-data/"})
            )

        trap_unshortener = SafeUrlUnshortener(
            resolver=lambda h, p, *_: [_dns_entry("93.184.216.34", p)],
            connect_fn=ssrf_trap_connect,
        )
        with self.assertRaises(SsrfBlockedError):
            trap_unshortener.unshorten("http://bit.example/trap")
        self.assertEqual(ssrf_connect_count, 1)  # Stopped BEFORE opening a 2nd socket!

        # Infinite redirect loop detection
        loop_responses = [
            _http_response(302, "Found", {"Location": "http://bit.example/b"}),
            _http_response(302, "Found", {"Location": "http://bit.example/a"}),
        ]
        loop_unshortener = SafeUrlUnshortener(
            resolver=lambda h, p, *_: [_dns_entry("93.184.216.34", p)],
            connect_fn=lambda addr, timeout=5.0: _FakeSocket(loop_responses.pop(0)),
        )
        loop_res = loop_unshortener.unshorten("http://bit.example/a")
        self.assertTrue(loop_res.loop_detected)
        self.assertEqual(len(loop_res.hops), 2)

        # Exceeding MAX_HOPS = 6
        hop_counter = 0

        def endless_connect(_addr: tuple[str, int], timeout: float = 5.0) -> _FakeSocket:
            nonlocal hop_counter
            hop_counter += 1
            return _FakeSocket(_http_response(302, "Found", {"Location": f"http://bit.example/h{hop_counter}"}))

        maxhop_unshortener = SafeUrlUnshortener(
            resolver=lambda h, p, *_: [_dns_entry("93.184.216.34", p)],
            connect_fn=endless_connect,
        )
        maxhop_res = maxhop_unshortener.unshorten("http://bit.example/h0")
        self.assertTrue(maxhop_res.max_hops_exceeded)
        self.assertEqual(len(maxhop_res.hops), MAX_HOPS)

        # Direct SSL parser expired cert test
        expired_summary = parse_ssl_peer_cert(
            {
                "subject": ((("commonName", "old.example"),),),
                "issuer": ((("organizationName", "Old CA"),),),
                "notBefore": "Jan  1 00:00:00 2020 GMT",
                "notAfter": "Jan  1 00:00:00 2021 GMT",
                "subjectAltName": (),
            }
        )
        self.assertIsNotNone(expired_summary)
        assert expired_summary is not None
        self.assertTrue(expired_summary.is_expired)

    # 5. Onay Kapısı, Demo Modu ve Çevrimdışı Mod Koruması
    def test_consent_gate_demo_mode_and_offline_mode_block_network_while_homograph_works(self) -> None:
        win = KalkanWindow(config=self.cfg, auto_check_status=False, enable_tray=False)
        self.win = win
        unshorten_mock = MagicMock(
            return_value=UnshortenResult(
                initial_url="https://short.example/go",
                final_url="https://dest.example/landing",
                hops=(
                    RedirectHop(1, "https://short.example/go", 301, "HEAD", "93.184.216.34", "https://dest.example/landing", True),
                    RedirectHop(2, "https://dest.example/landing", 200, "HEAD", "93.184.216.35", "", True),
                ),
                ssl_summary=SslCertSummary("dest.example", "Demo CA", "Jan 1 2025 GMT", "Dec 31 2030 GMT", 1, False, 365),
                stopped_reason="Son hedefe ulaşıldı.",
            )
        )
        win.analysis_tools._unshortener = MagicMock(unshorten=unshorten_mock)

        # A) Declined consent -> zero network calls, homograph still runs
        declined_dlg = MagicMock()
        declined_dlg.exec.return_value = QDialog.DialogCode.Rejected
        declined_dlg.user_consented = False
        win.analysis_tools._consent_dialog_factory = MagicMock(return_value=declined_dlg)

        started = win.analysis_tools.request_url_unshorten("https://short.example/go")
        self.assertFalse(started)
        unshorten_mock.assert_not_called()
        rep = win.analysis_tools.analyze_homograph("https://p\u0430ypal.com")
        self.assertIsNotNone(rep)
        assert rep is not None
        self.assertTrue(rep.mixed_scripts)

        # B) Offline mode -> zero consent dialog, zero network calls, homograph still runs
        win.analysis_tools._consent_dialog_factory.reset_mock()
        self.assertFalse(win.analysis_tools.request_url_unshorten("https://short.example/go", offline_only=True))
        win.analysis_tools._consent_dialog_factory.assert_not_called()
        unshorten_mock.assert_not_called()

        # C) Demo Mode -> zero consent dialog, zero network calls, homograph still runs
        self.assertTrue(win.demo_controller.enter_demo())
        self.assertFalse(win.analysis_tools.request_url_unshorten("https://short.example/go"))
        win.analysis_tools._consent_dialog_factory.assert_not_called()
        unshorten_mock.assert_not_called()
        self.assertIsNotNone(win.analysis_tools.analyze_homograph("https://p\u0430ypal.com"))
        self.assertTrue(win.demo_controller.exit_demo())

        # D) Approved consent -> broker issues & consumes nonce, async unshortener completes
        approved_dlg = MagicMock()
        approved_dlg.exec.return_value = QDialog.DialogCode.Accepted
        approved_dlg.user_consented = True
        win.analysis_tools._consent_dialog_factory = MagicMock(return_value=approved_dlg)

        completed_results: list[UnshortenResult] = []
        win.analysis_tools.unshorten_completed.connect(completed_results.append)
        dlg = win.analysis_tools.open_url_inspector("https://short.example/go")
        self.assertTrue(win.analysis_tools.request_url_unshorten("https://short.example/go"))
        self.assertTrue(self._wait_for(lambda: len(completed_results) == 1))
        unshorten_mock.assert_called_once_with("https://short.example/go")
        self.assertEqual(win.consent_broker.pending_count(), 0)
        self.assertEqual(dlg.hops_table.rowCount(), 2)
        self.assertIn("dest[.]example", dlg.ssl_summary_label.text())

    # 6. UI Sanitization, i18n Paritesi & Offscreen Temizlik
    def test_ui_sanitization_i18n_parity_and_offscreen_cleanup(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertTrue(any(k.startswith("url_inspector.") for k in tr_data))

        dlg = UrlInspectorDialog(tokens=LIGHT_TOKENS, i18n=I18nManager(language="tr"))
        self.assertEqual(dlg.hops_table.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assertEqual(dlg.confusables_table.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assertEqual(dlg.ssl_summary_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(dlg.homograph_summary_label.textFormat(), Qt.TextFormat.PlainText)

        # Feed untrusted BiDi + XSS + control chars in URL & SSL cert fields
        malicious_result = UnshortenResult(
            initial_url="https://evil.example/\u202e<img src=x onerror=alert(1)>\r\n",
            final_url="https://evil.example/final",
            hops=(
                RedirectHop(
                    1,
                    "https://evil.example/\u202e<img src=x onerror=alert(1)>\r\n",
                    200,
                    "HEAD",
                    "93.184.216.34",
                    "",
                    True,
                ),
            ),
            ssl_summary=SslCertSummary(
                subject_cn="evil.example\u202e<b>xss</b>",
                issuer="Untrusted\r\nCA\u200b<script>1</script>",
                not_before="Jan 1 2025 GMT",
                not_after="Dec 31 2030 GMT",
                san_count=1,
                is_expired=False,
                days_remaining=100,
            ),
            stopped_reason="Tamamlandı",
        )
        dlg.show_unshorten_result(malicious_result)
        url_cell = dlg.hops_table.item(0, 3).text()
        self.assertNotIn("\u202e", url_cell)
        self.assertNotIn("\r", url_cell)
        self.assertIn("hxxps://evil[.]example", url_cell)
        ssl_txt = dlg.ssl_summary_label.text()
        self.assertNotIn("\u202e", ssl_txt)
        self.assertNotIn("\u200b", ssl_txt)
        self.assertIn("evil[.]example", ssl_txt)

        # Retranslate TR -> EN -> TR and Dark/Light theme transitions
        dlg.retranslate_ui(I18nManager(language="en"))
        self.assertIn("Safe Link Unshortener", dlg.windowTitle())
        dlg.apply_theme(DARK_TOKENS)
        dlg.retranslate_ui(I18nManager(language="tr"))
        self.assertIn("Güvenli Link Çözücü", dlg.windowTitle())

        cleanup_qt_widgets(dlg)


if __name__ == "__main__":
    unittest.main()
