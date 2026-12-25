"""PHASE 13.2-C (AUD-02) behavioral security tests for Streamlit CSV & JSON exports.

Verifies actual exported CSV (UTF-8-SIG) and JSON (UTF-8) byte outputs:
- Zero leakage of synthetic canary secrets & PII (API key, Bearer, password, OTP, email, IBAN, phone, URL secrets).
- Raw message/email bodies are stripped and never exported, even under unknown nested keys.
- Technical IOCs (SHA-256, IPv4/IPv6, CVE IDs, benign URLs, non-secret query params) remain intact.
- CSV Formula Injection (=, +, -, @ and leading space/tab variations) is neutralized.
- Turkish characters, empty logs, and missing/None fields are handled safely without crashes.
"""
from __future__ import annotations

import csv
import io
import json
import unittest

from kalkan_ai.core.sanitization import redact_sensitive_preview
from kalkan_ai.ui.web.streamlit_app import (
    build_streamlit_csv_bytes,
    build_streamlit_json_bytes,
    redact_export_value,
)
from security_engine import KalkanSecurityEngine


class TestPhase132StreamlitExportSecurity(unittest.TestCase):
    """Behavioral end-to-end tests on real Streamlit CSV/JSON export byte outputs."""

    def test_csv_and_json_exports_mask_all_synthetic_canaries_and_strip_raw_bodies(self) -> None:
        canaries = [
            "SYNTH_CANARY_APIKEY_9911",
            "SYNTH_CANARY_BEARER_8822",
            "SynthCanaryPass77!",
            "482913",
            "canary.user@example.org",
            "TR33 0006 1005 1978 6457 8413 26",
            "0532 987 65 43",
            "CanaryUrlUser",
            "CanaryUrlPass",
            "CanaryTok44",
            "UrlPwd55",
            "UrlKey66",
            "UrlSec77",
            "HAM_EPOSTA_GOVDESI_CANARY_0001",
        ]

        canary_message = (
            "Acil hesap doğrulama: https://CanaryUrlUser:CanaryUrlPass@sahte-giris.xyz/login"
            "?token=CanaryTok44&password=UrlPwd55&api_key=UrlKey66&secret=UrlSec77&lang=tr "
            "api_key=SYNTH_CANARY_APIKEY_9911 Bearer SYNTH_CANARY_BEARER_8822 "
            "parola: SynthCanaryPass77! doğrulama kodu: 482913 "
            "İletişim: canary.user@example.org TR33 0006 1005 1978 6457 8413 26 0532 987 65 43"
        )

        # Exercise the real deterministic triage path used by Streamlit (score >= 60, no LLM network call)
        engine = KalkanSecurityEngine()
        real_result = engine.analyze_message(canary_message)
        # Also simulate an unknown extra key + accidental raw body field to prove defense-in-depth
        real_result["raw_body"] = "HAM_EPOSTA_GOVDESI_CANARY_0001"
        real_result["unknown_nested_field"] = {
            "note": "parola: SynthCanaryPass77! Bearer SYNTH_CANARY_BEARER_8822",
            "body": "HAM_EPOSTA_GOVDESI_CANARY_0001",
        }

        logs = [
            {
                "zaman": "2026-12-24T19:40:00+03:00",
                "modül": "Oltalama",
                "özet": canary_message,  # Intentionally pass unredacted text to verify export-time redaction too
                "durum": real_result["durum"],
                "sonuç": real_result,
                "raw_message": "HAM_EPOSTA_GOVDESI_CANARY_0001",
            }
        ]

        csv_bytes = build_streamlit_csv_bytes(logs)
        json_bytes = build_streamlit_json_bytes(logs)

        csv_text = csv_bytes.decode("utf-8-sig")
        json_text = json_bytes.decode("utf-8")
        parsed_json = json.loads(json_text)

        # 1. Zero raw canary values in EITHER CSV or JSON output
        for canary in canaries:
            self.assertNotIn(canary, csv_text, f"Canary leaked in CSV export: {canary}")
            self.assertNotIn(canary, json_text, f"Canary leaked in JSON export: {canary}")

        # 2. Raw body keys must be stripped structurally from JSON export
        self.assertEqual(len(parsed_json), 1)
        entry = parsed_json[0]
        self.assertNotIn("raw_message", entry)
        self.assertNotIn("raw_body", entry["sonuç"])
        self.assertNotIn("body", entry["sonuç"]["unknown_nested_field"])

        # 3. Redaction markers & benign URL parameter preserved
        self.assertIn("[SECRET-MASKED]", json_text)
        self.assertIn("[USERINFO-MASKED]", json_text)
        self.assertIn("lang=tr", json_text)

    def test_json_and_csv_exports_preserve_technical_iocs_and_turkish_characters(self) -> None:
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ipv4 = "203.0.113.42"
        ipv6 = "2001:db8::1"
        cve_id = "CVE-2024-3094"
        benign_url = "https://www.python.org/downloads/?version=3.15"
        tr_text = "Türkçe güvenlik değerlendirmesi: şüpheli işlem gözlemlendi (ğ, ü, ş, ı, ö, ç)."

        logs = [
            {
                "zaman": "2026-12-24T19:45:00+03:00",
                "modül": "Oltalama",
                "özet": redact_sensitive_preview(f"{tr_text} {cve_id}", max_len=140),
                "durum": "GUVENLI",
                "sonuç": {
                    "durum": "GUVENLI",
                    "risk_skoru": 0,
                    "teknik_analiz": f"{tr_text} Kaynak: {benign_url}",
                    "on_tarama": {
                        "urls": [benign_url],
                        "iocs": {
                            "sha256": [sha256],
                            "ipv4": [ipv4],
                            "ipv6": [ipv6],
                            "cves": [cve_id],
                        },
                    },
                },
            }
        ]

        csv_text = build_streamlit_csv_bytes(logs).decode("utf-8-sig")
        json_text = build_streamlit_json_bytes(logs).decode("utf-8")

        # Turkish characters intact in both CSV and JSON
        self.assertIn("şüpheli işlem", csv_text)
        self.assertIn(tr_text, json_text)

        # Technical IOCs preserved without distortion
        self.assertIn(sha256, json_text)
        self.assertIn(ipv4, json_text)
        self.assertIn(ipv6, json_text)
        self.assertIn(cve_id, json_text)
        self.assertIn(benign_url, json_text)

    def test_csv_export_neutralizes_formula_injection_and_leading_whitespace_variants(self) -> None:
        payloads = [
            "=1+1",
            "+SUM(A1:A2)",
            "-1+2",
            "@SUM(A1:A2)",
            "  =1+1",
            "\t+SUM(A1:A2)",
            " \t -1+2",
            "\t@SUM(A1:A2)",
        ]
        logs = [
            {
                "zaman": "2026-12-24T19:46:00+03:00",
                "modül": "Oltalama",
                "özet": payload,
                "durum": payload,
            }
            for payload in payloads
        ]

        csv_text = build_streamlit_csv_bytes(logs).decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(rows), len(payloads))
        for row in rows:
            self.assertTrue(row["özet"].startswith("'"), f"Unescaped CSV formula in özet: {row['özet']!r}")
            self.assertTrue(row["durum"].startswith("'"), f"Unescaped CSV formula in durum: {row['durum']!r}")

    def test_empty_missing_and_none_fields_export_cleanly_without_error(self) -> None:
        # Empty logs list
        empty_csv = build_streamlit_csv_bytes([]).decode("utf-8-sig")
        self.assertEqual(empty_csv.strip(), "zaman,modül,özet,durum")
        self.assertEqual(json.loads(build_streamlit_json_bytes([]).decode("utf-8")), [])

        # Missing & None fields
        partial_logs = [{"zaman": None, "özet": None, "sonuç": {"extra": None, "nums": [1, 2.5, True]}}]
        csv_rows = list(csv.DictReader(io.StringIO(build_streamlit_csv_bytes(partial_logs).decode("utf-8-sig"))))
        self.assertEqual(len(csv_rows), 1)
        self.assertEqual(csv_rows[0]["özet"], "")

        parsed = json.loads(build_streamlit_json_bytes(partial_logs).decode("utf-8"))
        self.assertEqual(parsed[0]["sonuç"]["nums"], [1, 2.5, True])
        self.assertIsNone(redact_export_value(None))


if __name__ == "__main__":
    unittest.main()
