"""PHASE 12.1 Stage 1 (W2-04) comprehensive masking, IOC-preservation, and idempotency tests.

Uses synthetic dummy placeholders only — zero live credentials, zero network, zero DB access.
"""
from __future__ import annotations

import unittest

from kalkan_ai.core.sanitization import (
    redact_sensitive_preview,
    redact_sensitive_text,
    redact_url_secrets,
)


class TestPhase121Sanitization(unittest.TestCase):
    """Behavioral, false-positive, false-negative, and idempotency tests for W2-04 masking."""

    def test_json_quoted_secrets_masked_without_double_brackets(self) -> None:
        raw = (
            '{"api_key": "dummy_api_val_987654", "password": "DummyPass!2026", '
            '"token": "dummy_tok_123456", "secret": "dummy_sec_abcdef", "user": "analyst"}'
        )
        out = redact_sensitive_text(raw)
        for leaked in ("dummy_api_val_987654", "DummyPass!2026", "dummy_tok_123456", "dummy_sec_abcdef"):
            self.assertNotIn(leaked, out)
        self.assertIn('"api_key": "[SECRET-MASKED]"', out)
        self.assertIn('"password": "[SECRET-MASKED]"', out)
        self.assertIn('"token": "[SECRET-MASKED]"', out)
        self.assertIn('"secret": "[SECRET-MASKED]"', out)
        self.assertIn('"user": "analyst"', out)
        self.assertNotIn("]]", out)
        self.assertEqual(redact_sensitive_text(out), out)

    def test_url_userinfo_user_pass_and_username_only_masked(self) -> None:
        u1 = "Giriş: https://admin:DummyPass99@portal.example.com/login"
        out1 = redact_sensitive_text(u1)
        self.assertNotIn("admin", out1)
        self.assertNotIn("DummyPass99", out1)
        self.assertIn("https://[USERINFO-MASKED]@portal.example.com/login", out1)
        self.assertEqual(redact_sensitive_text(out1), out1)

        u2 = "Panel: https://operator@example.com/panel"
        out2 = redact_sensitive_text(u2)
        self.assertNotIn("operator", out2)
        self.assertIn("https://[USERINFO-MASKED]@example.com/panel", out2)
        self.assertEqual(redact_sensitive_text(out2), out2)

    def test_url_sensitive_query_params_masked_and_normal_params_plus_encoding_preserved(self) -> None:
        raw = (
            "https://app.example.com/cb?redirect=https%3A%2F%2Fapp.example.com%2Fhome%3Fa%3D1"
            "&q=kalkan&page=2&lang=tr&token=dummy_qtok_98765&access_token=dummy_act_12345&api_key=dummy_akey_555"
        )
        out = redact_sensitive_text(raw)
        for leaked in ("dummy_qtok_98765", "dummy_act_12345", "dummy_akey_555"):
            self.assertNotIn(leaked, out)
        # Percent-encoding and normal query params strictly preserved
        self.assertIn("redirect=https%3A%2F%2Fapp.example.com%2Fhome%3Fa%3D1", out)
        self.assertIn("q=kalkan&page=2&lang=tr", out)
        self.assertIn("token=[SECRET-MASKED]", out)
        self.assertIn("access_token=[SECRET-MASKED]", out)
        self.assertIn("api_key=[SECRET-MASKED]", out)
        self.assertNotIn("]]", out)
        self.assertEqual(redact_url_secrets(out), out)
        self.assertEqual(redact_sensitive_text(out), out)

    def test_bearer_jwt_and_prefix_tokens_masked(self) -> None:
        jwt_val = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ghp_val = "ghp_" + ("a1B2c3D4e5" * 4)
        sk_val = "sk-live-dummy1234567890abcdef"
        raw = f"Authorization: Bearer dummy_bearer_token_999 | JWT: {jwt_val} | GH: {ghp_val} | SK: {sk_val}"
        out = redact_sensitive_text(raw)
        for leaked in ("dummy_bearer_token_999", jwt_val, ghp_val, sk_val):
            self.assertNotIn(leaked, out)
        self.assertIn("Bearer [SECRET-MASKED]", out)
        self.assertNotIn("]]", out)
        self.assertEqual(redact_sensitive_text(out), out)

    def test_turkish_and_english_passwords_and_otps_both_orders_masked(self) -> None:
        samples = [
            ("Hesap parolanız: DummyTrPass1 ve şifreniz: DummyTrPass2", ("DummyTrPass1", "DummyTrPass2"), "[SECRET-MASKED]"),
            ("parola: DummyBasePass ve password=DummyEnPass", ("DummyBasePass", "DummyEnPass"), "[SECRET-MASKED]"),
            ("Doğrulama kodunuz: 482910 ve onay kodunuz: 739104", ("482910", "739104"), "[OTP-MASKED]"),
            ("482910 tek kullanımlık doğrulama kodunuz ile giriş yapın", ("482910",), "[OTP-MASKED]"),
            ("654321 verification code expires in 5 minutes", ("654321",), "[OTP-MASKED]"),
            ("Your one-time passcode: 918273", ("918273",), "[OTP-MASKED]"),
        ]
        for raw, secrets, marker in samples:
            out = redact_sensitive_text(raw)
            for sec in secrets:
                self.assertNotIn(sec, out)
            self.assertIn(marker, out)
            self.assertNotIn("]]", out)
            self.assertEqual(redact_sensitive_text(out), out)

    def test_technical_iocs_and_benign_numbers_strictly_preserved(self) -> None:
        # Include a synthetic SHA-256 containing an 11-digit decimal run and 16-digit decimal run to guard TCKN/CARD FPs
        sha_standard = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        sha_decimal_runs = "a12345678901f" + "b1234567890123456c" + ("e" * 33)
        self.assertEqual(len(sha_decimal_runs), 64)

        ioc_samples = [
            "Saldırı kaynakları: 198.51.100.42 ve 2001:db8:85a3::8a2e:370:7334",
            "Hedef sunucu 198.51.100.42:8443 ve 10.0.0.1:443",
            "Kritik zafiyetler: CVE-2024-3094 ve CVE-2025-123456",
            "NVD HTTP 403, HTTP 429, HTTP 503, 200 OK",
            f"Dosya hash: {sha_standard}",
            f"İkinci hash: {sha_decimal_runs}",
            "https://shop.example.com/search?q=kalkan&page=2&lang=tr",
            "Sipariş numarası 202604 ve fatura yılı 2026 için destek kaydı açıldı.",
        ]
        for sample in ioc_samples:
            self.assertEqual(redact_sensitive_text(sample), sample)

    def test_multi_secret_and_preview_backward_compatibility_and_idempotency(self) -> None:
        raw = (
            "Bearer dummy_btok_888999  api_key=dummy_key_112233  parolanız: DummyPass!99  "
            "482910 doğrulama kodunuz  https://user:DummyUrlPass@example.com/a?token=dummy_q_777&page=1  "
            "mail: ali@example.com  IP: 198.51.100.42  CVE-2024-3094"
        )
        out1 = redact_sensitive_text(raw)
        out2 = redact_sensitive_text(out1)
        self.assertEqual(out1, out2)
        self.assertNotIn("]]", out1)
        for leaked in ("dummy_btok_888999", "dummy_key_112233", "DummyPass!99", "482910", "DummyUrlPass", "dummy_q_777"):
            self.assertNotIn(leaked, out1)
        self.assertIn("198.51.100.42", out1)
        self.assertIn("CVE-2024-3094", out1)
        self.assertIn("page=1", out1)
        self.assertIn("a***@example.com", out1)

        # Backward-compatible preview truncation and whitespace collapse
        prev1 = redact_sensitive_preview(raw, max_len=140)
        self.assertLessEqual(len(prev1), 140)
        self.assertTrue(prev1.endswith("…"))
        self.assertEqual(redact_sensitive_preview(prev1, max_len=140), prev1)


if __name__ == "__main__":
    unittest.main()
