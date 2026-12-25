"""PHASE 3 unit tests: UrlAnalyzer, IP classification, IocEngine extraction, and IocRepository queries."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from kalkan_ai.core.schemas import IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import AnalysisRepository, IocRepository
from kalkan_ai.engines import IocEngine, PhishingEngine, UrlAnalyzer, classify_ip_host


class Phase3UrlAndIocUnitTests(unittest.TestCase):
    def setUp(self):
        self.url_analyzer = UrlAnalyzer()
        self.ioc_engine = IocEngine(url_analyzer=self.url_analyzer)

    def test_url_canonicalization_and_defang_deduplication(self):
        text = (
            "İlk link: HXXPS://WWW.Evil-Site[.]XYZ:443/login?a=1#frag "
            "İkinci link: https://evil-site.xyz/login?a=1. "
            "Portlu link: http://example-test.top:8080/panel/"
        )
        extraction = self.ioc_engine.extract(text)
        url_values = [u.value_norm for u in extraction.urls]
        domain_values = [d.value_norm for d in extraction.domains]

        self.assertIn("https://evil-site.xyz/login?a=1", url_values)
        self.assertEqual(url_values.count("https://evil-site.xyz/login?a=1"), 1)
        self.assertIn("http://example-test.top:8080/panel/", url_values)
        self.assertIn("evil-site.xyz", domain_values)
        self.assertIn("example-test.top", domain_values)
        self.assertTrue(extraction.url_analysis.defanged_url)

    def test_standard_ipv4_and_ipv6_scope_classification(self):
        cases = [
            ("185.199.110.42", True, 4, "public", "185.199.110.42"),
            ("192.168.1.5", True, 4, "private", "192.168.1.5"),
            ("10.0.0.8", True, 4, "private", "10.0.0.8"),
            ("127.0.0.1", True, 4, "loopback", "127.0.0.1"),
            ("169.254.1.1", True, 4, "link_local", "169.254.1.1"),
            ("224.0.0.1", True, 4, "multicast", "224.0.0.1"),
            ("0.0.0.0", True, 4, "reserved", "0.0.0.0"),
            ("::1", True, 6, "loopback", "::1"),
            ("2606:4700:4700:0000:0000:0000:0000:1111", True, 6, "public", "2606:4700:4700::1111"),
            ("fe80::1", True, 6, "link_local", "fe80::1"),
            ("fc00::1", True, 6, "private", "fc00::1"),
        ]
        for raw, valid, ver, scope, expected_canon in cases:
            info = classify_ip_host(raw)
            self.assertEqual(info.is_valid_standard_ip, valid, raw)
            self.assertEqual(info.ip_version, ver, raw)
            self.assertEqual(info.scope, scope, raw)
            self.assertEqual(info.canonical_ip, expected_canon, raw)
            self.assertFalse(info.is_obfuscated_ip, raw)
            self.assertFalse(info.is_invalid_ip, raw)

    def test_obfuscated_and_invalid_ip_forms_are_flagged_not_normalized(self):
        obfuscated_cases = ["0x7f000001", "0xc0.0xa8.0x01.0x01", "2130706433", "0177.0.0.1", "192.168.001.5", "127.1"]
        for raw in obfuscated_cases:
            info = classify_ip_host(raw)
            self.assertFalse(info.is_valid_standard_ip, raw)
            self.assertTrue(info.is_obfuscated_ip, raw)
            self.assertIsNone(info.canonical_ip, raw)
            self.assertEqual(info.scope, "obfuscated", raw)
            self.assertTrue(info.suspicious_reason, raw)

        invalid_cases = ["999.1.2.3", "256.10.1.1", "[::ggg]", "2001:db8:::1"]
        for raw in invalid_cases:
            info = classify_ip_host(raw)
            self.assertFalse(info.is_valid_standard_ip, raw)
            self.assertTrue(info.is_invalid_ip, raw)
            self.assertIsNone(info.canonical_ip, raw)
            self.assertEqual(info.scope, "invalid", raw)
            self.assertTrue(info.suspicious_reason, raw)

    def test_ioc_extraction_covers_urls_domains_ips_and_sha256_without_false_positives(self):
        sample_sha = "a" * 64
        att_sha = "b" * 64
        text = (
            "Toplantı saat 10.00'da, saat 21:58:46 kaydı, tutar 4.850 TL, Python 3.12.1, version 1.2.3.4, dizi 1.2.3.4.5.\n"
            "Saldırgan adresi: hxxps://ptt-kargo[.]top/odeme ve IP: 185.199.110.42. Yerel: 192.168.10.20, IPv6: 2606:4700:4700::1111\n"
            f"Hash: {sample_sha.upper()}\n"
            f"[Attachment-Audit] filename=fatura.pdf.exe | ext=.exe | size=1024B | sha256={att_sha} | risk=DANGEROUS_EXT,DOUBLE_EXT"
        )
        extraction = self.ioc_engine.extract(text)
        domains = {d.value_norm for d in extraction.domains}
        ips = {ip.value_norm: (ip.ip_version, ip.ip_scope) for ip in extraction.ips}
        shas = {s.value_norm for s in extraction.sha256s}

        self.assertEqual(domains, {"ptt-kargo.top"})
        self.assertEqual(
            ips,
            {
                "185.199.110.42": (4, "public"),
                "192.168.10.20": (4, "private"),
                "2606:4700:4700::1111": (6, "public"),
            },
        )
        self.assertNotIn("1.2.3.4", ips)
        self.assertEqual(shas, {sample_sha, att_sha})
        self.assertEqual(extraction.suspicious_formats, ())

    def test_ioc_persistence_correlation_and_readonly_repo_helpers(self):
        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "ioc_test.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            analysis_repo = AnalysisRepository(db)
            ioc_repo = IocRepository(db)

            a1 = analysis_repo.create(
                source_type="manual",
                source_label="SMS-1",
                raw_text_for_hash="https://sahte-odeme.xyz/pay ve https://www.python.org/doc/",
                risk_score=75,
            )
            a2 = analysis_repo.create(
                source_type="manual",
                source_label="SMS-2",
                raw_text_for_hash="hxxps://SAHTE-ODEME[.]XYZ/pay ve 185.199.110.42",
                risk_score=90,
            )

            rep1 = self.ioc_engine.record_and_correlate(
                ioc_repo=ioc_repo,
                analysis_id=a1.id,
                risk_level=RiskLevel.HIGH,
                text="https://sahte-odeme.xyz/pay ve https://www.python.org/doc/",
            )
            self.assertGreaterEqual(rep1.skipped_trusted_count, 1)
            self.assertIsNone(ioc_repo.get_indicator(IocType.DOMAIN, "python.org"))
            self.assertEqual(rep1.recurring, ())

            rep2 = self.ioc_engine.record_and_correlate(
                ioc_repo=ioc_repo,
                analysis_id=a2.id,
                risk_level=RiskLevel.CRITICAL,
                text="hxxps://SAHTE-ODEME[.]XYZ/pay ve 185.199.110.42",
            )
            rec_values = {(r.ioc_type, r.value_norm): (r.seen_count, r.max_risk_level) for r in rep2.recurring}
            self.assertEqual(rec_values[(IocType.DOMAIN, "sahte-odeme.xyz")], (2, RiskLevel.CRITICAL))
            self.assertEqual(rec_values[(IocType.URL, "https://sahte-odeme.xyz/pay")], (2, RiskLevel.CRITICAL))

            # Verify new read-only repository helpers
            dom_rec = ioc_repo.get_indicator(IocType.DOMAIN, "sahte-odeme.xyz")
            self.assertIsNotNone(dom_rec)
            self.assertEqual(dom_rec.seen_count, 2)
            self.assertEqual(dom_rec.max_risk_level, RiskLevel.CRITICAL)

            batch = ioc_repo.lookup_indicators([
                (IocType.DOMAIN, "SAHTE-ODEME.XYZ"),
                (IocType.IP, "185.199.110.42"),
                (IocType.DOMAIN, "nonexistent.invalid"),
            ])
            self.assertEqual(len(batch), 2)

            obs_a2 = ioc_repo.list_observations_for_analysis(a2.id)
            self.assertEqual(len(obs_a2), 3)  # url + domain + ip
            obs_dom = ioc_repo.list_observations_for_indicator(dom_rec.id)
            self.assertEqual(len(obs_dom), 2)
            self.assertEqual(ioc_repo.count_indicators(), 3)

    def test_phishing_engine_prescan_exposes_url_findings_and_iocs(self):
        engine = PhishingEngine()
        scan = engine.prescan("Acil ödeme: hxxps://hgs-borc[.]xyz/odeme IP: 185.199.110.42")
        self.assertEqual(scan["risk_label"], "TEHLIKELI")
        self.assertIn("iocs", scan)
        self.assertIn("url_findings", scan)
        self.assertIn("hgs-borc.xyz", scan["iocs"]["domains"])
        self.assertEqual(scan["iocs"]["ips"][0]["value"], "185.199.110.42")
        self.assertEqual(scan["iocs"]["ips"][0]["scope"], "public")


if __name__ == "__main__":
    unittest.main()
