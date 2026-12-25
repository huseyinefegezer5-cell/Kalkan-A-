"""PHASE 5 security tests: endpoint allowlist, API key log redaction, SQLi, zero schema/OS side effects, floor isolation."""
from __future__ import annotations

import ast
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import requests

from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import CveRepository, SettingsRepository
from kalkan_ai.engines import PhishingEngine
from kalkan_ai.intelligence import (
    CisaKevClient,
    CveAnalyzer,
    NvdApiError,
    NvdClient,
    validate_kev_url,
    validate_nvd_url,
)


class Phase5IntelligenceSecurityTests(unittest.TestCase):
    def test_unauthorized_external_threat_intel_endpoints_are_strictly_rejected(self):
        for bad_nvd in (
            "http://services.nvd.nist.gov/rest/json/cves/2.0",
            "https://api.shodan.io/shodan/host",
            "https://www.virustotal.com/api/v3/files",
            "https://evil-intel.xyz/cves",
        ):
            with self.assertRaises(ValueError, msg=bad_nvd):
                validate_nvd_url(bad_nvd)
            with self.assertRaises(ValueError, msg=bad_nvd):
                NvdClient(base_url=bad_nvd)

        for bad_kev in (
            "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://evil.cisa.gov.attacker.xyz/kev.json",
            "https://api.openai.com/v1/models",
        ):
            with self.assertRaises(ValueError, msg=bad_kev):
                validate_kev_url(bad_kev)
            with self.assertRaises(ValueError, msg=bad_kev):
                CisaKevClient(feed_url=bad_kev)

    def test_nvd_api_key_is_never_leaked_in_errors_logs_or_settings(self):
        secret_key = "NVD-SUPER-SECRET-API-KEY-987654"
        mock_http = Mock()
        mock_http.get.side_effect = requests.ConnectionError(f"Failed request with apiKey={secret_key}")

        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "sec_nvd.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            cve_repo = CveRepository(db)
            settings_repo = SettingsRepository(db)

            nvd_client = NvdClient(
                api_key=secret_key,
                max_retries=0,
                http_provider=lambda: mock_http,
                sleep_fn=lambda _: None,
            )
            with self.assertRaises(NvdApiError) as ctx:
                nvd_client.fetch_cves("openssl")
            self.assertNotIn(secret_key, str(ctx.exception))
            self.assertIn("***", str(ctx.exception))

            analyzer = CveAnalyzer(
                cve_repo=cve_repo,
                settings_repo=settings_repo,
                nvd_client=nvd_client,
                kev_client=CisaKevClient(max_retries=0, http_provider=lambda: Mock()),
            )
            with self.assertLogs("kalkan_ai.intelligence.cve_analyzer", level=logging.WARNING) as log_cap:
                res = analyzer.search_cves("openssl", force_refresh=True)
            joined_logs = "\n".join(log_cap.output)
            self.assertNotIn(secret_key, joined_logs)
            self.assertNotIn(secret_key, res.warning_tr)
            self.assertNotIn(secret_key, res.sync_status.last_error)

    def test_cve_cache_queries_resist_sqli_and_preserve_schema_without_ddl(self):
        root = Path(__file__).resolve().parents[2]
        for path in list((root / "kalkan_ai" / "intelligence").glob("*.py")) + [
            root / "kalkan_ai" / "database" / "repositories" / "cve_repo.py"
        ]:
            src = path.read_text(encoding="utf-8")
            upper = src.upper()
            for ddl in ("CREATE TABLE", "ALTER TABLE", "DROP TABLE", "EXECUTESCRIPT"):
                self.assertNotIn(ddl, upper, str(path))

        with tempfile.TemporaryDirectory() as folder:
            db = DatabaseManager(Path(folder) / "cve_sqli.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            with db.connection() as conn:
                cols_before = [r["name"] for r in conn.execute("PRAGMA table_info(cve_records)").fetchall()]

            cve_repo = CveRepository(db)
            analyzer = CveAnalyzer(cve_repo=cve_repo, settings_repo=SettingsRepository(db))
            sqli = "'; DROP TABLE cve_records; --"
            self.assertIsNone(cve_repo.get(sqli))
            self.assertEqual(cve_repo.search_cached_filtered(sqli, kev_only=True, latest_days=30), [])
            self.assertEqual(analyzer.query_offline_cache(sqli).records, ())
            self.assertFalse(cve_repo.update_turkish_summary(sqli, {"aciliyet": "Test"}))

            with db.connection() as conn:
                cols_after = [r["name"] for r in conn.execute("PRAGMA table_info(cve_records)").fetchall()]
            self.assertEqual(cols_before, cols_after)

    def test_intelligence_package_has_no_os_patching_or_destructive_imports_and_preserves_phishing_floor(self):
        root = Path(__file__).resolve().parents[2]
        forbidden = {"subprocess", "winreg", "ctypes", "shutil", "webbrowser"}
        for path in (root / "kalkan_ai" / "intelligence").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden, str(path))

        # Verify CVE module does not alter message phishing deterministic risk floor
        scan = PhishingEngine().prescan("HGS borcunuz var, hemen ödeyin: https://hgs-borc.xyz/odeme")
        self.assertEqual(scan["risk_label"], "TEHLIKELI")
        self.assertGreaterEqual(scan["risk_score"], 60)


if __name__ == "__main__":
    unittest.main()
