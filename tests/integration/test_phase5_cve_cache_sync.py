"""PHASE 5 integration tests: SQLite cache persistence, offline fallback, partial KEV outage, TTL, UoW rollback."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from kalkan_ai.core.schemas import CveRecord
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import CveRepository, SettingsRepository
from kalkan_ai.intelligence import CisaKevClient, CveAnalyzer, NvdClient


def _make_nvd_resp(cve_id: str, desc: str, score: float = 8.8, severity: str = "HIGH") -> Mock:
    resp = Mock(status_code=200, headers={})
    resp.raise_for_status.return_value = None
    resp.json.return_value = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "published": "2026-12-15T10:00:00Z",
                    "lastModified": "2026-12-16T10:00:00Z",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": score, "baseSeverity": severity, "version": "3.1"}}
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:vmware:esxi:8.0:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }
    return resp


def _make_kev_resp(cve_ids: list[str], released: str = "2026-12-20") -> Mock:
    resp = Mock(status_code=200, headers={})
    resp.raise_for_status.return_value = None
    resp.json.return_value = {
        "dateReleased": released,
        "catalogVersion": released,
        "vulnerabilities": [
            {
                "cveID": cid,
                "dueDate": "2027-01-15",
                "vulnerabilityName": f"Exploited {cid}",
                "shortDescription": f"KEV description for {cid}",
                "dateAdded": "2026-12-18",
            }
            for cid in cve_ids
        ],
    }
    return resp


class Phase5CveCacheSyncIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase5_cve.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.cve_repo = CveRepository(self.db)
        self.settings_repo = SettingsRepository(self.db)
        self.clock = {"now": datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)}

    def tearDown(self):
        self._tmp.cleanup()

    def _build_analyzer(self, nvd_http: Mock, kev_http: Mock, llm_client=None, ttl_hours: int = 24) -> CveAnalyzer:
        return CveAnalyzer(
            cve_repo=self.cve_repo,
            settings_repo=self.settings_repo,
            nvd_client=NvdClient(max_retries=0, http_provider=lambda: nvd_http, sleep_fn=lambda _: None),
            kev_client=CisaKevClient(max_retries=0, http_provider=lambda: kev_http, sleep_fn=lambda _: None),
            llm_client=llm_client,
            cache_ttl_hours=ttl_hours,
            now_fn=lambda: self.clock["now"],
        )

    def test_live_sync_dedup_resync_and_offline_fallback_preserves_local_cache(self):
        nvd_http = Mock()
        kev_http = Mock()
        nvd_http.get.return_value = _make_nvd_resp("CVE-2026-5001", "VMware ESXi heap overflow", 9.8, "CRITICAL")
        kev_http.get.return_value = _make_kev_resp(["CVE-2026-5001"])

        analyzer = self._build_analyzer(nvd_http, kev_http)

        # 1. Live sync stores CVE + KEV in SQLite
        res1 = analyzer.search_cves("VMware", force_refresh=True)
        self.assertEqual(res1.source_mode, "live")
        self.assertFalse(res1.from_cache)
        self.assertEqual(len(res1.records), 1)
        self.assertTrue(res1.records[0]["kev_listed"])
        self.assertEqual(res1.records[0]["cvss"]["score"], 9.8)
        self.assertFalse(res1.records[0]["kev_local_vulnerability_proof"])
        self.assertEqual(self.cve_repo.count_cached(), 1)
        first_sync_ts = res1.sync_status.last_nvd_sync_at

        # 2. Fresh cache hit serves locally without touching NVD API
        res_cached = analyzer.search_cves("VMware", force_refresh=False)
        self.assertEqual(res_cached.source_mode, "cache")
        self.assertTrue(res_cached.from_cache)
        self.assertFalse(res_cached.is_stale)
        self.assertEqual(nvd_http.get.call_count, 1)

        # 3. Repeat sync of same CVE deduplicates (still 1 row) and preserves existing Turkish summary
        self.cve_repo.update_turkish_summary(
            "CVE-2026-5001",
            {"aciliyet": "Kritik", "etkilenen_urun": "VMware ESXi", "risk_ozeti": "Yığın taşması", "yama_aksiyonu": "Yama uygula"},
        )
        res_resync = analyzer.search_cves("VMware", force_refresh=True)
        self.assertEqual(self.cve_repo.count_cached(), 1)
        self.assertIsNotNone(res_resync.records[0]["turkish_summary"])

        # 4. Advance clock past TTL -> cache becomes stale, then NVD goes offline (timeout/connection error)
        self.clock["now"] += timedelta(hours=30)
        self.assertTrue(analyzer.get_sync_status().is_stale)
        nvd_http.get.side_effect = requests.ConnectionError("No internet connection")

        res_offline = analyzer.search_cves("VMware", force_refresh=False)
        self.assertEqual(res_offline.source_mode, "offline_cache")
        self.assertTrue(res_offline.from_cache)
        self.assertTrue(res_offline.is_stale)
        self.assertEqual(len(res_offline.records), 1)
        self.assertEqual(res_offline.records[0]["id"], "CVE-2026-5001")
        self.assertIn("yerel önbellek", res_offline.warning_tr.lower())
        # Previous cache & last_nvd_sync_at MUST NOT be wiped on API outage!
        self.assertEqual(self.cve_repo.count_cached(), 1)
        self.assertTrue(analyzer.get_sync_status().last_nvd_sync_at >= first_sync_ts)
        self.assertEqual(analyzer.get_sync_status().status, "offline_fallback")

    def test_kev_outage_during_nvd_sync_preserves_previously_confirmed_kev_status(self):
        nvd_http = Mock()
        kev_http = Mock()
        nvd_http.get.return_value = _make_nvd_resp("CVE-2026-6001", "VMware RCE", 9.1, "CRITICAL")
        kev_http.get.return_value = _make_kev_resp(["CVE-2026-6001"])

        analyzer = self._build_analyzer(nvd_http, kev_http)
        analyzer.search_cves("VMware", force_refresh=True)
        self.assertTrue(self.cve_repo.get("CVE-2026-6001").kev_listed)

        # Now CISA KEV fails while NVD succeeds -> existing KEV flag MUST stay True!
        kev_http.get.side_effect = requests.Timeout("CISA KEV timed out")
        res_partial = analyzer.search_cves("VMware", force_refresh=True)
        self.assertEqual(res_partial.source_mode, "live_partial_kev")
        self.assertFalse(res_partial.kev_available)
        self.assertEqual(res_partial.sync_status.status, "partial")
        self.assertTrue(self.cve_repo.get("CVE-2026-6001").kev_listed)
        self.assertEqual(self.cve_repo.get("CVE-2026-6001").kev_due_date, "2027-01-15")
        self.assertEqual(res_partial.records[0]["kev_check"], "cached_confirmed")

    def test_partial_db_write_failure_rolls_back_sync_and_preserves_prior_cache(self):
        # Seed pre-existing cached CVE
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2026-0001",
                description="Existing cached record",
                cvss_score=7.5,
                cvss_severity="HIGH",
                kev_listed=True,
                kev_due_date="2027-01-01",
                cached_at="2026-12-23T10:00:00+00:00",
            )
        )
        nvd_http = Mock()
        kev_http = Mock()
        nvd_http.get.return_value = _make_nvd_resp("CVE-2026-9999", "New record", 9.0, "CRITICAL")
        kev_http.get.return_value = _make_kev_resp(["CVE-2026-9999"])
        analyzer = self._build_analyzer(nvd_http, kev_http)

        orig_upsert = self.cve_repo.upsert

        def fail_on_save_meta(_key, _value):
            raise sqlite3.OperationalError("Simulated DB failure after upsert")

        with patch.object(self.settings_repo, "set", side_effect=fail_on_save_meta):
            with self.assertRaises(sqlite3.OperationalError):
                analyzer.search_cves("New", force_refresh=True)

        # UnitOfWork rolled back CVE-2026-9999 while keeping pre-existing CVE-2026-0001 intact!
        self.assertIsNone(self.cve_repo.get("CVE-2026-9999"))
        self.assertIsNotNone(self.cve_repo.get("CVE-2026-0001"))
        self.assertEqual(self.cve_repo.count_cached(), 1)
        _ = orig_upsert

    def test_turkish_summary_uses_local_llm_once_and_caches_in_sqlite(self):
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2026-7777",
                description="Privilege escalation vulnerability",
                cvss_score=7.8,
                cvss_severity="HIGH",
                cached_at="2026-12-23T11:00:00+00:00",
            )
        )
        mock_llm = Mock()
        mock_llm.chat_json.return_value = {
            "aciliyet": "Yüksek",
            "etkilenen_urun": "Örnek Yazılım",
            "risk_ozeti": "Yetki yükseltme riski.",
            "yama_aksiyonu": "Üretici yamasını doğrulayın.",
        }
        analyzer = self._build_analyzer(Mock(), Mock(), llm_client=mock_llm)

        s1 = analyzer.summarize_cve("CVE-2026-7777")
        s2 = analyzer.summarize_cve("CVE-2026-7777")
        self.assertEqual(mock_llm.chat_json.call_count, 1)
        self.assertEqual(s1, s2)
        self.assertEqual(self.cve_repo.get("CVE-2026-7777").turkish_summary["aciliyet"], "Yüksek")

    def test_sync_kev_catalog_enriches_existing_nvd_record_without_losing_cvss(self):
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2026-8888",
                description="Detailed NVD description",
                cvss_score=8.6,
                cvss_severity="HIGH",
                cvss_version="3.1",
                kev_listed=False,
                cached_at="2026-12-23T09:00:00+00:00",
            )
        )
        kev_http = Mock()
        kev_http.get.return_value = _make_kev_resp(["CVE-2026-8888", "CVE-2026-8889"])
        analyzer = self._build_analyzer(Mock(), kev_http)

        count, status = analyzer.sync_kev_catalog()
        self.assertEqual(count, 2)
        self.assertEqual(status.status, "ok")
        enriched = self.cve_repo.get("CVE-2026-8888")
        self.assertTrue(enriched.kev_listed)
        self.assertEqual(enriched.kev_due_date, "2027-01-15")
        self.assertEqual(enriched.cvss_score, 8.6)
        self.assertEqual(enriched.cvss_severity, "HIGH")


if __name__ == "__main__":
    unittest.main()
