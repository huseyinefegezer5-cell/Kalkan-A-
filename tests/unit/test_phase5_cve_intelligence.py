"""PHASE 5 unit tests: NvdClient, CisaKevClient, retry/rate-limit, malformed payloads, TTL, InventoryMatcher."""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import requests

from kalkan_ai.core.schemas import CveRecord, InventoryItem
from kalkan_ai.intelligence import (
    CisaKevApiError,
    CisaKevClient,
    InventoryMatcher,
    NvdApiError,
    NvdClient,
    compare_versions,
    is_timestamp_stale,
    parse_cpe23,
    parse_kev_payload,
    parse_nvd_payload,
)


class Phase5CveIntelligenceUnitTests(unittest.TestCase):
    def test_nvd_payload_parsing_separates_cvss_and_skips_malformed_entries(self):
        payload = {
            "vulnerabilities": [
                "not-a-dict",
                {"cve": {"id": "INVALID-ID"}},
                {
                    "cve": {
                        "id": "CVE-2026-4242",
                        "published": "2026-12-10T00:00:00Z",
                        "lastModified": "2026-12-12T00:00:00Z",
                        "descriptions": [{"lang": "en", "value": "Remote code execution in ExampleApp"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "version": "3.1"}}
                            ]
                        },
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:acme:exampleapp:*:*:*:*:*:*:*:*",
                                                "versionStartIncluding": "2.0.0",
                                                "versionEndExcluding": "2.4.1",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
            ]
        }
        records = parse_nvd_payload(payload)
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["id"], "CVE-2026-4242")
        self.assertEqual(rec["cvss"], {"score": 9.8, "severity": "CRITICAL", "version": "3.1"})
        self.assertEqual(len(rec["affected_products"]), 1)

        with self.assertRaises(NvdApiError):
            parse_nvd_payload({"unexpected": True})
        with self.assertRaises(NvdApiError):
            parse_nvd_payload(["not-a-dict"])

    def test_nvd_rate_limit_429_and_timeout_retry_with_backoff(self):
        delays: list[float] = []
        resp_429 = Mock(status_code=429, headers={"Retry-After": "2"})
        resp_ok = Mock(status_code=200, headers={})
        resp_ok.raise_for_status.return_value = None
        resp_ok.json.return_value = {
            "vulnerabilities": [
                {"cve": {"id": "CVE-2026-1111", "descriptions": [{"lang": "en", "value": "Test"}]}}
            ]
        }
        mock_http = Mock()
        mock_http.get.side_effect = [resp_429, requests.Timeout("timed out"), resp_ok]

        client = NvdClient(
            timeout=10,
            max_retries=2,
            backoff_seconds=0.5,
            http_provider=lambda: mock_http,
            sleep_fn=delays.append,
        )
        records = client.fetch_cves("Test", limit=5)
        self.assertEqual(len(records), 1)
        self.assertEqual(mock_http.get.call_count, 3)
        self.assertEqual(delays, [2.0, 1.0])

        # Exhausted 429 retries raise NvdApiError cleanly
        mock_http_fail = Mock()
        mock_http_fail.get.return_value = Mock(status_code=429, headers={})
        client_fail = NvdClient(
            max_retries=1,
            backoff_seconds=0.1,
            http_provider=lambda: mock_http_fail,
            sleep_fn=lambda _: None,
        )
        with self.assertRaises(NvdApiError):
            client_fail.fetch_cves("Test")

    def test_cisa_kev_parsing_memory_ttl_and_malformed_json(self):
        snap = parse_kev_payload({
            "dateReleased": "2026-12-20",
            "catalogVersion": "2026.12.20",
            "vulnerabilities": [
                {"cveID": "CVE-2026-4242", "dueDate": "2027-01-10", "vendorProject": "Acme"}
            ],
        })
        self.assertIn("CVE-2026-4242", snap.entries)
        self.assertEqual(snap.date_released, "2026-12-20")

        with self.assertRaises(CisaKevApiError):
            parse_kev_payload({"bad": []})

        t = {"now": 100.0}
        resp = Mock(status_code=200, headers={})
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"dateReleased": "2026-12-20", "vulnerabilities": [{"cveID": "CVE-2026-1"}]}
        mock_http = Mock()
        mock_http.get.return_value = resp

        client = CisaKevClient(
            memory_ttl_seconds=60.0,
            max_retries=0,
            http_provider=lambda: mock_http,
            clock_fn=lambda: t["now"],
        )
        s1 = client.fetch_kev()
        self.assertFalse(s1.from_memory_cache)
        t["now"] = 130.0
        s2 = client.fetch_kev()
        self.assertTrue(s2.from_memory_cache)
        self.assertEqual(mock_http.get.call_count, 1)

    def test_ttl_staleness_helper(self):
        base = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
        fresh = (base - timedelta(hours=5)).isoformat()
        stale = (base - timedelta(hours=30)).isoformat()
        self.assertFalse(is_timestamp_stale(fresh, ttl_hours=24, now=base))
        self.assertTrue(is_timestamp_stale(stale, ttl_hours=24, now=base))
        self.assertTrue(is_timestamp_stale("", ttl_hours=24, now=base))

    def test_inventory_matcher_version_ranges_and_non_proof_flag(self):
        self.assertEqual(compare_versions("2.4.0", "2.4.1"), -1)
        self.assertEqual(compare_versions("2.4.1", "2.4.1"), 0)
        self.assertEqual(compare_versions("2.10.0", "2.4.9"), 1)
        cpe = parse_cpe23("cpe:2.3:a:acme:exampleapp:*:*:*:*:*:*:*:*")
        self.assertIsNotNone(cpe)
        self.assertEqual((cpe.vendor, cpe.product), ("acme", "exampleapp"))

        cves = [
            CveRecord(
                cve_id="CVE-2026-4242",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                kev_listed=True,
                kev_due_date="2027-01-10",
                affected_cpes=[
                    {
                        "criteria": "cpe:2.3:a:acme:exampleapp:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.0.0",
                        "versionEndExcluding": "2.4.1",
                    }
                ],
            )
        ]
        inventory = [
            InventoryItem(snapshot_id="s1", captured_at="2026-12-23T00:00:00Z", software_name="ExampleApp", version="2.3.5", publisher="Acme"),
            InventoryItem(snapshot_id="s1", captured_at="2026-12-23T00:00:00Z", software_name="ExampleApp", version="2.5.0", publisher="Acme"),
            InventoryItem(snapshot_id="s1", captured_at="2026-12-23T00:00:00Z", software_name="ExampleApp", version="", publisher="Acme"),
        ]
        matches = InventoryMatcher().match(inventory, cves)
        self.assertEqual(len(matches), 2)
        by_ver = {m.installed_version: m for m in matches}
        self.assertIn("2.3.5", by_ver)
        self.assertNotIn("2.5.0", by_ver)  # Patched version excluded cleanly
        self.assertEqual(by_ver["2.3.5"].match_confidence, "exact_version_range")
        self.assertEqual(by_ver[""].match_confidence, "unverified_version")
        self.assertFalse(by_ver["2.3.5"].definitive_local_proof)
        self.assertTrue(by_ver["2.3.5"].kev_listed)
        self.assertEqual(by_ver["2.3.5"].cvss_score, 9.8)


if __name__ == "__main__":
    unittest.main()
