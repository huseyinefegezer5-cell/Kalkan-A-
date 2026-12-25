"""PAKET 2B comprehensive unit, security, HTTP, keyring, cache, rollback, and PySide6 UI tests.

Covers all 20 required scenarios with ZERO live network traffic (all HTTP & keyring mocked cleanly,
real SQLite database, real LookupConsentBroker, real offscreen PySide6 widgets).
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import requests

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QLineEdit, QTableWidget

from kalkan_ai.core.config import (
    INSTALLED_THREAT_INTEL_KEYRING_SERVICE,
    AppConfig,
    compute_threat_intel_keyring_service,
)
from kalkan_ai.core.schemas import IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    IncidentRepository,
    IocRepository,
    ThreatIntelRepository,
)
from kalkan_ai.intelligence.consent_broker import (
    MAX_CONSENT_TTL_SECONDS,
    ConsentGrant,
    LookupConsentBroker,
)
from kalkan_ai.intelligence.credential_store import ThreatIntelCredentialStore
from kalkan_ai.intelligence.external_reputation import (
    MAX_JSON_DEPTH,
    MAX_RESPONSE_BYTES,
    ExternalReputationClient,
    ExternalReputationError,
    validate_reputation_url,
)
from kalkan_ai.intelligence.ioc_enrichment_service import IocEnrichmentService
from kalkan_ai.intelligence.offline_feed_importer import OfflineFeedImporter
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.widgets.dialogs import ExternalLookupConsentDialog, ThreatSourceApiKeyDialog
from tests.qt_cleanup import cleanup_qt_widgets

_FAKE_VT_KEY = "VT-SUPER-SECRET-TEST-KEY-9876543210"
_FAKE_ABUSE_KEY = "ABUSE-SUPER-SECRET-TEST-KEY-1234567890"
_SHA256 = "e" * 64


class _FakeHttpResponse:
    """Minimal mock HTTP response supporting status_code, headers, iter_content, and close."""

    def __init__(
        self,
        status_code: int = 200,
        body: bytes | dict[str, Any] = b"{}",
        headers: dict[str, str] | None = None,
    ):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self._raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else bytes(body)
        self.closed = False

    def iter_content(self, chunk_size: int = 16_384):
        for i in range(0, len(self._raw), chunk_size):
            yield self._raw[i : i + chunk_size]

    def close(self) -> None:
        self.closed = True


class _FakeHttpSession:
    """Mock requests.Session recording every GET call (never exposes POST)."""

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def get(self, url: str, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self._handler(url, kwargs)


class _InMemoryKeyring:
    """Deterministic in-memory keyring backend for isolated testing."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def set_password(self, service: str, username: str, password: str) -> None:
        self.store[(service, username)] = password

    def get_password(self, service: str, username: str) -> str | None:
        return self.store.get((service, username))

    def delete_password(self, service: str, username: str) -> None:
        from keyring.errors import PasswordDeleteError

        if (service, username) not in self.store:
            raise PasswordDeleteError("not found")
        del self.store[(service, username)]


def _vt_payload(malicious: int = 5, suspicious: int = 1, harmless: int = 60) -> dict[str, Any]:
    return {
        "data": {
            "id": "test",
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": 4,
                    "timeout": 0,
                },
                "reputation": -12,
                "country": "US",
                "as_owner": "Example ASN",
            },
        }
    }


def _abuse_payload(score: int = 88, reports: int = 14) -> dict[str, Any]:
    return {
        "data": {
            "ipAddress": "203.0.113.10",
            "abuseConfidenceScore": score,
            "totalReports": reports,
            "numDistinctUsers": 9,
            "countryCode": "DE",
            "isp": "Example ISP",
            "usageType": "Data Center",
            "isWhitelisted": False,
        }
    }


class TestPkg2bConsentBroker(unittest.TestCase):
    """Verify broker-side single-use 256-bit nonce, 60s monotonic TTL, and 4-field scope binding."""

    def test_valid_forged_expired_replayed_and_scope_tampered_consents(self) -> None:
        now = [1000.0]
        broker = LookupConsentBroker(clock=lambda: now[0])

        # 1. Valid consent succeeds once, then replay fails
        grant = broker.issue_consent(
            indicator_id=10,
            ioc_type=IocType.IP,
            value_norm="203.0.113.10",
            source_key="virustotal",
            ttl_seconds=999.0,  # MUST be capped at 60s
        )
        self.assertLessEqual(grant.expires_monotonic - 1000.0, MAX_CONSENT_TTL_SECONDS)
        self.assertGreaterEqual(len(grant.nonce), 32)

        broker.consume_consent(
            grant=grant,
            indicator_id=10,
            ioc_type=IocType.IP,
            value_norm="203.0.113.10",
            source_key="virustotal",
        )
        # Replay MUST fail
        with self.assertRaises(PermissionError):
            broker.consume_consent(
                grant=grant,
                indicator_id=10,
                ioc_type=IocType.IP,
                value_norm="203.0.113.10",
                source_key="virustotal",
            )

        # 2. Forged ConsentGrant object (never issued by broker) MUST fail
        forged = ConsentGrant(
            nonce="forged-nonce-1234567890",
            indicator_id=10,
            ioc_type=IocType.IP,
            value_norm="203.0.113.10",
            source_key="virustotal",
            expires_monotonic=999999.0,
        )
        with self.assertRaises(PermissionError):
            broker.consume_consent(
                grant=forged,
                indicator_id=10,
                ioc_type=IocType.IP,
                value_norm="203.0.113.10",
                source_key="virustotal",
            )

        # 3. Expired nonce (>60s) MUST fail
        exp_grant = broker.issue_consent(
            indicator_id=10,
            ioc_type=IocType.IP,
            value_norm="203.0.113.10",
            source_key="virustotal",
        )
        now[0] += 61.0
        with self.assertRaises(PermissionError):
            broker.consume_consent(
                grant=exp_grant,
                indicator_id=10,
                ioc_type=IocType.IP,
                value_norm="203.0.113.10",
                source_key="virustotal",
            )

        # 4. Tampered value_norm, source_key, ioc_type, or indicator_id MUST fail AND burn the nonce
        for field_name, kwargs in (
            ("value_norm", {"indicator_id": 10, "ioc_type": IocType.IP, "value_norm": "198.51.100.9", "source_key": "virustotal"}),
            ("source_key", {"indicator_id": 10, "ioc_type": IocType.IP, "value_norm": "203.0.113.10", "source_key": "abuseipdb"}),
            ("ioc_type", {"indicator_id": 10, "ioc_type": IocType.DOMAIN, "value_norm": "203.0.113.10", "source_key": "virustotal"}),
            ("indicator_id", {"indicator_id": 99, "ioc_type": IocType.IP, "value_norm": "203.0.113.10", "source_key": "virustotal"}),
        ):
            g = broker.issue_consent(
                indicator_id=10,
                ioc_type=IocType.IP,
                value_norm="203.0.113.10",
                source_key="virustotal",
            )
            with self.assertRaises(PermissionError, msg=f"Tampered {field_name} should be rejected"):
                broker.consume_consent(grant=g, **kwargs)
            # Nonce MUST be burned even for original params afterwards
            with self.assertRaises(PermissionError):
                broker.consume_consent(
                    grant=g,
                    indicator_id=10,
                    ioc_type=IocType.IP,
                    value_norm="203.0.113.10",
                    source_key="virustotal",
                )

    def test_issue_consent_rejects_nan_infinity_bool_and_nonpositive_ttl(self) -> None:
        broker = LookupConsentBroker()
        for bad_ttl in (float("nan"), float("inf"), float("-inf"), True, False, 0, -5.0, "60"):
            with self.assertRaises(ValueError, msg=f"Bad TTL {bad_ttl!r} must be rejected"):
                broker.issue_consent(
                    indicator_id=1,
                    ioc_type=IocType.IP,
                    value_norm="203.0.113.10",
                    source_key="virustotal",
                    ttl_seconds=bad_ttl,  # type: ignore[arg-type]
                )

    def test_concurrent_eight_threads_consuming_same_nonce_exactly_one_succeeds(self) -> None:
        broker = LookupConsentBroker()
        grant = broker.issue_consent(
            indicator_id=7,
            ioc_type=IocType.IP,
            value_norm="203.0.113.7",
            source_key="virustotal",
        )
        barrier = threading.Barrier(8)

        def _try_consume(_i: int) -> bool:
            barrier.wait()
            try:
                broker.consume_consent(
                    grant=grant,
                    indicator_id=7,
                    ioc_type=IocType.IP,
                    value_norm="203.0.113.7",
                    source_key="virustotal",
                )
                return True
            except PermissionError:
                return False

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_try_consume, range(8)))
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)


class TestPkg2bExternalReputationAndService(unittest.TestCase):
    """Test HTTP security, headers, limits, VT 404 1h cache, TTL, rollback, score isolation, and keyring."""

    def _setup_env(self, tmp: str, http_handler, *, now_dt: datetime | None = None):
        db = DatabaseManager(Path(tmp) / "pkg2b.sqlite3")
        MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        ioc_repo = IocRepository(db)
        ti_repo = ThreatIntelRepository(db)
        analysis_repo = AnalysisRepository(db)
        incident_repo = IncidentRepository(db)
        broker = LookupConsentBroker()
        fake_http = _FakeHttpSession(http_handler)
        client = ExternalReputationClient(
            consent_broker=broker,
            http_session=fake_http,
            timeout=10.0,
            max_retries=1,
            min_interval_seconds=0.0,
            sleep_fn=lambda _s: None,
        )
        cred_store = ThreatIntelCredentialStore(
            service_name="KalkanAI-ThreatIntel-Test",
            analysis_repo=analysis_repo,
        )
        clock_box = [now_dt or datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)]
        service = IocEnrichmentService(
            db=db,
            ioc_repo=ioc_repo,
            threat_intel_repo=ti_repo,
            analysis_repo=analysis_repo,
            credential_store=cred_store,
            reputation_client=client,
            now_fn=lambda: clock_box[0],
        )
        return db, ioc_repo, ti_repo, analysis_repo, incident_repo, broker, fake_http, cred_store, service, clock_box

    def test_valid_virustotal_and_abuseipdb_lookups_headers_cache_and_force_refresh(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b_ok_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.delete_password", mem_kr.delete_password),
        ):
            def _handler(url: str, _kw: dict):
                if "www.virustotal.com" in url:
                    return _FakeHttpResponse(200, _vt_payload(malicious=6, suspicious=1))
                return _FakeHttpResponse(200, _abuse_payload(score=90, reports=12))

            db, ioc_repo, ti_repo, analysis_repo, _inc_repo, broker, fake_http, cred_store, service, clock_box = (
                self._setup_env(tmp, _handler)
            )
            ti_repo.set_source_enabled("virustotal", True)
            ti_repo.set_source_enabled("abuseipdb", True)
            cred_store.set_api_key("virustotal", _FAKE_VT_KEY)
            cred_store.set_api_key("abuseipdb", _FAKE_ABUSE_KEY)

            ip_ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.10")
            url_ind = ioc_repo.ensure_indicator(ioc_type=IocType.URL, value_norm="https://evil.invalid/login")
            sha_ind = ioc_repo.ensure_indicator(ioc_type=IocType.SHA256, value_norm=_SHA256)

            # 1. VirusTotal IP lookup with x-apikey header (NEVER in URL)
            g1 = broker.issue_consent(
                indicator_id=int(ip_ind.id),
                ioc_type=IocType.IP,
                value_norm=ip_ind.value_norm,
                source_key="virustotal",
            )
            out1 = service.enrich_indicator_external(
                indicator_id=int(ip_ind.id), source_key="virustotal", consent_grant=g1
            )
            self.assertFalse(out1.from_cache)
            self.assertEqual(out1.enrichment["verdict"], "MALICIOUS")
            self.assertEqual(fake_http.calls[0]["headers"]["x-apikey"], _FAKE_VT_KEY)
            self.assertNotIn(_FAKE_VT_KEY, fake_http.calls[0]["url"])
            self.assertFalse(fake_http.calls[0]["allow_redirects"])

            # 2. Fresh cache returned WITHOUT network call or consent
            out1_cached = service.enrich_indicator_external(
                indicator_id=int(ip_ind.id), source_key="virustotal", consent_grant=None
            )
            self.assertTrue(out1_cached.from_cache)
            self.assertEqual(len(fake_http.calls), 1)

            # 3. Force refresh requires NEW consent (None MUST fail with 0 extra HTTP calls)
            with self.assertRaises(PermissionError):
                service.enrich_indicator_external(
                    indicator_id=int(ip_ind.id),
                    source_key="virustotal",
                    consent_grant=None,
                    force_refresh=True,
                )
            self.assertEqual(len(fake_http.calls), 1)

            g_force = broker.issue_consent(
                indicator_id=int(ip_ind.id),
                ioc_type=IocType.IP,
                value_norm=ip_ind.value_norm,
                source_key="virustotal",
            )
            out_forced = service.enrich_indicator_external(
                indicator_id=int(ip_ind.id),
                source_key="virustotal",
                consent_grant=g_force,
                force_refresh=True,
            )
            self.assertFalse(out_forced.from_cache)
            self.assertEqual(len(fake_http.calls), 2)

            # 4. AbuseIPDB IP lookup uses Key header
            g_ab = broker.issue_consent(
                indicator_id=int(ip_ind.id),
                ioc_type=IocType.IP,
                value_norm=ip_ind.value_norm,
                source_key="abuseipdb",
            )
            out_ab = service.enrich_indicator_external(
                indicator_id=int(ip_ind.id), source_key="abuseipdb", consent_grant=g_ab
            )
            self.assertEqual(out_ab.enrichment["verdict"], "MALICIOUS")
            self.assertEqual(fake_http.calls[2]["headers"]["Key"], _FAKE_ABUSE_KEY)
            self.assertNotIn(_FAKE_ABUSE_KEY, fake_http.calls[2]["url"])

            # 5. AbuseIPDB rejects non-IP (URL, SHA256) BEFORE network
            with self.assertRaises(ValueError):
                service.enrich_indicator_external(
                    indicator_id=int(url_ind.id), source_key="abuseipdb", consent_grant=None
                )
            self.assertEqual(len(fake_http.calls), 3)

            # 6. VirusTotal supports URL (GET /api/v3/urls/{b64}) and SHA256 (GET /api/v3/files/{sha})
            for ind in (url_ind, sha_ind):
                g = broker.issue_consent(
                    indicator_id=int(ind.id),
                    ioc_type=ind.ioc_type,
                    value_norm=ind.value_norm,
                    source_key="virustotal",
                )
                service.enrich_indicator_external(
                    indicator_id=int(ind.id), source_key="virustotal", consent_grant=g
                )
            self.assertIn("/api/v3/urls/", fake_http.calls[3]["url"])
            self.assertIn(f"/api/v3/files/{_SHA256}", fake_http.calls[4]["url"])

            # 7. Expired cache is explicitly flagged `is_stale=True`
            clock_box[0] = clock_box[0] + timedelta(hours=25)
            summary = service.get_indicator_intel_summary(int(ip_ind.id))
            assert summary is not None
            self.assertTrue(all(e["is_stale"] for e in summary.external_enrichments))

            # 8. Verify API keys NEVER appear anywhere in SQLite database file
            db_raw_bytes = (Path(tmp) / "pkg2b.sqlite3").read_bytes()
            self.assertNotIn(_FAKE_VT_KEY.encode("utf-8"), db_raw_bytes)
            self.assertNotIn(_FAKE_ABUSE_KEY.encode("utf-8"), db_raw_bytes)
            _ = (db, analysis_repo)

    def test_virustotal_404_cached_as_unknown_for_1_hour_and_not_benign(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b_404_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
        ):
            _db, ioc_repo, ti_repo, _ar, _ir, broker, _http, cred_store, service, clock_box = self._setup_env(
                tmp, lambda _u, _kw: _FakeHttpResponse(404, {"error": {"code": "NotFoundError"}})
            )
            ti_repo.set_source_enabled("virustotal", True)
            cred_store.set_api_key("virustotal", _FAKE_VT_KEY)
            ind = ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="unseen-domain.example")
            g = broker.issue_consent(
                indicator_id=int(ind.id),
                ioc_type=IocType.DOMAIN,
                value_norm=ind.value_norm,
                source_key="virustotal",
            )
            out = service.enrich_indicator_external(
                indicator_id=int(ind.id), source_key="virustotal", consent_grant=g
            )
            self.assertEqual(out.enrichment["verdict"], "UNKNOWN")
            self.assertTrue(out.not_found)
            self.assertIn("zararsızlık kanıtı değildir", out.enrichment["summary"])

            # Fresh at +59 minutes, stale at +61 minutes (1 hour TTL)
            clock_box[0] = clock_box[0] + timedelta(minutes=59)
            _, fresh_59 = service.get_cached_enrichment(int(ind.id), "virustotal")
            self.assertTrue(fresh_59)
            clock_box[0] = clock_box[0] + timedelta(minutes=2)
            _, fresh_61 = service.get_cached_enrichment(int(ind.id), "virustotal")
            self.assertFalse(fresh_61)

    def test_http_security_redirects_wrong_host_timeout_429_bad_json_oversized_and_cache_preserved(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b_http_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
        ):
            # 1. Host allowlist & HTTPS enforcement
            with self.assertRaises(ValueError):
                validate_reputation_url("http://www.virustotal.com/api/v3/ip_addresses/1.1.1.1")
            with self.assertRaises(ValueError):
                validate_reputation_url("https://evil.invalid/api/v3/ip_addresses/1.1.1.1")
            with self.assertRaises(ValueError):
                validate_reputation_url("https://user:pass@www.virustotal.com/api/v3/ip_addresses/1.1.1.1")

            mode = ["ok"]

            def _handler(_url: str, _kw: dict):
                if mode[0] == "ok":
                    return _FakeHttpResponse(200, _vt_payload(malicious=4))
                if mode[0] == "redirect":
                    return _FakeHttpResponse(302, b"", headers={"Location": "https://evil.invalid"})
                if mode[0] == "timeout":
                    raise requests.Timeout(f"timeout leaking {_FAKE_VT_KEY}")
                if mode[0] == "429":
                    return _FakeHttpResponse(429, b'{"error": "rate limit"}')
                if mode[0] == "401":
                    return _FakeHttpResponse(401, b'{"error": "bad key"}')
                if mode[0] == "bad_json":
                    return _FakeHttpResponse(200, b"{not valid json")
                if mode[0] == "deep_json":
                    deep: Any = {"x": 1}
                    for _ in range(MAX_JSON_DEPTH + 3):
                        deep = {"n": deep}
                    return _FakeHttpResponse(200, deep)
                if mode[0] == "oversized":
                    return _FakeHttpResponse(200, b"x" * (MAX_RESPONSE_BYTES + 1024))
                return _FakeHttpResponse(200, _vt_payload())

            _db, ioc_repo, ti_repo, _ar, _ir, broker, _http, cred_store, service, _clock = self._setup_env(
                tmp, _handler
            )
            ti_repo.set_source_enabled("virustotal", True)
            cred_store.set_api_key("virustotal", _FAKE_VT_KEY)
            ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.44")

            # Seed initial valid cache
            g_ok = broker.issue_consent(
                indicator_id=int(ind.id), ioc_type=IocType.IP, value_norm=ind.value_norm, source_key="virustotal"
            )
            service.enrich_indicator_external(indicator_id=int(ind.id), source_key="virustotal", consent_grant=g_ok)

            # Every error mode MUST raise ExternalReputationError, NEVER leak API key, and PRESERVE cache!
            for err_mode in ("redirect", "timeout", "429", "401", "bad_json", "deep_json", "oversized"):
                mode[0] = err_mode
                g_err = broker.issue_consent(
                    indicator_id=int(ind.id),
                    ioc_type=IocType.IP,
                    value_norm=ind.value_norm,
                    source_key="virustotal",
                )
                with self.assertRaises(ExternalReputationError) as ctx:
                    service.enrich_indicator_external(
                        indicator_id=int(ind.id),
                        source_key="virustotal",
                        consent_grant=g_err,
                        force_refresh=True,
                    )
                self.assertNotIn(_FAKE_VT_KEY, str(ctx.exception))
                src_after = ti_repo.get_source("virustotal")
                assert src_after is not None
                self.assertNotIn(_FAKE_VT_KEY, src_after["last_error_summary"])
                # Existing cache row is strictly preserved on error!
                cached_row = ti_repo.get_enrichment(int(ind.id), "virustotal")
                self.assertIsNotNone(cached_row)
                assert cached_row is not None
                self.assertEqual(cached_row["verdict"], "MALICIOUS")

    def test_missing_api_key_disabled_source_audit_rollback_and_score_and_feed_isolation(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b_iso_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.delete_password", mem_kr.delete_password),
        ):
            db, ioc_repo, ti_repo, analysis_repo, inc_repo, broker, fake_http, cred_store, service, _clock = (
                self._setup_env(tmp, lambda _u, _kw: _FakeHttpResponse(200, _vt_payload(malicious=8)))
            )
            ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.50")

            # 1. Disabled source + missing key -> no error on read-only check; PermissionError on lookup
            self.assertFalse(cred_store.has_api_key("virustotal"))
            with self.assertRaises(PermissionError):
                service.enrich_indicator_external(
                    indicator_id=int(ind.id), source_key="virustotal", consent_grant=None
                )
            self.assertEqual(len(fake_http.calls), 0)

            # 2. Enabled source + missing key -> ValueError, 0 HTTP calls
            ti_repo.set_source_enabled("virustotal", True)
            with self.assertRaises(ValueError):
                service.enrich_indicator_external(
                    indicator_id=int(ind.id), source_key="virustotal", consent_grant=None
                )
            self.assertEqual(len(fake_http.calls), 0)

            # 3. Audit failure -> full SQLite rollback (zero enrichment row committed)
            cred_store.set_api_key("virustotal", _FAKE_VT_KEY)
            g_rb = broker.issue_consent(
                indicator_id=int(ind.id), ioc_type=IocType.IP, value_norm=ind.value_norm, source_key="virustotal"
            )
            with patch.object(analysis_repo, "log_audit", side_effect=RuntimeError("simulated audit failure")):
                with self.assertRaisesRegex(RuntimeError, "simulated audit failure"):
                    service.enrich_indicator_external(
                        indicator_id=int(ind.id), source_key="virustotal", consent_grant=g_rb
                    )
            self.assertIsNone(ti_repo.get_enrichment(int(ind.id), "virustotal"))

            # 4. Offline feed & deterministic incident score remain completely isolated from external lookup
            inc = inc_repo.create(source="Test", risk_score=35, summary="Orta risk", risk_level=RiskLevel.MEDIUM)
            feed_csv = Path(tmp) / "local_feed.csv"
            feed_csv.write_text("ioc_type,value,verdict,summary\nip,203.0.113.50,BENIGN,Yerel izin listesi\n", encoding="utf-8")
            OfflineFeedImporter(
                db=db, ioc_repo=ioc_repo, threat_intel_repo=ti_repo, analysis_repo=analysis_repo
            ).import_file(feed_csv)

            g_ok = broker.issue_consent(
                indicator_id=int(ind.id), ioc_type=IocType.IP, value_norm=ind.value_norm, source_key="virustotal"
            )
            service.enrich_indicator_external(indicator_id=int(ind.id), source_key="virustotal", consent_grant=g_ok)

            # Incident risk_score UNCHANGED (final_score = det_score)
            inc_after = inc_repo.get(inc.id)
            assert inc_after is not None
            self.assertEqual(inc_after.risk_score, 35)
            self.assertEqual(inc_after.risk_level, RiskLevel.MEDIUM)

            # Offline feed entry (BENIGN) and external enrichment (MALICIOUS) kept strictly separate
            intel = service.get_indicator_intel_summary(int(ind.id))
            assert intel is not None
            self.assertEqual(len(intel.offline_feed_entries), 1)
            self.assertEqual(intel.offline_feed_entries[0]["verdict"], "BENIGN")
            self.assertEqual(len(intel.external_enrichments), 1)
            self.assertEqual(intel.external_enrichments[0]["verdict"], "MALICIOUS")

            # 5. Credential delete logs secret-free audit
            cred_store.delete_api_key("virustotal")
            self.assertFalse(cred_store.has_api_key("virustotal"))
            key_audits = analysis_repo.list_audit_logs_for_target("threat_source", "virustotal")
            actions = [a["action"] for a in key_audits]
            self.assertIn("threat_source_api_key_updated", actions)
            self.assertIn("threat_source_api_key_deleted", actions)

    def test_portable_keyring_isolation_and_direct_client_without_broker_rejected(self) -> None:
        svc_a = compute_threat_intel_keyring_service(Path("C:/PortableA/data"), is_portable=True)
        svc_b = compute_threat_intel_keyring_service(Path("C:/PortableB/data"), is_portable=True)
        self.assertTrue(svc_a.startswith("KalkanAI-ThreatIntel-Portable-"))
        self.assertNotEqual(svc_a, svc_b)
        self.assertNotEqual(svc_a, INSTALLED_THREAT_INTEL_KEYRING_SERVICE)

        with self.assertRaises(ValueError):
            ExternalReputationClient(consent_broker=None)  # type: ignore[arg-type]

    def test_default_http_session_trust_env_false_and_thread_safe_singleton(self) -> None:
        broker = LookupConsentBroker()
        client = ExternalReputationClient(consent_broker=broker)
        barrier = threading.Barrier(8)

        def _get_session(_i: int) -> int:
            barrier.wait()
            sess = client.http
            self.assertFalse(sess.trust_env)
            return id(sess)

        with ThreadPoolExecutor(max_workers=8) as pool:
            session_ids = list(pool.map(_get_session, range(8)))
        self.assertEqual(len(set(session_ids)), 1)

    def test_retry_reapplies_rate_limit(self) -> None:
        broker = LookupConsentBroker()
        attempts = [0]
        sleeps: list[float] = []
        now = [100.0]

        def _sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        def _handler(_url: str, _kw: dict):
            attempts[0] += 1
            if attempts[0] == 1:
                return _FakeHttpResponse(503, b"service unavailable")
            return _FakeHttpResponse(200, _vt_payload(malicious=2))

        client = ExternalReputationClient(
            consent_broker=broker,
            http_session=_FakeHttpSession(_handler),
            max_retries=1,
            min_interval_seconds=2.5,
            sleep_fn=_sleep,
            clock_fn=lambda: now[0],
        )
        grant = broker.issue_consent(
            indicator_id=5,
            ioc_type=IocType.IP,
            value_norm="203.0.113.5",
            source_key="virustotal",
        )
        res = client.lookup(
            indicator_id=5,
            ioc_type=IocType.IP,
            value_norm="203.0.113.5",
            source_key="virustotal",
            consent_grant=grant,
            api_key=_FAKE_VT_KEY,
        )
        self.assertEqual(attempts[0], 2)
        self.assertEqual(res.verdict, "SUSPICIOUS")
        # Backoff (1.0s) + rate-limit remainder (1.5s) on retry -> >= 2 sleep calls totaling >= 2.5s
        self.assertGreaterEqual(len(sleeps), 2)
        self.assertGreaterEqual(sum(sleeps), 2.5)

    def test_credential_store_compensates_on_audit_failure_and_surfaces_compensation_error(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b1_cred_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.delete_password", mem_kr.delete_password),
        ):
            db = DatabaseManager(Path(tmp) / "cred.sqlite3")
            MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            analysis_repo = AnalysisRepository(db)
            store = ThreatIntelCredentialStore(service_name="KalkanAI-TI-Comp", analysis_repo=analysis_repo)

            # Seed an initial key
            store.set_api_key("virustotal", "OLD-SECRET-KEY-1111")
            self.assertEqual(store.masked_key_hint("virustotal"), "Tanımlı (••••1111)")

            # 1. Audit failure during set_api_key -> keyring MUST revert to OLD-SECRET-KEY-1111
            with patch.object(analysis_repo, "log_audit", side_effect=RuntimeError("audit write failed")):
                with self.assertRaisesRegex(RuntimeError, "geri alındı"):
                    store.set_api_key("virustotal", _FAKE_VT_KEY)
            self.assertEqual(store.get_api_key("virustotal"), "OLD-SECRET-KEY-1111")
            self.assertEqual(store.masked_key_hint("virustotal"), "Tanımlı (••••1111)")

            # 2. Audit failure during delete_api_key -> keyring MUST restore OLD-SECRET-KEY-1111
            with patch.object(analysis_repo, "log_audit", side_effect=RuntimeError("delete audit failed")):
                with self.assertRaisesRegex(RuntimeError, "geri alındı"):
                    store.delete_api_key("virustotal")
            self.assertEqual(store.get_api_key("virustotal"), "OLD-SECRET-KEY-1111")

            # 3. Compensation itself fails -> explicit error raised (never swallowed, zero secret leak)
            from keyring.errors import KeyringError

            call_cnt = [0]

            def _set_then_fail(svc: str, usr: str, pwd: str) -> None:
                call_cnt[0] += 1
                if call_cnt[0] == 1:
                    mem_kr.set_password(svc, usr, pwd)
                else:
                    raise KeyringError("simulated keyring restore failure")

            with (
                patch("kalkan_ai.intelligence.credential_store.keyring.set_password", _set_then_fail),
                patch.object(analysis_repo, "log_audit", side_effect=RuntimeError("audit boom")),
            ):
                with self.assertRaisesRegex(RuntimeError, "telafi") as ctx:
                    store.set_api_key("virustotal", _FAKE_VT_KEY)
            self.assertNotIn(_FAKE_VT_KEY, str(ctx.exception))
            self.assertNotIn("OLD-SECRET-KEY-1111", str(ctx.exception))

    def test_concurrent_same_ioc_provider_prevents_duplicate_http_request(self) -> None:
        mem_kr = _InMemoryKeyring()
        with (
            tempfile.TemporaryDirectory(prefix="kalkan_2b1_inflight_") as tmp,
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
        ):
            entered = threading.Event()
            release = threading.Event()

            def _slow_handler(_url: str, _kw: dict):
                entered.set()
                release.wait(timeout=3.0)
                return _FakeHttpResponse(200, _vt_payload(malicious=4))

            _db, ioc_repo, ti_repo, _ar, _ir, broker, fake_http, cred_store, service, _clock = self._setup_env(
                tmp, _slow_handler
            )
            ti_repo.set_source_enabled("virustotal", True)
            cred_store.set_api_key("virustotal", _FAKE_VT_KEY)
            ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.66")

            g1 = broker.issue_consent(
                indicator_id=int(ind.id), ioc_type=IocType.IP, value_norm=ind.value_norm, source_key="virustotal"
            )
            g2 = broker.issue_consent(
                indicator_id=int(ind.id), ioc_type=IocType.IP, value_norm=ind.value_norm, source_key="virustotal"
            )

            outcomes = []
            errors = []

            def _run(grant):
                try:
                    outcomes.append(
                        service.enrich_indicator_external(
                            indicator_id=int(ind.id), source_key="virustotal", consent_grant=grant
                        )
                    )
                except Exception as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=_run, args=(g1,))
            t2 = threading.Thread(target=_run, args=(g2,))
            t1.start()
            self.assertTrue(entered.wait(timeout=2.0))
            t2.start()
            threading.Event().wait(0.05)
            release.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(outcomes), 2)
            # Only ONE outbound HTTP call made; second thread served from fresh cache!
            self.assertEqual(len(fake_http.calls), 1)
            self.assertEqual(sorted(o.from_cache for o in outcomes), [False, True])


class TestPkg2bDesktopUiAndIsolation(unittest.TestCase):
    """Offscreen PySide6 tests for consent dialog, API key dialog, AlertsPage intel panel, and LLM isolation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg2b_ui_")
        self.config = AppConfig(data_dir=Path(self._tmp.name) / "data")
        self.window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)

    def tearDown(self) -> None:
        win = getattr(self, "window", None)
        self.window = None
        cleanup_qt_widgets(win)
        self._tmp.cleanup()

    def test_soc_assistant_and_analysis_service_have_zero_external_lookup_access(self) -> None:
        self.assertFalse(hasattr(self.window.soc_toolbox, "ioc_enrichment_service"))
        self.assertFalse(hasattr(self.window.soc_toolbox, "consent_broker"))
        self.assertFalse(hasattr(self.window.soc_toolbox, "external_reputation_client"))
        self.assertFalse(hasattr(self.window.soc_assistant, "consent_broker"))
        self.assertFalse(hasattr(self.window.analysis_service, "external_reputation_client"))
        self.assertFalse(hasattr(self.window.analysis_service, "consent_broker"))

    def test_consent_dialog_and_api_key_dialog_ui_safety(self) -> None:
        dlg = ExternalLookupConsentDialog(
            ioc_type="url",
            value_norm="https://evil.invalid/login",
            provider_name="VirusTotal API v3",
            target_host="www.virustotal.com",
            has_fresh_cache=True,
        )
        self.assertEqual(dlg.details_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertIn("hxxps://evil[.]invalid/login", dlg.details_label.text())
        self.assertNotIn("https://", dlg.details_label.text())
        self.assertFalse(dlg.confirm_btn.isEnabled())
        dlg.confirm_cb.setChecked(True)
        self.assertTrue(dlg.confirm_btn.isEnabled())
        dlg.close()

        key_dlg = ThreatSourceApiKeyDialog(
            source_key="virustotal",
            display_name="VirusTotal API v3",
            masked_hint="Tanımlı (••••1234)",
            has_key=True,
        )
        self.assertEqual(key_dlg.key_input.echoMode(), QLineEdit.EchoMode.Password)
        self.assertEqual(key_dlg.status_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(key_dlg.save_btn.isEnabled())
        key_dlg.key_input.setText("new-secret-key")
        self.assertTrue(key_dlg.save_btn.isEnabled())
        key_dlg.close()

    def test_alerts_page_enrichment_panel_separates_offline_and_external_and_clears_on_switch(self) -> None:
        page = self.window.alerts_page
        # All tables remain read-only
        for tbl in page.findChildren(QTableWidget):
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assertEqual(page.ioc_intel_header.textFormat(), Qt.TextFormat.PlainText)

        # Create incident with domain IOC -> AbuseIPDB button MUST stay disabled, VT enabled
        inc = self.window.incident_repo.create(source="Phish", risk_score=80, summary="Olay", risk_level=RiskLevel.CRITICAL)
        dom = self.window.ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="evil.invalid")
        self.window.incident_repo.link_indicator(incident_id=inc.id, indicator_id=int(dom.id), evidence_source="test")
        self.window._reload_all_views()
        self.window.alerts_page.select_incident_by_id(inc.id)
        page.ioc_evidence_table.selectRow(0)
        page._on_ioc_evidence_selected()

        self.assertTrue(page.enrich_vt_btn.isEnabled())
        self.assertFalse(page.enrich_abuseipdb_btn.isEnabled())

        # Render separated local feed vs stale external enrichment
        page.set_ioc_intel(
            int(dom.id),
            offline_feed_entries=[{"feed_name": "feed_a.csv", "verdict": "BENIGN", "confidence": 0.8, "summary": "Temiz"}],
            external_enrichments=[
                {
                    "display_name": "VirusTotal API v3",
                    "verdict": "MALICIOUS",
                    "confidence": 0.9,
                    "is_stale": True,
                    "updated_at": "2026-01-01T00:00:00+00:00",
                    "summary": "<b>VT</b> https://evil.invalid",
                }
            ],
        )
        self.assertEqual(page.ioc_local_feed_table.rowCount(), 1)
        self.assertEqual(page.ioc_external_enrich_table.rowCount(), 1)
        cache_item = page.ioc_external_enrich_table.item(0, 3)
        sum_item = page.ioc_external_enrich_table.item(0, 5)
        assert cache_item is not None and sum_item is not None
        self.assertEqual(cache_item.text(), "Eski Önbellek")
        self.assertIn("hxxps://evil[.]invalid", sum_item.text())
        self.assertNotIn("<b>", sum_item.toolTip())

        # Clear on incident switch -> tables and buttons reset
        page.clear_incident_evidence()
        self.assertEqual(page.ioc_local_feed_table.rowCount(), 0)
        self.assertEqual(page.ioc_external_enrich_table.rowCount(), 0)
        self.assertFalse(page.enrich_vt_btn.isEnabled())

    def test_cve_page_sources_tab_shows_api_key_column_and_manages_button_state(self) -> None:
        cve_page = self.window.cve_page
        self.assertEqual(cve_page.sources_table.columnCount(), 7)
        # Find virustotal row (requires_api_key=True) vs offline_feed row (requires_api_key=False)
        vt_row = next(i for i, s in enumerate(cve_page._threat_sources) if s["source_key"] == "virustotal")
        off_row = next(i for i, s in enumerate(cve_page._threat_sources) if s["source_key"] == "offline_feed")

        cve_page._on_source_row_clicked(off_row, 0)
        self.assertFalse(cve_page.manage_api_key_button.isEnabled())
        cve_page._on_source_row_clicked(vt_row, 0)
        self.assertTrue(cve_page.manage_api_key_button.isEnabled())

    def test_stale_response_rejected_after_incident_switch_and_after_cve_selection(self) -> None:
        from kalkan_ai.core.schemas import CveRecord

        page = self.window.alerts_page
        inc1 = self.window.incident_repo.create(source="Phish1", risk_score=80, summary="Olay 1", risk_level=RiskLevel.CRITICAL)
        inc2 = self.window.incident_repo.create(source="Phish2", risk_score=70, summary="Olay 2", risk_level=RiskLevel.HIGH)
        ioc1 = self.window.ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.11")
        self.window.incident_repo.link_indicator(incident_id=inc1.id, indicator_id=int(ioc1.id), evidence_source="test")
        self.window.cve_repo.upsert(CveRecord(cve_id="CVE-2024-3094", description="XZ"))
        self.window.incident_repo.link_cve(incident_id=inc1.id, cve_id="CVE-2024-3094", evidence_source="test")
        self.window._reload_all_views()

        # Select inc1 -> select IOC row -> capture generation
        page.select_incident_by_id(inc1.id)
        page.ioc_evidence_table.selectRow(0)
        page._on_ioc_evidence_selected()
        gen_before = page.current_intel_generation

        # 1. Switch to inc2 (no IOC selected) -> late response for ioc1 MUST be rejected!
        page.select_incident_by_id(inc2.id)
        page.set_ioc_intel(
            int(ioc1.id),
            offline_feed_entries=[{"feed_name": "stale.csv", "verdict": "MALICIOUS", "confidence": 0.9, "summary": "Eski"}],
            external_enrichments=[{"display_name": "VT", "verdict": "MALICIOUS", "confidence": 0.9, "is_stale": False, "updated_at": "", "summary": "Eski"}],
            request_generation=gen_before,
        )
        self.assertEqual(page.ioc_local_feed_table.rowCount(), 0)
        self.assertEqual(page.ioc_external_enrich_table.rowCount(), 0)

        # 2. Switch back to inc1 -> select IOC -> then select CVE row -> late response MUST be rejected!
        page.select_incident_by_id(inc1.id)
        page.ioc_evidence_table.selectRow(0)
        page._on_ioc_evidence_selected()
        gen_ioc = page.current_intel_generation

        page.cve_evidence_table.selectRow(0)
        page._on_cve_evidence_selected()
        page.set_ioc_intel(
            int(ioc1.id),
            offline_feed_entries=[{"feed_name": "stale.csv", "verdict": "MALICIOUS", "confidence": 0.9, "summary": "Eski"}],
            external_enrichments=[{"display_name": "VT", "verdict": "MALICIOUS", "confidence": 0.9, "is_stale": False, "updated_at": "", "summary": "Eski"}],
            request_generation=gen_ioc,
        )
        self.assertEqual(page.ioc_local_feed_table.rowCount(), 0)
        self.assertEqual(page.ioc_external_enrich_table.rowCount(), 0)

    def test_consent_dialog_sensitive_url_query_warning_hides_values_and_rejection_makes_zero_requests(self) -> None:
        # 1. Sensitive URL query params -> Turkish warning shows param NAMES only, NEVER values
        dlg = ExternalLookupConsentDialog(
            ioc_type="url",
            value_norm="https://evil.invalid/reset?token=TOPSECRET999&email=alice@corp.local",
            provider_name="VirusTotal API v3",
            target_host="www.virustotal.com",
        )
        warn_text = dlg.url_query_warning_label.text()
        self.assertIn("token", warn_text)
        self.assertIn("email", warn_text)
        self.assertNotIn("TOPSECRET999", warn_text)
        self.assertNotIn("alice@corp.local", warn_text)
        dlg.close()

        # 2. Non-sensitive URL query string -> general Turkish warning shown
        dlg_gen = ExternalLookupConsentDialog(
            ioc_type="url",
            value_norm="https://evil.invalid/page?ref=123",
            provider_name="VirusTotal API v3",
            target_host="www.virustotal.com",
        )
        self.assertIn("sorgu dizesi", dlg_gen.url_query_warning_label.text())
        self.assertNotIn("123", dlg_gen.url_query_warning_label.text())
        dlg_gen.close()

        # 3. Dialog rejected -> 0 nonces issued, 0 HTTP calls made
        mem_kr = _InMemoryKeyring()
        fake_http = _FakeHttpSession(lambda _u, _kw: _FakeHttpResponse(200, _vt_payload()))
        self.window.external_reputation_client._http_session = fake_http
        with (
            patch("kalkan_ai.intelligence.credential_store.keyring.set_password", mem_kr.set_password),
            patch("kalkan_ai.intelligence.credential_store.keyring.get_password", mem_kr.get_password),
            patch.object(ExternalLookupConsentDialog, "exec", return_value=ExternalLookupConsentDialog.DialogCode.Rejected),
        ):
            self.window.threat_intel_repo.set_source_enabled("virustotal", True)
            self.window.threat_credential_store.set_api_key("virustotal", _FAKE_VT_KEY)
            ind = self.window.ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.90")
            self.window.request_external_ioc_enrichment(int(ind.id), "virustotal")
        self.assertEqual(self.window.consent_broker.pending_count(), 0)
        self.assertEqual(len(fake_http.calls), 0)

    def test_enrichment_toast_uses_turkish_verdict_label_not_english_enum(self) -> None:
        from kalkan_ai.intelligence.ioc_enrichment_service import ExternalEnrichmentOutcome

        toasts: list[str] = []
        with (
            patch.object(self.window, "show_toast", side_effect=lambda msg, **kw: toasts.append(msg)),
            patch.object(
                self.window.async_runner,
                "run",
                side_effect=lambda fn, done, failed: done(
                    ExternalEnrichmentOutcome(
                        enrichment={
                            "display_name": "VirusTotal API v3",
                            "verdict": "MALICIOUS",
                        },
                        from_cache=False,
                        is_stale=False,
                    )
                ),
            ),
        ):
            self.window.run_external_ioc_enrichment(
                indicator_id=1,
                source_key="virustotal",
                consent_grant=None,
                force_refresh=False,
            )
        self.assertEqual(len(toasts), 1)
        self.assertIn("Zararlı", toasts[0])
        self.assertNotIn("MALICIOUS", toasts[0])


if __name__ == "__main__":
    unittest.main()
