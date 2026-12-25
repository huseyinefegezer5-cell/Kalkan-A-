"""PAKET 2A comprehensive unit, migration, security, anonymization, and PySide6 UI tests.

Covers:
- MIGRATION_006 (v5 -> v6) backup, data preservation, rollback, idempotency, FKs, indexes, and seed defaults.
- ThreatIntelRepository & Threat Source Management (disable/enable preserves cache & history, audit logging).
- OfflineFeedImporter CSV & STIX 2.1 validation, allowlist pattern parsing, unsupported pattern skipping,
  10 MB / 5,000 record / JSON depth 12 / 10,000 STIX object hard limits, duplicate IOC handling,
  cross-feed provenance separation (UNIQUE(feed_import_id, indicator_id)), atomic rollback, audit logging.
- AnalysisRepository.anonymize_sensitive_fields() coverage for all 4 PAKET 2A tables (atomicity, FK integrity,
  idempotency, rollback).
- Offscreen PySide6 UI tests for the 3-tab Threat Intelligence workspace (CveIntelPage + KalkanWindow).
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QApplication, QLabel, QTableWidget

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.core.schemas import CveRecord, IocType, RiskLevel
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import (
    DEFAULT_MIGRATIONS,
    MIGRATION_001,
    MIGRATION_002,
    MIGRATION_003,
    MIGRATION_004,
    MIGRATION_005,
    MIGRATION_006,
)
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    IocRepository,
    ThreatIntelRepository,
)
from kalkan_ai.intelligence.offline_feed_importer import (
    MAX_FEED_FILE_BYTES,
    MAX_FEED_RECORDS,
    MAX_JSON_DEPTH,
    MAX_STIX_OBJECTS,
    OfflineFeedImporter,
    parse_stix_pattern,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets

_HTML_ATTACK = '<b>SAHTE</b><a href="https://evil.invalid">Tikla</a><img src="http://evil.invalid/x.png">'
_VALID_SHA256 = "a" * 64
_VALID_SHA256_B = "b" * 64


def _make_migrated_db(tmp: str) -> DatabaseManager:
    db = DatabaseManager(Path(tmp) / "kalkan_v6.sqlite3")
    MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
    return db


class TestPkg2aMigration006(unittest.TestCase):
    """Verify v5 -> v6 migration backup, data preservation, rollback, idempotency, FKs, and seeds."""

    def test_v5_to_v6_upgrade_backup_data_preservation_idempotency_and_seeds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m006_") as tmp:
            db = DatabaseManager(Path(tmp) / "v5.sqlite3")
            m1_to_5 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004, MIGRATION_005)
            r5 = MigrationRunner(db, m1_to_5).migrate(create_backup=False)
            self.assertEqual(r5.applied_versions, [1, 2, 3, 4, 5])

            # Seed existing v5 data (incident, tag, task, CVE)
            inc_repo = IncidentRepository(db)
            cve_repo = CveRepository(db)
            inc = inc_repo.create(source="LegacyV5", risk_score=82, summary="v5 olay", risk_level=RiskLevel.CRITICAL)
            inc_repo.add_tag(inc.id, "phishing")
            inc_repo.add_task(inc.id, "Hesap kontrolü")
            cve_repo.upsert(CveRecord(cve_id="CVE-2024-3094", description="XZ"))

            # Upgrade v5 -> v6 with verified backup
            m1_to_6 = (*m1_to_5, MIGRATION_006)
            r6 = MigrationRunner(db, m1_to_6).migrate(create_backup=True)
            self.assertEqual(r6.applied_versions, [6])
            self.assertEqual(r6.skipped_versions, [1, 2, 3, 4, 5])
            self.assertIsNotNone(r6.backup)
            assert r6.backup is not None
            self.assertTrue(r6.backup.integrity_ok)

            # Existing v5 data preserved
            self.assertIsNotNone(inc_repo.get(inc.id))
            self.assertEqual(len(inc_repo.list_tags(inc.id)), 1)
            self.assertEqual(len(inc_repo.list_tasks(inc.id)), 1)

            # All 4 tables and key indexes exist
            with db.connection() as conn:
                tables = {
                    str(r["name"])
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                indexes = {
                    str(r["name"])
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
                }
                fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertTrue(
                {"threat_sources", "threat_feed_imports", "threat_feed_entries", "ioc_enrichments"}.issubset(tables)
            )
            self.assertIn("idx_feed_entries_indicator", indexes)
            self.assertIn("idx_ioc_enrich_indicator", indexes)
            self.assertEqual(fk_errors, [])

            # Seed values verified
            ti_repo = ThreatIntelRepository(db)
            sources = {s["source_key"]: s for s in ti_repo.list_sources()}
            self.assertEqual(
                set(sources.keys()),
                {"nvd_api_2", "cisa_kev", "offline_feed", "virustotal", "abuseipdb"},
            )
            self.assertTrue(sources["nvd_api_2"]["enabled"])
            self.assertTrue(sources["cisa_kev"]["enabled"])
            self.assertTrue(sources["offline_feed"]["enabled"])
            self.assertFalse(sources["virustotal"]["enabled"])
            self.assertFalse(sources["abuseipdb"]["enabled"])

            # Idempotent re-run
            r6_repeat = MigrationRunner(db, m1_to_6).migrate(create_backup=False)
            self.assertEqual(r6_repeat.applied_versions, [])
            self.assertEqual(r6_repeat.skipped_versions, [1, 2, 3, 4, 5, 6])

    def test_m006_failure_rolls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_m006_rb_") as tmp:
            db = DatabaseManager(Path(tmp) / "v5_rb.sqlite3")
            m1_to_5 = (MIGRATION_001, MIGRATION_002, MIGRATION_003, MIGRATION_004, MIGRATION_005)
            MigrationRunner(db, m1_to_5).migrate(create_backup=False)

            def _failing_apply(conn):
                conn.execute("CREATE TABLE threat_sources (source_key TEXT PRIMARY KEY)")
                raise RuntimeError("simulated m006 failure")

            bad_m6 = MIGRATION_006.__class__(
                version=6,
                name="m006_threat_intelligence",
                checksum=MIGRATION_006.checksum,
                apply=_failing_apply,
            )
            with self.assertRaises(DatabaseMigrationError):
                MigrationRunner(db, (*m1_to_5, bad_m6)).migrate(create_backup=False)

            with db.connection() as conn:
                row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='threat_sources'"
                ).fetchone()
            self.assertIsNone(row)


class TestPkg2aOfflineFeedImporter(unittest.TestCase):
    """Test CSV/STIX 2.1 validation, limits, provenance separation, rollback, and audit logging."""

    def _build_importer(self, tmp: str):
        db = _make_migrated_db(tmp)
        ioc_repo = IocRepository(db)
        ti_repo = ThreatIntelRepository(db)
        analysis_repo = AnalysisRepository(db)
        importer = OfflineFeedImporter(
            db=db,
            ioc_repo=ioc_repo,
            threat_intel_repo=ti_repo,
            analysis_repo=analysis_repo,
        )
        return db, ioc_repo, ti_repo, analysis_repo, importer

    def test_csv_valid_and_invalid_files_and_duplicate_deduplication(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_csv_") as tmp:
            _db, ioc_repo, ti_repo, analysis_repo, importer = self._build_importer(tmp)

            # Valid CSV with duplicates, invalid rows, and obfuscated IP
            csv_path = Path(tmp) / "feed_a.csv"
            csv_path.write_text(
                "ioc_type,value,verdict,confidence,summary,tags\n"
                "ip,203.0.113.10,MALICIOUS,0.9,C2 sunucusu,c2;botnet\n"
                "ip,203.0.113.10,MALICIOUS,0.8,Yinelenen IP,dup\n"
                "domain,Evil-Phish.Example,SUSPICIOUS,75,Kimlik avi alani,phishing\n"
                "url,https://evil-phish.example/login,MALICIOUS,0.95,Giris sayfasi,credential\n"
                f"sha256,{_VALID_SHA256},MALICIOUS,1.0,Zararli ikili,malware\n"
                "ip,0x7f.0.0.1,MALICIOUS,0.5,Gizlenmis hex IP,bad\n"
                "unknown_type,foo,MALICIOUS,0.5,Bilinmeyen tur,bad\n",
                encoding="utf-8",
            )

            outcome = importer.import_file(csv_path, actor="desktop_user")
            self.assertEqual(outcome.inserted_count, 4)
            self.assertEqual(outcome.validation.duplicate_count, 1)
            self.assertEqual(outcome.validation.invalid_count, 2)
            self.assertEqual(outcome.validation.skipped_count, 3)

            # Feed-only indicator does NOT falsely inflate local incident observation count
            ind = ioc_repo.get_indicator(IocType.IP, "203.0.113.10")
            self.assertIsNotNone(ind)
            assert ind is not None
            self.assertEqual(ind.seen_count, 0)

            # Audit log created
            audits = analysis_repo.list_audit_logs_for_target("threat_feed", str(outcome.feed_import["id"]))
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]["action"], "threat_feed_imported")

            # Source last_success_at recorded
            src = ti_repo.get_source("offline_feed")
            assert src is not None
            self.assertTrue(bool(src["last_success_at"]))

            # Invalid CSV (missing required columns)
            bad_csv = Path(tmp) / "bad.csv"
            bad_csv.write_text("col1,col2\na,b\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                importer.validate_file(bad_csv)

    def test_stix_valid_invalid_and_unsupported_patterns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_stix_") as tmp:
            _db, _ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            stix_bundle = {
                "type": "bundle",
                "id": "bundle--11111111-1111-1111-1111-111111111111",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--1",
                        "pattern_type": "stix",
                        "pattern": "[ipv4-addr:value = '198.51.100.22']",
                        "confidence": 85,
                        "name": "C2 Node",
                        "labels": ["malicious-activity", "c2"],
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--2",
                        "pattern_type": "stix",
                        "pattern": f"[file:hashes.'SHA-256' = '{_VALID_SHA256_B}']",
                        "confidence": 90,
                        "name": "Dropper",
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--3",
                        "pattern_type": "stix",
                        "pattern": "[ipv4-addr:value = '198.51.100.22' OR domain-name:value = 'a.invalid']",
                        "name": "Compound OR unsupported",
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--4",
                        "pattern_type": "stix",
                        "pattern": "[process:name = 'powershell.exe']",
                        "name": "Process unsupported",
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--5",
                        "pattern_type": "yara",
                        "pattern": "rule test { condition: true }",
                    },
                ],
            }
            stix_path = Path(tmp) / "threat_bundle.json"
            stix_path.write_text(json.dumps(stix_bundle), encoding="utf-8")

            outcome = importer.import_file(stix_path)
            self.assertEqual(outcome.inserted_count, 2)
            self.assertEqual(outcome.validation.unsupported_pattern_count, 3)
            self.assertEqual(outcome.validation.skipped_count, 3)
            entries = ti_repo.list_feed_entries(int(outcome.feed_import["id"]))
            self.assertEqual(len(entries), 2)

            # Allowlist pattern parser rejects arbitrary / compound patterns
            self.assertIsNone(parse_stix_pattern("__import__('os').system('calc')"))
            self.assertIsNone(parse_stix_pattern("[ipv4-addr:value = '1.2.3.4' AND domain-name:value = 'x.com']"))

            # Invalid STIX (non-bundle)
            bad_stix = Path(tmp) / "not_bundle.json"
            bad_stix.write_text(json.dumps({"type": "indicator"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                importer.validate_file(bad_stix)

    def test_cross_feed_same_ioc_preserves_separate_verdicts_and_provenance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_prov_") as tmp:
            _db, ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            feed_a = Path(tmp) / "feed_a.csv"
            feed_a.write_text(
                "ioc_type,value,verdict,confidence,summary\n"
                "ip,203.0.113.55,MALICIOUS,0.95,Feed A zararli\n",
                encoding="utf-8",
            )
            feed_b = Path(tmp) / "feed_b.csv"
            feed_b.write_text(
                "ioc_type,value,verdict,confidence,summary\n"
                "ip,203.0.113.55,BENIGN,0.85,Feed B temiz\n",
                encoding="utf-8",
            )

            out_a = importer.import_file(feed_a, feed_name="Feed_A")
            out_b = importer.import_file(feed_b, feed_name="Feed_B")
            self.assertNotEqual(out_a.feed_import["id"], out_b.feed_import["id"])

            ind = ioc_repo.get_indicator(IocType.IP, "203.0.113.55")
            assert ind is not None
            history = ti_repo.list_feed_entries_for_indicator(int(ind.id))
            self.assertEqual(len(history), 2)
            verdicts_by_feed = {h["feed_name"]: h["verdict"] for h in history}
            self.assertEqual(verdicts_by_feed, {"Feed_A": "MALICIOUS", "Feed_B": "BENIGN"})

    def test_hard_limits_size_records_json_depth_and_stix_objects(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_limits_") as tmp:
            _db, _ioc_repo, _ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            # 1. File > 10 MB rejected BEFORE reading
            big_csv = Path(tmp) / "big.csv"
            with big_csv.open("wb") as fh:
                fh.seek(MAX_FEED_FILE_BYTES)
                fh.write(b"\n")
            with self.assertRaisesRegex(ValueError, "10 MB"):
                importer.validate_file(big_csv)

            # 2. CSV > 5,000 records rejected
            many_csv = Path(tmp) / "many.csv"
            lines = ["ioc_type,value"] + [f"domain,d{i}.example" for i in range(MAX_FEED_RECORDS + 1)]
            many_csv.write_text("\n".join(lines), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, str(MAX_FEED_RECORDS)):
                importer.validate_file(many_csv)

            # 3. JSON depth > 12 rejected
            nested: dict = {"leaf": 1}
            for _ in range(MAX_JSON_DEPTH + 2):
                nested = {"child": nested}
            deep_json = Path(tmp) / "deep.json"
            deep_json.write_text(json.dumps({"type": "bundle", "objects": [nested]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, str(MAX_JSON_DEPTH)):
                importer.validate_file(deep_json)

            # 4. STIX > 10,000 objects rejected
            many_objs = Path(tmp) / "many_stix.json"
            bundle = {"type": "bundle", "objects": [{"type": "note"} for _ in range(MAX_STIX_OBJECTS + 1)]}
            many_objs.write_text(json.dumps(bundle), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, str(MAX_STIX_OBJECTS)):
                importer.validate_file(many_objs)

    def test_atomic_rollback_on_mid_import_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_rb_") as tmp:
            _db, _ioc_repo, ti_repo, analysis_repo, importer = self._build_importer(tmp)

            csv_path = Path(tmp) / "rollback_feed.csv"
            csv_path.write_text(
                "ioc_type,value,verdict,summary\n"
                "ip,203.0.113.77,MALICIOUS,Test\n",
                encoding="utf-8",
            )

            with patch.object(analysis_repo, "log_audit", side_effect=RuntimeError("simulated audit failure")):
                with self.assertRaisesRegex(RuntimeError, "simulated audit failure"):
                    importer.import_file(csv_path)

            # Zero partial feed imports or feed entries remain
            self.assertEqual(ti_repo.list_feed_imports(), [])
            with ti_repo.db.connection() as conn:
                entry_cnt = conn.execute("SELECT COUNT(*) FROM threat_feed_entries").fetchone()[0]
            self.assertEqual(entry_cnt, 0)

    def test_source_disable_preserves_history_and_blocks_new_import(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_src_") as tmp:
            _db, ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            csv_path = Path(tmp) / "keep_history.csv"
            csv_path.write_text("ioc_type,value\nip,203.0.113.88\n", encoding="utf-8")
            out = importer.import_file(csv_path)
            ind = ioc_repo.get_indicator(IocType.IP, "203.0.113.88")
            assert ind is not None
            ti_repo.upsert_enrichment(
                indicator_id=int(ind.id),
                source_key="offline_feed",
                verdict="MALICIOUS",
                summary="Test enrichment",
            )

            # Disable offline_feed -> history and enrichment cache MUST NOT be deleted
            ti_repo.set_source_enabled("offline_feed", False)
            self.assertEqual(len(ti_repo.list_feed_imports()), 1)
            self.assertEqual(len(ti_repo.list_feed_entries(int(out.feed_import["id"]))), 1)
            self.assertEqual(len(ti_repo.list_enrichments_for_indicator(int(ind.id))), 1)

            # New import is blocked while disabled
            with self.assertRaises(PermissionError):
                importer.import_file(csv_path)

            # Re-enable -> old records still accessible
            ti_repo.set_source_enabled("offline_feed", True)
            self.assertEqual(len(ti_repo.list_feed_imports()), 1)

    def test_csv_nul_byte_and_malformed_csv_error_handled_as_value_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_csv_err_") as tmp:
            _db, _ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            # CSV containing NUL byte (\x00) triggers csv.Error in stdlib csv.reader -> must become ValueError
            nul_csv = Path(tmp) / "nul_attack.csv"
            nul_csv.write_bytes(b"ioc_type,value\nip,203.0.113.10\x00\n")
            with self.assertRaisesRegex(ValueError, "CSV"):
                importer.validate_file(nul_csv)
            self.assertEqual(ti_repo.list_feed_imports(), [])

            # Simulated csv.Error during row iteration (e.g. strict malformed quoting) -> must become ValueError
            valid_csv = Path(tmp) / "quote_err.csv"
            valid_csv.write_text("ioc_type,value\nip,203.0.113.10\n", encoding="utf-8")
            with patch("kalkan_ai.intelligence.offline_feed_importer.csv.DictReader") as mock_reader:
                mock_reader.return_value.fieldnames = ["ioc_type", "value"]
                mock_reader.return_value.__iter__.side_effect = __import__("csv").Error("bad quoting")
                with self.assertRaisesRegex(ValueError, "CSV"):
                    importer.validate_file(valid_csv)

    def test_csv_confidence_nan_inf_bool_and_out_of_range_never_become_1_0(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_csv_conf_") as tmp:
            _db, _ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            csv_path = Path(tmp) / "bad_conf.csv"
            csv_path.write_text(
                "ioc_type,value,confidence\n"
                "ip,203.0.113.1,nan\n"
                "ip,203.0.113.2,NaN\n"
                "ip,203.0.113.3,inf\n"
                "ip,203.0.113.4,-inf\n"
                "ip,203.0.113.5,true\n"
                "ip,203.0.113.6,250\n"
                "ip,203.0.113.7,-5\n"
                "ip,203.0.113.8,not_a_number\n",
                encoding="utf-8",
            )
            outcome = importer.import_file(csv_path)
            entries = ti_repo.list_feed_entries(int(outcome.feed_import["id"]))
            self.assertEqual(len(entries), 8)
            for entry in entries:
                self.assertAlmostEqual(entry["confidence"], 0.7, places=6)
                self.assertLess(entry["confidence"], 1.0)

    def test_stix_confidence_bool_nan_and_inf_fallback_safely_in_sqlite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_stix_conf_") as tmp:
            _db, _ioc_repo, ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            # Raw JSON with bool (True/False) and Python-accepted NaN/Infinity/-Infinity tokens
            raw_json = (
                '{"type":"bundle","id":"bundle--22222222-2222-2222-2222-222222222222","objects":['
                '{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = \'198.51.100.1\']","confidence":true},'
                '{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = \'198.51.100.2\']","confidence":false},'
                '{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = \'198.51.100.3\']","confidence":NaN},'
                '{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = \'198.51.100.4\']","confidence":Infinity},'
                '{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = \'198.51.100.5\']","confidence":-Infinity}'
                "]}"
            )
            stix_path = Path(tmp) / "bad_stix_conf.json"
            stix_path.write_text(raw_json, encoding="utf-8")

            outcome = importer.import_file(stix_path)
            entries = ti_repo.list_feed_entries(int(outcome.feed_import["id"]))
            self.assertEqual(len(entries), 5)
            for entry in entries:
                self.assertAlmostEqual(entry["confidence"], 0.7, places=6)
                self.assertLess(entry["confidence"], 1.0)

    def test_bounded_read_enforces_limit_even_if_file_grows_past_stat_size(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_toctou_") as tmp:
            _db, _ioc_repo, _ti_repo, _analysis_repo, importer = self._build_importer(tmp)

            oversized = Path(tmp) / "grew_after_stat.csv"
            oversized.write_bytes(b"ioc_type,value\n" + (b"a" * MAX_FEED_FILE_BYTES))

            orig_stat = Path.stat

            def _fake_small_stat(self_path, *args, **kwargs):
                if self_path == oversized:
                    return SimpleNamespace(st_size=128, st_mode=orig_stat(self_path).st_mode)
                return orig_stat(self_path, *args, **kwargs)

            with patch.object(Path, "stat", _fake_small_stat):
                with self.assertRaisesRegex(ValueError, "10 MB"):
                    importer.validate_file(oversized)

    def test_ensure_indicator_preserves_existing_counts_and_is_safe_under_concurrency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_ensure_conc_") as tmp:
            db = _make_migrated_db(tmp)
            ioc_repo = IocRepository(db)
            analysis_repo = AnalysisRepository(db)

            # 1. Existing observed indicator must remain completely untouched
            with db.connection() as conn:
                conn.execute(
                    "INSERT INTO analyses (id, created_at, source_type, source_label, content_sha256, "
                    "redacted_preview, risk_score, risk_level, legacy_status, analysis_method, findings_json) "
                    "VALUES ('an-1', '2026-01-01T00:00:00+00:00', 'manual', 'test', 'sha', 'prev', 75, 'HIGH', 'TEHLIKELI', 'deterministic', '{}')"
                )
            observed = ioc_repo.record_observation(
                ioc_type=IocType.IP,
                value_norm="203.0.113.200",
                analysis_id="an-1",
                risk_level=RiskLevel.HIGH,
            )
            self.assertEqual(observed.seen_count, 1)

            ensured = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="203.0.113.200")
            self.assertEqual(ensured.id, observed.id)
            self.assertEqual(ensured.seen_count, 1)
            self.assertEqual(ensured.max_risk_level, RiskLevel.HIGH)
            self.assertEqual(len(ioc_repo.list_observations_for_indicator(int(observed.id))), 1)

            # 2. Concurrent ensure_indicator calls for a brand-new IOC must not raise IntegrityError
            def _worker(_idx: int) -> int:
                rec = ioc_repo.ensure_indicator(ioc_type=IocType.DOMAIN, value_norm="race-test.example")
                return int(rec.id)

            with ThreadPoolExecutor(max_workers=8) as pool:
                ids = list(pool.map(_worker, range(16)))
            self.assertEqual(len(set(ids)), 1)
            final_rec = ioc_repo.get_indicator(IocType.DOMAIN, "race-test.example")
            assert final_rec is not None
            self.assertEqual(final_rec.seen_count, 0)
            self.assertEqual(final_rec.max_risk_level, RiskLevel.SAFE)
            self.assertEqual(len(ioc_repo.list_observations_for_indicator(int(final_rec.id))), 0)
            _ = analysis_repo


class TestPkg2aAnonymization(unittest.TestCase):
    """Verify atomic anonymization of PAKET 2A tables, FK integrity, idempotency, and rollback."""

    def test_anonymize_sensitive_fields_scrubs_paket2a_tables_and_preserves_fks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_anon2a_") as tmp:
            db = _make_migrated_db(tmp)
            ioc_repo = IocRepository(db)
            ti_repo = ThreatIntelRepository(db)
            analysis_repo = AnalysisRepository(db)
            importer = OfflineFeedImporter(
                db=db, ioc_repo=ioc_repo, threat_intel_repo=ti_repo, analysis_repo=analysis_repo
            )

            csv_path = Path(tmp) / "alice_secret_feed.csv"
            csv_path.write_text(
                "ioc_type,value,verdict,summary,tags\n"
                "ip,203.0.113.99,MALICIOUS,Kullanici alice@corp.local notu,ozel;dahili\n",
                encoding="utf-8",
            )
            out = importer.import_file(csv_path, feed_name="alice_secret_feed.csv", actor="alice_analyst")
            ind = ioc_repo.get_indicator(IocType.IP, "203.0.113.99")
            assert ind is not None
            ti_repo.upsert_enrichment(
                indicator_id=int(ind.id),
                source_key="offline_feed",
                verdict="MALICIOUS",
                summary="Hassas detay bob@corp.local",
                details={"raw_note": "secret"},
            )
            ti_repo.record_source_error("nvd_api_2", "Baglanti hatasi internal-host.corp")

            # Run anonymization twice to verify idempotency
            analysis_repo.anonymize_sensitive_fields()
            analysis_repo.anonymize_sensitive_fields()

            # Check scrubbed fields & preserved structural IDs/verdicts
            imports = ti_repo.list_feed_imports()
            self.assertEqual(len(imports), 1)
            self.assertTrue(imports[0]["feed_name"].startswith("[ANONYMIZED-FEED-"))
            self.assertEqual(imports[0]["imported_by"], "[ANONYMIZED]")

            entries = ti_repo.list_feed_entries(int(out.feed_import["id"]))
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["value_norm"], "203.0.113.99")
            self.assertEqual(entries[0]["verdict"], "MALICIOUS")
            self.assertEqual(entries[0]["summary"], "[ANONYMIZED]")
            self.assertEqual(entries[0]["tags"], [])

            enrichments = ti_repo.list_enrichments_for_indicator(int(ind.id))
            self.assertEqual(len(enrichments), 1)
            self.assertEqual(enrichments[0]["verdict"], "MALICIOUS")
            self.assertEqual(enrichments[0]["summary"], "[ANONYMIZED]")
            self.assertEqual(enrichments[0]["details"], {})

            nvd_src = ti_repo.get_source("nvd_api_2")
            assert nvd_src is not None
            self.assertEqual(nvd_src["last_error_summary"], "")

            with db.connection() as conn:
                self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_anonymize_rollback_on_sqlite_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kalkan_anon2a_rb_") as tmp:
            db = _make_migrated_db(tmp)
            ti_repo = ThreatIntelRepository(db)
            analysis_repo = AnalysisRepository(db)
            ti_repo.record_source_error("nvd_api_2", "Original error")

            with db.connection() as conn:
                conn.execute(
                    "CREATE TRIGGER fail_feed_entry_anon BEFORE UPDATE ON threat_feed_entries "
                    "BEGIN SELECT RAISE(ABORT, 'forced_anon_error'); END;"
                )
                # Insert a dummy feed entry so trigger fires
                cur = conn.execute(
                    "INSERT INTO indicators (ioc_type, value_norm, first_seen, last_seen, seen_count, max_risk_level) "
                    "VALUES ('ip', '203.0.113.1', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 0, 'SAFE')"
                )
                ind_id = int(cur.lastrowid)
                cur2 = conn.execute(
                    "INSERT INTO threat_feed_imports (feed_name, feed_format, file_sha256, imported_at) "
                    "VALUES ('keep_me', 'CSV', 'abc', '2026-01-01T00:00:00+00:00')"
                )
                imp_id = int(cur2.lastrowid)
                conn.execute(
                    "INSERT INTO threat_feed_entries "
                    "(feed_import_id, indicator_id, verdict, confidence, summary, tags_json, imported_at) "
                    "VALUES (?, ?, 'MALICIOUS', 0.8, 'keep_summary', '[]', '2026-01-01T00:00:00+00:00')",
                    (imp_id, ind_id),
                )

            with self.assertRaises(sqlite3.IntegrityError):
                analysis_repo.anonymize_sensitive_fields()

            # Rolled back: nvd_api_2 error and feed_name must remain unchanged
            nvd_src = ti_repo.get_source("nvd_api_2")
            assert nvd_src is not None
            self.assertEqual(nvd_src["last_error_summary"], "Original error")
            self.assertEqual(ti_repo.list_feed_imports()[0]["feed_name"], "keep_me")


class TestPkg2aDesktopUi(unittest.TestCase):
    """Offscreen PySide6 UI tests for the 3-tab Threat Intelligence workspace."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg2a_ui_")
        self.config = AppConfig(data_dir=Path(self._tmp.name) / "data")
        self.window = KalkanWindow(config=self.config, auto_check_status=False, enable_tray=False)

    def tearDown(self) -> None:
        win = getattr(self, "window", None)
        self.window = None
        cleanup_qt_widgets(win)
        self._tmp.cleanup()

    def test_four_tabs_exist_and_existing_cve_api_and_ui_safety_preserved(self) -> None:
        page = self.window.cve_page
        self.assertEqual(page.intel_tabs.count(), 4)
        self.assertEqual(page.intel_tabs.tabText(0), "CVE && NVD / KEV")
        self.assertEqual(page.intel_tabs.tabText(1), "Çevrimdışı Feed'ler")
        self.assertEqual(page.intel_tabs.tabText(2), "İstihbarat Kaynakları")
        self.assertEqual(page.intel_tabs.tabText(3), "IOC İstihbarat Arama")

        # All tables must be read-only (NoEditTriggers)
        for tbl in page.findChildren(QTableWidget):
            self.assertEqual(tbl.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)

        # Dynamic labels use PlainText
        for lbl in (
            page.cache_status_label,
            page.exact_match_label,
            page.warning_label,
            page.feed_validation_label,
            page.feed_entries_header,
            page.sources_note_label,
        ):
            self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)

        # Existing CVE set_cves API works seamlessly
        page.set_cves(
            [
                {
                    "id": "CVE-2024-3094",
                    "published": "2024-03-29T17:15:00Z",
                    "cvss": {"score": 10.0, "version": "3.1", "severity": "CRITICAL"},
                    "kev": True,
                    "affected_products": [],
                    "description": "Test CVE",
                }
            ],
            queried_cve_id="CVE-2024-3094",
            exact_match_found=True,
        )
        self.assertEqual(page.table.rowCount(), 1)
        self.assertEqual(page.selected_cve_id, "CVE-2024-3094")

        # Light & Dark themes apply cleanly without raising
        page.apply_theme(DARK_TOKENS)
        page.apply_theme(LIGHT_TOKENS)

    def test_sources_tab_lists_seeds_and_toggles_with_audit(self) -> None:
        page = self.window.cve_page
        self.assertEqual(page.sources_table.rowCount(), 5)

        # Toggle virustotal enabled via window handler
        self.window.toggle_threat_source("virustotal", True)
        vt = self.window.threat_intel_repo.get_source("virustotal")
        assert vt is not None
        self.assertTrue(vt["enabled"])

        audits = self.window.analysis_repo.list_audit_logs_for_target("threat_source", "virustotal")
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["action"], "threat_source_toggled")

    def test_toggle_threat_source_unknown_key_and_audit_failure_rollback(self) -> None:
        # 1. Unknown source_key -> controlled error, NO TypeError, NO audit log
        self.window.toggle_threat_source("unknown_provider_xyz", True)
        unknown_audits = self.window.analysis_repo.list_audit_logs_for_target(
            "threat_source", "unknown_provider_xyz"
        )
        self.assertEqual(unknown_audits, [])

        # 2. Audit failure -> threat_sources.enabled MUST roll back in SQLite
        vt_before = self.window.threat_intel_repo.get_source("virustotal")
        assert vt_before is not None
        self.assertFalse(vt_before["enabled"])

        with patch.object(
            self.window.analysis_repo,
            "log_audit",
            side_effect=RuntimeError("simulated source toggle audit error"),
        ):
            self.window.toggle_threat_source("virustotal", True)

        vt_after = self.window.threat_intel_repo.get_source("virustotal")
        assert vt_after is not None
        self.assertFalse(vt_after["enabled"])
        vt_audits = self.window.analysis_repo.list_audit_logs_for_target("threat_source", "virustotal")
        self.assertEqual(vt_audits, [])

    def test_offline_feed_ui_defangs_iocs_and_sanitizes_tooltips_and_stale_guard(self) -> None:
        page = self.window.cve_page
        csv_path = Path(self._tmp.name) / "ui_feed.csv"
        csv_path.write_text(
            "ioc_type,value,verdict,summary,tags\n"
            f"url,https://evil.invalid/login,MALICIOUS,{_HTML_ATTACK},phish\n",
            encoding="utf-8",
        )
        outcome = self.window.offline_feed_importer.import_file(csv_path, feed_name="ui_feed.csv")
        self.window._reload_all_views()
        self.assertEqual(page.feed_imports_table.rowCount(), 1)

        # Select feed row -> loads entries
        page._on_feed_import_row_clicked(0, 0)
        self.assertEqual(page.feed_entries_table.rowCount(), 1)
        val_item = page.feed_entries_table.item(0, 1)
        sum_item = page.feed_entries_table.item(0, 4)
        assert val_item is not None and sum_item is not None
        self.assertIn("hxxps://evil[.]invalid/login", val_item.text())
        self.assertNotIn("https://", val_item.toolTip())
        self.assertNotIn("<img ", sum_item.toolTip())

        # Stale-response guard: entries for a different feed_import_id must NOT overwrite current table
        page.set_feed_entries(int(outcome.feed_import["id"]) + 999, [])
        self.assertEqual(page.feed_entries_table.rowCount(), 1)


if __name__ == "__main__":
    unittest.main()
