"""PHASE 4 Unit of Work atomicity tests: rollback on Incident/IOC/EmailScan/COMMIT failure & post-commit notifications."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.database import DatabaseManager, MigrationRunner, UnitOfWork
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
)
from kalkan_ai.services import AnalysisService, NotificationService


class _FailOnCommitConnectionProxy:
    """Thin proxy around a real sqlite3.Connection that raises on COMMIT to test commit-time rollback."""

    def __init__(self, real_conn: sqlite3.Connection):
        self._real = real_conn

    def execute(self, sql: str, *args, **kwargs):
        if sql.strip().upper() == "COMMIT":
            raise sqlite3.OperationalError("Simulated disk-full error during COMMIT")
        return self._real.execute(sql, *args, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._real, name)


class Phase4UnitOfWorkAtomicityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "phase4_uow.sqlite3"
        self.db = DatabaseManager(self.db_path)
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.notifications = NotificationService()
        self.received_notifications = []
        self.notifications.register_listener(lambda p: self.received_notifications.append(p))
        self.service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
            notification_service=self.notifications,
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _table_counts(self) -> dict[str, int]:
        conn = sqlite3.connect(str(self.db_path))
        try:
            tables = ("analyses", "incidents", "indicators", "indicator_observations", "email_scans", "audit_logs")
            return {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in tables}
        finally:
            conn.close()

    def test_ioc_failure_after_analysis_and_incident_rolls_back_all_and_skips_notification(self):
        msg = "HGS borcunuz bulunmaktadır. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme"
        incident_created_in_tx = {"seen": False}
        orig_record_obs = self.ioc_repo.record_observation

        def fail_ioc(*args, **kwargs):
            # Confirm analysis + incident were already written inside the active transaction before failing.
            self.assertTrue(self.db.in_transaction)
            self.assertEqual(len(self.analysis_repo.list_recent()), 1)
            self.assertEqual(len(self.incident_repo.list_incidents()), 1)
            incident_created_in_tx["seen"] = True
            raise sqlite3.OperationalError("Simulated IOC persistence failure")

        with patch.object(self.ioc_repo, "record_observation", side_effect=fail_ioc):
            with self.assertRaisesRegex(sqlite3.OperationalError, "Simulated IOC"):
                self.service.analyze_message(msg, source_label="SMS-IOC-FAIL")

        self.assertTrue(incident_created_in_tx["seen"])
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self._table_counts(),
            {
                "analyses": 0,
                "incidents": 0,
                "indicators": 0,
                "indicator_observations": 0,
                "email_scans": 0,
                "audit_logs": 0,
            },
        )
        self.assertEqual(self.received_notifications, [])
        self.assertEqual(self.notifications.history(), [])
        _ = orig_record_obs

    def test_incident_failure_after_analysis_rolls_back_analysis_and_skips_notification(self):
        msg = "UYAP dosya kapatma masrafı 4.850 TL. Hemen ödeyin: https://uyap-odeme.xyz/pay"
        analysis_seen_in_tx = {"seen": False}

        def fail_incident(*args, **kwargs):
            self.assertTrue(self.db.in_transaction)
            self.assertEqual(len(self.analysis_repo.list_recent()), 1)
            analysis_seen_in_tx["seen"] = True
            raise RuntimeError("Simulated incident persistence failure")

        with patch.object(self.incident_repo, "create", side_effect=fail_incident):
            with self.assertRaisesRegex(RuntimeError, "Simulated incident"):
                self.service.analyze_message(msg, source_label="SMS-INC-FAIL")

        self.assertTrue(analysis_seen_in_tx["seen"])
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self._table_counts(),
            {
                "analyses": 0,
                "incidents": 0,
                "indicators": 0,
                "indicator_observations": 0,
                "email_scans": 0,
                "audit_logs": 0,
            },
        )
        self.assertEqual(self.received_notifications, [])

    def test_commit_failure_rolls_back_all_writes_and_sends_no_notification(self):
        msg = "Acil kargo adres doğrulama: https://ptt-adres-onay.top/kod"
        real_open = self.db.open_connection

        def proxied_open(*, manual_transactions: bool = False):
            conn = real_open(manual_transactions=manual_transactions)
            if manual_transactions:
                return _FailOnCommitConnectionProxy(conn)
            return conn

        with patch.object(self.db, "open_connection", side_effect=proxied_open):
            with self.assertRaisesRegex(sqlite3.OperationalError, "Simulated disk-full"):
                self.service.analyze_message(msg, source_label="SMS-COMMIT-FAIL")

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self._table_counts(),
            {
                "analyses": 0,
                "incidents": 0,
                "indicators": 0,
                "indicator_observations": 0,
                "email_scans": 0,
                "audit_logs": 0,
            },
        )
        self.assertEqual(self.received_notifications, [])
        self.assertEqual(self.notifications.history(), [])

    def test_email_scan_failure_rolls_back_entire_imap_analysis_atomically(self):
        mail = {
            "uid": "INBOX:777",
            "folder": "INBOX",
            "sender": "saldirgan@hgs-borc.xyz",
            "subject": "Acil ödeme",
            "source": "IMAP:INBOX",
            "content": "HGS borcunuz bulunmaktadır. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme",
        }
        with patch.object(self.email_repo, "record_email_scan", side_effect=RuntimeError("Email scan write error")):
            with self.assertRaisesRegex(RuntimeError, "Email scan write error"):
                self.service.analyze_email_message(mail, use_llm=False)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self._table_counts(),
            {
                "analyses": 0,
                "incidents": 0,
                "indicators": 0,
                "indicator_observations": 0,
                "email_scans": 0,
                "audit_logs": 0,
            },
        )
        self.assertEqual(self.received_notifications, [])

    def test_successful_transaction_commits_all_records_before_notification_fires(self):
        observed_from_fresh_conn = {}

        def verify_committed_listener(payload):
            # Must NOT still be inside an open write transaction when notification fires.
            self.assertFalse(self.db.in_transaction)
            # An independent SQLite connection must already see every committed record.
            observed_from_fresh_conn["counts"] = self._table_counts()
            observed_from_fresh_conn["incident_id"] = payload.incident_id

        self.notifications.register_listener(verify_committed_listener)

        mail = {
            "uid": "INBOX:900",
            "folder": "INBOX",
            "sender": "saldirgan@hgs-borc.xyz",
            "subject": "HGS borç uyarısı",
            "source": "IMAP:INBOX",
            "content": "HGS borcunuz bulunmaktadır. 24 saat içinde ödeyin: https://hgs-borc.xyz/odeme",
        }
        outcome = self.service.analyze_email_message(mail, use_llm=False)
        self.assertIsNotNone(outcome)
        self.assertIsNotNone(outcome.notification)
        self.assertEqual(observed_from_fresh_conn["incident_id"], outcome.incident_decision.incident.id)
        counts = observed_from_fresh_conn["counts"]
        self.assertEqual(counts["analyses"], 1)
        self.assertEqual(counts["incidents"], 1)
        self.assertGreaterEqual(counts["indicators"], 2)  # URL + domain
        self.assertGreaterEqual(counts["indicator_observations"], 2)
        self.assertEqual(counts["email_scans"], 1)
        self.assertGreaterEqual(counts["audit_logs"], 2)  # incident_created + message_analyzed

    def test_nested_unit_of_work_savepoint_rolls_back_inner_only_when_caught(self):
        with UnitOfWork(self.db):
            outer = self.analysis_repo.create(
                source_type="manual", source_label="Outer", raw_text_for_hash="outer msg", risk_score=20
            )
            try:
                with UnitOfWork(self.db):
                    self.analysis_repo.create(
                        source_type="manual", source_label="Inner", raw_text_for_hash="inner msg", risk_score=80
                    )
                    raise RuntimeError("Rollback inner savepoint only")
            except RuntimeError:
                pass

        remaining = self.analysis_repo.list_recent()
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].id, outer.id)
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
