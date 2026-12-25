"""SQLite connection manager with WAL support and SQLite Online Backup API verification."""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from kalkan_ai.core.exceptions import BackupVerificationError


@dataclass(frozen=True)
class BackupReport:
    """Verified metadata produced by SQLite Online Backup API."""

    backup_path: Path
    size_bytes: int
    sha256: str
    integrity_ok: bool
    table_counts: dict[str, int]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _user_table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    counts: dict[str, int] = {}
    for row in rows:
        table_name = str(row[0])
        # Double-quote identifier safely (SQLite escaping rule: " -> "")
        quoted = '"' + table_name.replace('"', '""') + '"'
        counts[table_name] = int(conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0])
    return counts


class DatabaseManager:
    """Manages SQLite connections, WAL pragmas, and verified online backups."""

    def __init__(self, db_path: str | Path, timeout: float = 30.0):
        self.db_path = Path(db_path)
        self.timeout = timeout
        self._uow_local = threading.local()

    @property
    def in_transaction(self) -> bool:
        """Return True if the current thread is inside an active Unit of Work transaction."""
        return getattr(self._uow_local, "conn", None) is not None

    def open_connection(self, *, manual_transactions: bool = False) -> sqlite3.Connection:
        """Open a configured SQLite connection.

        When `manual_transactions=True`, sets `isolation_level=None` so callers
        explicitly control BEGIN IMMEDIATE / COMMIT / ROLLBACK without implicit commits.
        """
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self.timeout,
            isolation_level=None if manual_transactions else "",
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Context manager for repository operations; automatically joins an active Unit of Work."""
        active_conn: sqlite3.Connection | None = getattr(self._uow_local, "conn", None)
        if active_conn is not None:
            # Participate in the enclosing atomic transaction without premature commit or close.
            yield active_conn
            return

        conn = self.open_connection(manual_transactions=False)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute multiple repository calls inside one atomic SQLite transaction (Unit of Work).

        Uses explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` on a single shared connection.
        Nested calls use SQLite `SAVEPOINT` so inner errors roll back cleanly without breaking the outer state.
        """
        active_conn: sqlite3.Connection | None = getattr(self._uow_local, "conn", None)
        if active_conn is not None:
            depth = int(getattr(self._uow_local, "depth", 1))
            sp_name = f"kalkan_uow_sp_{depth}"
            self._uow_local.depth = depth + 1
            active_conn.execute(f"SAVEPOINT {sp_name}")
            try:
                yield active_conn
                active_conn.execute(f"RELEASE SAVEPOINT {sp_name}")
            except BaseException:
                try:
                    active_conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                    active_conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                except sqlite3.Error:
                    pass
                raise
            finally:
                self._uow_local.depth = depth
            return

        conn = self.open_connection(manual_transactions=True)
        conn.execute("BEGIN IMMEDIATE")
        self._uow_local.conn = conn
        self._uow_local.depth = 1
        committed = False
        try:
            yield conn
            conn.execute("COMMIT")
            committed = True
        except BaseException:
            if not committed:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        finally:
            self._uow_local.conn = None
            self._uow_local.depth = 0
            conn.close()

    def close(self) -> None:
        """Explicitly close active connections and checkpoint WAL/SHM handles cleanly (Windows-safe)."""
        active_conn: sqlite3.Connection | None = getattr(self._uow_local, "conn", None)
        if active_conn is not None:
            try:
                if active_conn.in_transaction:
                    active_conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                active_conn.close()
            except sqlite3.Error:
                pass
            self._uow_local.conn = None
            self._uow_local.depth = 0

        if not self.db_path.exists():
            return
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=min(self.timeout, 5.0),
                isolation_level=None,
            )
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("PRAGMA journal_mode = DELETE")
        except sqlite3.Error:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def create_verified_backup(self, backup_path: str | Path | None = None) -> BackupReport:
        """Create a WAL-consistent snapshot using SQLite Online Backup API and verify integrity."""
        if not self.db_path.exists():
            raise BackupVerificationError(f"Yedeklenecek veritabanı bulunamadı: {self.db_path}")

        if backup_path is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            target = self.db_path.with_name(f"{self.db_path.name}.pre_v2_{stamp}.bak")
        else:
            target = Path(backup_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.unlink()

        src_conn: sqlite3.Connection | None = None
        dst_conn: sqlite3.Connection | None = None
        source_counts: dict[str, int] = {}
        try:
            src_conn = self.open_connection(manual_transactions=True)
            source_counts = _user_table_counts(src_conn)
            dst_conn = sqlite3.connect(str(target), timeout=self.timeout)
            # SQLite Online Backup API captures consistent committed WAL state safely.
            src_conn.backup(dst_conn)
            dst_conn.commit()
        except Exception as exc:
            if dst_conn is not None:
                try:
                    dst_conn.close()
                except Exception:
                    pass
                dst_conn = None
            if target.exists():
                try:
                    target.unlink()
                except OSError:
                    pass
            raise BackupVerificationError(f"SQLite Online Backup başarısız: {exc}") from exc
        finally:
            if dst_conn is not None:
                dst_conn.close()
            if src_conn is not None:
                src_conn.close()

        # Verify backup file size, SHA-256 digest, PRAGMA integrity_check, and table row counts.
        try:
            size_bytes = target.stat().st_size
            if size_bytes <= 0:
                raise BackupVerificationError("Yedek dosya boyutu 0 bayt.")
            sha256_hex = _file_sha256(target)

            verify_conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True, timeout=self.timeout)
            try:
                integrity_rows = verify_conn.execute("PRAGMA integrity_check").fetchall()
                integrity_ok = integrity_rows == [("ok",)]
                if not integrity_ok:
                    raise BackupVerificationError(f"Yedek bütünlük kontrolü başarısız: {integrity_rows}")
                backup_counts = _user_table_counts(verify_conn)
                if backup_counts != source_counts:
                    raise BackupVerificationError(
                        f"Yedek tablo kayıt sayıları kaynakla uyuşmuyor: kaynak={source_counts}, yedek={backup_counts}"
                    )
            finally:
                verify_conn.close()
        except BackupVerificationError:
            if target.exists():
                try:
                    target.unlink()
                except OSError:
                    pass
            raise
        except Exception as exc:
            if target.exists():
                try:
                    target.unlink()
                except OSError:
                    pass
            raise BackupVerificationError(f"Yedek doğrulaması başarısız: {exc}") from exc

        return BackupReport(
            backup_path=target,
            size_bytes=size_bytes,
            sha256=sha256_hex,
            integrity_ok=True,
            table_counts=backup_counts,
        )


class UnitOfWork:
    """Explicit context-manager wrapper exposing an atomic SQLite Unit of Work over DatabaseManager."""

    def __init__(self, db: DatabaseManager):
        self.db = db
        self._cm = None

    def __enter__(self) -> sqlite3.Connection:
        self._cm = self.db.transaction()
        return self._cm.__enter__()

    def __exit__(self, exc_type, exc, tb):
        if self._cm is not None:
            return self._cm.__exit__(exc_type, exc, tb)
        return False
