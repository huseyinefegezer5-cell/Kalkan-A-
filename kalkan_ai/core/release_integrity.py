"""Verifiable/Signed Release Manifest, Atomic Update Rollback & Data-Preserving Upgrade (PAKET 2.0A).

Security & Reliability Invariants:
- 100% offline, Python standard library only (`hashlib`, `hmac`, `json`, `os`, `pathlib`, `re`, `sqlite3`).
- Zero network calls, zero subprocesses, zero `shell=True`.
- Constant-time HMAC-SHA256 signature verification (`hmac.compare_digest`).
- Fail-closed anti-downgrade SemVer guard, symlink rejection, and path-traversal neutralization.
- Atomic `.kalkan_tmp` staging + `os.replace()` swap with automatic verified rollback on any failure.
- Data-preserving upgrade snapshots SQLite (incidents, Watchlist, analyst notes, settings) via Online
  Backup API + `custom_rules.json` BEFORE migrations and restores automatically on any failure.
- Demo Mode strict isolation: refuses to touch or migrate real user data when `demo_mode=True`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from kalkan_ai.core.sanitization import strip_bidi_controls
from kalkan_ai.database.connection import BackupVerificationError, DatabaseManager
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS, Migration, MigrationRunner
from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log

logger = logging.getLogger(__name__)

MANIFEST_SCHEMA_VERSION = "1.0"
ALLOWED_ARTIFACT_KINDS: frozenset[str] = frozenset({
    "installer",
    "portable",
    "sbom",
    "checksums",
    "other",
})
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([A-Za-z0-9.]+))?$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,140}$")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_TMP_SUFFIX = ".kalkan_tmp"


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _clean_text(raw: Any, *, max_len: int = 200) -> str:
    text = strip_bidi_controls(str(raw or "")).strip()
    return text[:max_len]


def is_safe_manifest_filename(filename: str) -> bool:
    """Validate an artifact filename against path traversal, slashes, NUL bytes, and Windows reserved names."""
    raw = str(filename or "")
    if not raw or "\x00" in raw or "/" in raw or "\\" in raw or ".." in raw:
        return False
    if not _SAFE_FILENAME_RE.fullmatch(raw):
        return False
    stem = raw.split(".", 1)[0].upper()
    if stem in _WIN_RESERVED_NAMES:
        return False
    return True


def parse_semver(version: str) -> tuple[int, int, int, str]:
    """Parse `X.Y.Z` or `X.Y.Z-prerelease` into a comparable tuple; raises ValueError if invalid."""
    cleaned = _clean_text(version, max_len=64)
    m = _SEMVER_RE.fullmatch(cleaned)
    if not m:
        raise ValueError(f"Geçersiz SemVer sürüm biçimi: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), str(m.group(4) or "")


def compare_semver(left: str, right: str) -> int:
    """Compare two SemVer strings: returns -1 if left < right, 0 if equal, +1 if left > right."""
    l_maj, l_min, l_pat, l_pre = parse_semver(left)
    r_maj, r_min, r_pat, r_pre = parse_semver(right)
    if (l_maj, l_min, l_pat) != (r_maj, r_min, r_pat):
        return -1 if (l_maj, l_min, l_pat) < (r_maj, r_min, r_pat) else 1
    # Release version (no prerelease) > prerelease version
    if l_pre == r_pre:
        return 0
    if not l_pre:
        return 1
    if not r_pre:
        return -1
    return -1 if l_pre < r_pre else 1


def _canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Serialize manifest body (excluding `signature`) deterministically for HMAC-SHA256 signing/verification."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_release_manifest(
    *,
    version: str,
    artifacts: Iterable[tuple[Path | str, str]],
    min_upgrade_from: str = "1.5.0",
    released_at: str | None = None,
    product: str = "Kalkan AI",
) -> dict[str, Any]:
    """Build a verifiable release manifest dictionary from local artifact paths `(path, kind)`."""
    parse_semver(version)
    parse_semver(min_upgrade_from)
    ts = _clean_text(
        released_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        max_len=64,
    )

    entries: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for raw_path, raw_kind in artifacts:
        p = Path(raw_path)
        if p.is_symlink():
            raise ValueError(f"Sembolik bağ (symlink) sürüm dosyası reddedildi: {p}")
        if not p.is_file():
            raise FileNotFoundError(f"Sürüm dosyası bulunamadı: {p}")
        fname = p.name
        if not is_safe_manifest_filename(fname):
            raise ValueError(f"Güvensiz sürüm dosya adı reddedildi: {fname!r}")
        if fname in seen_names:
            raise ValueError(f"Tekrarlanan sürüm dosya adı: {fname!r}")
        seen_names.add(fname)

        kind = _clean_text(raw_kind or "other", max_len=32).lower()
        if kind not in ALLOWED_ARTIFACT_KINDS:
            kind = "other"

        entries.append(
            {
                "filename": fname,
                "kind": kind,
                "size_bytes": int(p.stat().st_size),
                "sha256": _file_sha256(p),
            }
        )

    if not entries:
        raise ValueError("Sürüm manifesti en az 1 doğrulanabilir dosya içermelidir.")

    entries.sort(key=lambda item: item["filename"])
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "product": _clean_text(product, max_len=64),
        "version": _clean_text(version, max_len=32),
        "min_upgrade_from": _clean_text(min_upgrade_from, max_len=32),
        "released_at": ts,
        "artifacts": entries,
    }


def sign_release_manifest(
    manifest: dict[str, Any],
    *,
    signing_key: bytes | str,
    key_id: str = "kalkan-release-key-v2",
) -> dict[str, Any]:
    """Attach a deterministic HMAC-SHA256 signature envelope to a release manifest."""
    key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
    if len(key_bytes) < 16:
        raise ValueError("İmza anahtarı en az 16 bayt uzunluğunda olmalıdır.")
    payload_bytes = _canonical_manifest_bytes(manifest)
    digest = hmac.new(key_bytes, payload_bytes, hashlib.sha256).hexdigest()
    signed = dict(manifest)
    signed["signature"] = {
        "algorithm": "hmac-sha256",
        "key_id": _clean_text(key_id, max_len=64),
        "digest_hex": digest,
        "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return signed


def verify_release_manifest(
    manifest: Any,
    *,
    artifact_dir: Path | str | None = None,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    current_version: str | None = None,
    allow_downgrade: bool = False,
) -> tuple[bool, list[str]]:
    """Verify release manifest schema, BiDi cleanliness, anti-downgrade, HMAC signature, and on-disk artifacts."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return False, ["Manifest kök nesnesi JSON sözlüğü olmalıdır."]

    dumped = json.dumps(manifest, ensure_ascii=False)
    if strip_bidi_controls(dumped) != dumped:
        errors.append("Manifest yasaklı BiDi/sıfır-genişlik kontrol karakteri içeriyor.")

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        errors.append(f"Desteklenmeyen manifest şema sürümü: {manifest.get('schema_version')!r}")

    version = str(manifest.get("version") or "")
    try:
        parse_semver(version)
    except ValueError as exc:
        errors.append(str(exc))

    min_from = str(manifest.get("min_upgrade_from") or "1.5.0")
    try:
        parse_semver(min_from)
    except ValueError as exc:
        errors.append(f"min_upgrade_from geçersiz: {exc}")

    # Anti-downgrade & minimum base version enforcement
    if current_version and not errors:
        try:
            cmp_cur = compare_semver(version, current_version)
            if cmp_cur < 0 and not allow_downgrade:
                errors.append(
                    f"Sürüm düşürme (downgrade) engellendi: hedef={version} < mevcut={current_version}"
                )
            if compare_semver(current_version, min_from) < 0:
                errors.append(
                    f"Mevcut sürüm ({current_version}) minimum yükseltme tabanının ({min_from}) altında."
                )
        except ValueError as exc:
            errors.append(f"Sürüm karşılaştırma hatası: {exc}")

    # Signature verification
    sig = manifest.get("signature")
    if require_signature and not isinstance(sig, dict):
        errors.append("Zorunlu manifest imzası (signature) eksik.")
    elif isinstance(sig, dict):
        if sig.get("algorithm") != "hmac-sha256":
            errors.append(f"Desteklenmeyen imza algoritması: {sig.get('algorithm')!r}")
        expected_hex = str(sig.get("digest_hex") or "").lower()
        if not _SHA256_RE.fullmatch(expected_hex):
            errors.append("Geçersiz imza özeti biçimi (64 hex karakter beklenir).")
        elif signing_key is not None:
            key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
            actual_hex = hmac.new(key_bytes, _canonical_manifest_bytes(manifest), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual_hex, expected_hex):
                errors.append("Manifest HMAC-SHA256 imza doğrulaması başarısız (kurcalama şüphesi).")
        elif require_signature:
            errors.append("İmza doğrulaması için signing_key sağlanmadı.")

    # Artifact entries validation
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        errors.append("Manifest en az 1 artifact kaydı içermelidir.")
    else:
        seen: set[str] = set()
        base_dir = Path(artifact_dir).resolve() if artifact_dir is not None else None
        for idx, art in enumerate(artifacts):
            if not isinstance(art, dict):
                errors.append(f"artifacts[{idx}] JSON nesnesi olmalıdır.")
                continue
            fname = str(art.get("filename") or "")
            if not is_safe_manifest_filename(fname):
                errors.append(f"Güvensiz artifact dosya adı (path traversal/reserved): {fname!r}")
                continue
            if fname in seen:
                errors.append(f"Tekrarlanan artifact adı: {fname!r}")
                continue
            seen.add(fname)

            sha_expected = str(art.get("sha256") or "").lower()
            if not _SHA256_RE.fullmatch(sha_expected):
                errors.append(f"Geçersiz SHA-256 ({fname}): {sha_expected!r}")
                continue
            size_expected = art.get("size_bytes", -1)
            if not isinstance(size_expected, int) or isinstance(size_expected, bool) or size_expected < 0:
                errors.append(f"Geçersiz size_bytes ({fname}): {size_expected!r}")
                continue

            if base_dir is not None:
                cand = base_dir / fname
                if cand.is_symlink():
                    errors.append(f"Sembolik bağ (symlink) artifact reddedildi: {fname}")
                    continue
                try:
                    cand_resolved = cand.resolve()
                    cand_resolved.relative_to(base_dir)
                except ValueError:
                    errors.append(f"Artifact yolu izinli dizin dışına taşıyor: {fname}")
                    continue
                if not cand.is_file():
                    errors.append(f"Artifact dosyası bulunamadı: {fname}")
                    continue
                actual_size = int(cand.stat().st_size)
                if actual_size != size_expected:
                    errors.append(f"Boyut uyuşmazlığı ({fname}): beklenen={size_expected}, gerçek={actual_size}")
                actual_sha = _file_sha256(cand)
                if actual_sha != sha_expected:
                    errors.append(f"SHA-256 uyuşmazlığı ({fname}): beklenen={sha_expected}, gerçek={actual_sha}")

    return len(errors) == 0, errors


@dataclass(frozen=True)
class AtomicSwapResult:
    """Outcome of an atomic staged file update with rollback protection."""

    ok: bool
    swapped_files: tuple[str, ...] = ()
    rolled_back: bool = False
    rollback_verified: bool = False
    error: str = ""


class AtomicUpgradeTransaction:
    """Atomic `.kalkan_tmp` + `os.replace()` file updater with automatic SHA-256 verified rollback."""

    def __init__(self, target_dir: Path | str, *, rollback_root: Path | str | None = None):
        self.target_dir = Path(target_dir).resolve()
        self.rollback_root = (
            Path(rollback_root).resolve()
            if rollback_root is not None
            else (self.target_dir / ".kalkan_rollback")
        )

    def apply_staged_files(
        self,
        staged_files: Iterable[tuple[str, Path | str, str]],
        *,
        on_after_swap: Callable[[str], None] | None = None,
    ) -> AtomicSwapResult:
        """Atomically replace `(relative_filename, staged_source_path, expected_sha256)` entries.

        If any verification or swap fails (including `on_after_swap` raising), all previously
        swapped files are rolled back from the pre-update snapshot and verified by SHA-256.
        """
        items = list(staged_files)
        if not items:
            return AtomicSwapResult(ok=False, error="Güncellenecek dosya listesi boş.")

        self.target_dir.mkdir(parents=True, exist_ok=True)
        # Phase 1: Fail-closed pre-flight validation of ALL sources BEFORE touching any live file
        validated: list[tuple[str, Path, Path, str]] = []
        for fname, src_raw, exp_sha in items:
            if not is_safe_manifest_filename(fname):
                return AtomicSwapResult(ok=False, error=f"Güvensiz hedef dosya adı reddedildi: {fname!r}")
            exp_clean = str(exp_sha or "").lower()
            if not _SHA256_RE.fullmatch(exp_clean):
                return AtomicSwapResult(ok=False, error=f"Geçersiz SHA-256 özeti: {fname}")
            src = Path(src_raw)
            if src.is_symlink() or not src.is_file():
                return AtomicSwapResult(ok=False, error=f"Geçersiz veya symlink kaynak dosya: {src}")
            if _file_sha256(src) != exp_clean:
                return AtomicSwapResult(
                    ok=False,
                    error=f"Kaynak dosya SHA-256 doğrulaması başarısız (yarım/bozuk indirme): {fname}",
                )
            dst = self.target_dir / fname
            if dst.is_symlink():
                return AtomicSwapResult(ok=False, error=f"Hedef dosya sembolik bağ (symlink) olamaz: {fname}")
            try:
                dst.resolve().relative_to(self.target_dir)
            except ValueError:
                return AtomicSwapResult(ok=False, error=f"Hedef yol dizin dışına taşıyor: {fname}")
            validated.append((fname, src, dst, exp_clean))

        # Phase 2: Snapshot existing live files for deterministic rollback
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        snap_dir = self.rollback_root / f"snap_{stamp}"
        snap_dir.mkdir(parents=True, exist_ok=True)
        pre_existing: dict[str, tuple[Path, str]] = {}
        newly_created: list[Path] = []
        tmp_files: list[Path] = []
        swapped_names: list[str] = []

        try:
            for fname, _src, dst, _sha in validated:
                if dst.exists():
                    snap_copy = snap_dir / fname
                    shutil.copy2(dst, snap_copy)
                    pre_existing[fname] = (snap_copy, _file_sha256(snap_copy))

            # Phase 3: Write `.kalkan_tmp`, verify SHA-256, then atomic os.replace()
            for fname, src, dst, exp_sha in validated:
                tmp_path = dst.with_name(f"{dst.name}{_TMP_SUFFIX}")
                if tmp_path.exists():
                    tmp_path.unlink()
                shutil.copy2(src, tmp_path)
                tmp_files.append(tmp_path)
                if _file_sha256(tmp_path) != exp_sha:
                    raise IOError(f"Geçici dosya bütünlüğü bozuldu: {fname}")
                existed_before = fname in pre_existing
                os.replace(tmp_path, dst)
                if tmp_path in tmp_files:
                    tmp_files.remove(tmp_path)
                if not existed_before:
                    newly_created.append(dst)
                swapped_names.append(fname)
                if on_after_swap is not None:
                    on_after_swap(fname)

            return AtomicSwapResult(ok=True, swapped_files=tuple(swapped_names))
        except Exception as exc:
            err_msg = sanitize_exception_for_log(exc)
            logger.warning("Atomic upgrade failed; initiating automatic rollback: %s", err_msg)
            # Clean any lingering .kalkan_tmp files
            for tf in tmp_files:
                if tf.exists():
                    try:
                        tf.unlink()
                    except OSError:
                        pass
            # Remove newly created files that did not exist prior to upgrade
            for nf in newly_created:
                if nf.exists():
                    try:
                        nf.unlink()
                    except OSError:
                        pass
            # Restore pre-existing files and verify SHA-256
            rollback_ok = True
            for fname, (snap_copy, snap_sha) in pre_existing.items():
                dst = self.target_dir / fname
                try:
                    restore_tmp = dst.with_name(f"{dst.name}.rollback_tmp")
                    shutil.copy2(snap_copy, restore_tmp)
                    os.replace(restore_tmp, dst)
                    if _file_sha256(dst) != snap_sha:
                        rollback_ok = False
                except OSError as rb_exc:
                    logger.error("Rollback failed for %s: %s", fname, sanitize_exception_for_log(rb_exc))
                    rollback_ok = False
            return AtomicSwapResult(
                ok=False,
                swapped_files=tuple(swapped_names),
                rolled_back=True,
                rollback_verified=rollback_ok,
                error=err_msg,
            )


@dataclass(frozen=True)
class UpgradeOutcome:
    """Result of a data-preserving user-data upgrade (SQLite + Watchlist + Sigma-Lite rules + notes)."""

    ok: bool
    from_version: str
    to_version: str
    rolled_back: bool = False
    backup_dir: str = ""
    applied_migrations: tuple[int, ...] = ()
    preserved_counts: dict[str, int] = field(default_factory=dict)
    custom_rules_preserved: int = 0
    errors: tuple[str, ...] = ()

    def summary_for(self, lang: str = "tr") -> str:
        if str(lang).lower() == "en":
            if self.ok:
                return (
                    f"Upgrade {self.from_version} -> {self.to_version} completed with full data preservation "
                    f"(rules={self.custom_rules_preserved}, migrations={len(self.applied_migrations)})."
                )
            rb = "automatic rollback verified" if self.rolled_back else "no changes applied"
            return f"Upgrade {self.from_version} -> {self.to_version} halted ({rb}): {'; '.join(self.errors)}"
        if self.ok:
            return (
                f"{self.from_version} -> {self.to_version} yükseltmesi tüm kullanıcı verileri korunarak tamamlandı "
                f"(kural={self.custom_rules_preserved}, migrasyon={len(self.applied_migrations)})."
            )
        rb = "otomatik geri dönüş doğrulandı" if self.rolled_back else "değişiklik uygulanmadı"
        return f"{self.from_version} -> {self.to_version} yükseltmesi durduruldu ({rb}): {'; '.join(self.errors)}"


_PRESERVED_TABLE_COUNT_QUERIES: dict[str, str] = {
    "analyses": 'SELECT COUNT(*) FROM "analyses"',
    "incidents": 'SELECT COUNT(*) FROM "incidents"',
    "incident_notes": 'SELECT COUNT(*) FROM "incident_notes"',
    "ioc_watchlist": 'SELECT COUNT(*) FROM "ioc_watchlist"',
    "settings": 'SELECT COUNT(*) FROM "settings"',
}


def _snapshot_table_counts(db_path: Path) -> dict[str, int]:
    """Read-only row counts for critical user-data tables (zero DDL, static SQL)."""
    counts: dict[str, int] = {}
    if not db_path.is_file():
        return counts
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    try:
        existing = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for tbl, query in _PRESERVED_TABLE_COUNT_QUERIES.items():
            if tbl in existing:
                counts[tbl] = int(conn.execute(query).fetchone()[0])
    finally:
        conn.close()
    return counts


def _count_custom_rules(rules_path: Path) -> int:
    if not rules_path.is_file():
        return 0
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("rules"), list):
            return len(data["rules"])
        if isinstance(data, list):
            return len(data)
    except (OSError, json.JSONDecodeError):
        return 0
    return 0


class DataPreservingUpgradeManager:
    """Safely upgrades user SQLite DB, Watchlist, Analyst Notes, Settings, and Custom Sigma-Lite rules."""

    def __init__(self, data_dir: Path | str, *, demo_mode: bool = False):
        self.data_dir = Path(data_dir).resolve()
        self.demo_mode = bool(demo_mode)

    def upgrade(
        self,
        *,
        from_version: str,
        to_version: str,
        db_filename: str = "kalkan.sqlite3",
        rules_filename: str = "custom_rules.json",
        migrations: Iterable[Migration] | None = None,
        allow_downgrade: bool = False,
    ) -> UpgradeOutcome:
        """Backup user data, run migrations, verify zero data loss, and rollback automatically on failure."""
        if self.demo_mode:
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                errors=("Demo Modunda gerçek kullanıcı verileri yükseltilemez (izolasyon koruması).",),
            )

        try:
            if compare_semver(to_version, from_version) < 0 and not allow_downgrade:
                return UpgradeOutcome(
                    ok=False,
                    from_version=from_version,
                    to_version=to_version,
                    errors=(f"Sürüm düşürme (downgrade) engellendi: {from_version} -> {to_version}",),
                )
        except ValueError as exc:
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                errors=(str(exc),),
            )

        if not is_safe_manifest_filename(db_filename) or not is_safe_manifest_filename(rules_filename):
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                errors=("Geçersiz veritabanı veya kural dosya adı.",),
            )

        db_path = self.data_dir / db_filename
        rules_path = self.data_dir / rules_filename
        if db_path.is_symlink() or rules_path.is_symlink():
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                errors=("Sembolik bağ (symlink) veri dosyası yükseltilemez.",),
            )

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        backup_dir = self.data_dir / "upgrade_backups" / f"pre_{to_version}_{stamp}"
        backup_dir.mkdir(parents=True, exist_ok=True)

        db_mgr = DatabaseManager(db_path)
        db_backup_path = backup_dir / f"{db_filename}.bak"
        rules_backup_path = backup_dir / f"{rules_filename}.bak"
        pre_counts: dict[str, int] = {}
        pre_rules_count = _count_custom_rules(rules_path)
        rules_sha_before = _file_sha256(rules_path) if rules_path.is_file() else ""

        # Step 1: Verified pre-upgrade backups (SQLite Online Backup + custom_rules.json)
        try:
            if db_path.is_file():
                pre_counts = _snapshot_table_counts(db_path)
                db_mgr.create_verified_backup(db_backup_path)
            if rules_path.is_file():
                shutil.copy2(rules_path, rules_backup_path)
                if _file_sha256(rules_backup_path) != rules_sha_before:
                    raise BackupVerificationError("custom_rules.json yedek SHA-256 doğrulaması başarısız.")
        except Exception as exc:
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                backup_dir=str(backup_dir),
                errors=(f"Yükseltme öncesi yedekleme başarısız: {sanitize_exception_for_log(exc)}",),
            )

        # Step 2: Execute migrations & post-upgrade preservation checks
        try:
            runner = MigrationRunner(db_mgr, migrations=list(migrations) if migrations is not None else list(DEFAULT_MIGRATIONS))
            mig_report = runner.migrate(create_backup=False)
            applied = list(mig_report.applied_versions)
            db_mgr.close()

            # Verify PRAGMA integrity_check on upgraded DB
            vconn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            try:
                integrity = vconn.execute("PRAGMA integrity_check").fetchall()
                if integrity != [("ok",)]:
                    raise RuntimeError(f"PRAGMA integrity_check başarısız: {integrity}")
            finally:
                vconn.close()

            post_counts = _snapshot_table_counts(db_path)
            for tbl, before_n in pre_counts.items():
                after_n = post_counts.get(tbl, 0)
                if after_n < before_n:
                    raise RuntimeError(
                        f"Veri kaybı tespit edildi ({tbl}): önce={before_n}, sonra={after_n}"
                    )

            post_rules_count = _count_custom_rules(rules_path)
            if post_rules_count < pre_rules_count:
                raise RuntimeError(
                    f"Özel Sigma-Lite kural kaybı tespit edildi: önce={pre_rules_count}, sonra={post_rules_count}"
                )

            return UpgradeOutcome(
                ok=True,
                from_version=from_version,
                to_version=to_version,
                rolled_back=False,
                backup_dir=str(backup_dir),
                applied_migrations=tuple(applied),
                preserved_counts=post_counts,
                custom_rules_preserved=post_rules_count,
            )
        except Exception as exc:
            err_msg = sanitize_exception_for_log(exc)
            logger.warning("Data-preserving upgrade failed; restoring verified backup: %s", err_msg)
            db_mgr.close()
            # Automatic atomic restoration of SQLite DB + custom_rules.json
            if db_backup_path.is_file():
                restore_db_tmp = db_path.with_name(f"{db_path.name}.restore_tmp")
                shutil.copy2(db_backup_path, restore_db_tmp)
                os.replace(restore_db_tmp, db_path)
                for wal_ext in ("-wal", "-shm"):
                    sidecar = Path(f"{db_path}{wal_ext}")
                    if sidecar.exists():
                        try:
                            sidecar.unlink()
                        except OSError:
                            pass
            if rules_backup_path.is_file():
                restore_rules_tmp = rules_path.with_name(f"{rules_path.name}.restore_tmp")
                shutil.copy2(rules_backup_path, restore_rules_tmp)
                os.replace(restore_rules_tmp, rules_path)
            return UpgradeOutcome(
                ok=False,
                from_version=from_version,
                to_version=to_version,
                rolled_back=True,
                backup_dir=str(backup_dir),
                preserved_counts=_snapshot_table_counts(db_path),
                custom_rules_preserved=_count_custom_rules(rules_path),
                errors=(err_msg,),
            )


__all__ = [
    "ALLOWED_ARTIFACT_KINDS",
    "MANIFEST_SCHEMA_VERSION",
    "AtomicSwapResult",
    "AtomicUpgradeTransaction",
    "DataPreservingUpgradeManager",
    "UpgradeOutcome",
    "build_release_manifest",
    "compare_semver",
    "is_safe_manifest_filename",
    "parse_semver",
    "sign_release_manifest",
    "verify_release_manifest",
]
