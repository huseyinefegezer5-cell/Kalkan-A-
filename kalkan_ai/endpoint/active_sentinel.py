"""Pure-Python core filtering, fingerprinting, rate-limiting, and config model for Active Sentinel (PAKET 3G).

Security & Safety Invariants:
- Opt-in by default (`downloads_enabled=False`, `imap_enabled=False`).
- Strictly read-only (`Tespit != Engelleme`): NEVER deletes, renames, quarantines, or executes files.
- Never stores or accepts IMAP passwords/credentials in `SentinelConfig`.
- Skips incomplete/temporary browser downloads (`.crdownload`, `.part`, `.tmp`, `~$...`, hidden files),
  0-byte files, locked files, and files exceeding `MAX_FILE_SIZE_BYTES` (25 MB).
"""
from __future__ import annotations

import os
import re
import stat
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from kalkan_ai.engines.file_static_analyzer import MAX_FILE_SIZE_BYTES, FileStaticAnalysisReport

SENTINEL_SETTINGS_KEY = "active_sentinel_config"
ALLOWED_IMAP_INTERVAL_MINUTES: tuple[int, ...] = (15, 30, 60)
DEFAULT_IMAP_INTERVAL_MINUTES = 15
MAX_SEEN_FINGERPRINTS = 500
DEFAULT_NOTIFICATION_COOLDOWN_SECONDS = 5.0

IGNORED_TEMP_SUFFIXES: frozenset[str] = frozenset(
    {
        ".crdownload",
        ".part",
        ".tmp",
        ".partial",
        ".download",
        ".opdownload",
    }
)
IGNORED_TEMP_PREFIXES: tuple[str, ...] = ("~$", ".~")
IGNORED_EXACT_NAMES: frozenset[str] = frozenset({"desktop.ini", "thumbs.db", ".ds_store"})

_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

FileFingerprint = tuple[str, int, int]  # (resolved_path, mtime_ns, size_bytes)


def _clean_single_line(raw: Any, *, max_len: int = 180) -> str:
    text = str(raw or "")
    if not text:
        return ""
    text = _ZERO_WIDTH_BIDI_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = " ".join(text.split())
    if max_len > 0 and len(text) > max_len:
        return text[: max_len - 1].rstrip() + "…"
    return text


def normalize_imap_interval(raw: Any) -> int:
    """Normalize periodic IMAP interval to one of the allowed safe intervals (15, 30, 60 min)."""
    if isinstance(raw, bool) or raw is None:
        return DEFAULT_IMAP_INTERVAL_MINUTES
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_IMAP_INTERVAL_MINUTES
    if val in ALLOWED_IMAP_INTERVAL_MINUTES:
        return val
    return DEFAULT_IMAP_INTERVAL_MINUTES


@dataclass(frozen=True)
class SentinelConfig:
    """Non-sensitive Active Sentinel preferences (always opt-in by default; zero credentials)."""

    downloads_enabled: bool = False
    downloads_dir: str = ""
    imap_enabled: bool = False
    imap_interval_minutes: int = DEFAULT_IMAP_INTERVAL_MINUTES
    tray_notifications: bool = True

    def resolved_downloads_dir(self) -> Path:
        raw = (self.downloads_dir or "").strip()
        if raw:
            return Path(raw).expanduser()
        return Path.home() / "Downloads"

    def to_dict(self) -> dict[str, Any]:
        """Serialize strictly non-sensitive preference fields only (never passwords/tokens)."""
        return {
            "downloads_enabled": bool(self.downloads_enabled),
            "downloads_dir": str(self.downloads_dir or "").strip(),
            "imap_enabled": bool(self.imap_enabled),
            "imap_interval_minutes": normalize_imap_interval(self.imap_interval_minutes),
            "tray_notifications": bool(self.tray_notifications),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "SentinelConfig":
        if not isinstance(raw, dict):
            return cls()
        return cls(
            downloads_enabled=bool(raw.get("downloads_enabled", False)),
            downloads_dir=str(raw.get("downloads_dir") or "").strip(),
            imap_enabled=bool(raw.get("imap_enabled", False)),
            imap_interval_minutes=normalize_imap_interval(raw.get("imap_interval_minutes")),
            tray_notifications=bool(raw.get("tray_notifications", True)),
        )


def is_ignored_temp_file(path: str | Path) -> bool:
    """Return True for partial browser downloads, Office lock files, temp/system/hidden files."""
    name = Path(path).name
    if not name:
        return True
    low = name.lower()
    if low in IGNORED_EXACT_NAMES:
        return True
    if name.startswith(".") or any(name.startswith(pref) for pref in IGNORED_TEMP_PREFIXES):
        return True
    suffixes = [s.lower() for s in Path(name).suffixes]
    if suffixes and suffixes[-1] in IGNORED_TEMP_SUFFIXES:
        return True
    return False


def compute_file_fingerprint(
    path: str | Path,
    *,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
    check_readable: bool = True,
) -> tuple[FileFingerprint | None, str]:
    """Safely inspect a candidate file without modifying it and return ((path, mtime_ns, size), status).

    Status values:
      - "ok": ready for read-only static analysis
      - "ignored_temp": temporary/partial/hidden file
      - "not_regular": missing or non-regular file (e.g. directory)
      - "empty": 0-byte incomplete download
      - "too_large": exceeds `max_size_bytes` (default 25 MB)
      - "locked": `PermissionError` / `OSError` while browser/OS holds write lock
    """
    p = Path(path)
    if is_ignored_temp_file(p):
        return None, "ignored_temp"

    try:
        st = os.stat(p)
    except PermissionError:
        return None, "locked"
    except FileNotFoundError:
        return None, "not_regular"
    except OSError:
        return None, "locked"

    if not stat.S_ISREG(st.st_mode):
        return None, "not_regular"
    if st.st_size <= 0:
        return None, "empty"
    if st.st_size > max_size_bytes:
        return None, "too_large"

    if check_readable:
        try:
            with open(p, "rb") as fh:
                fh.read(1)
        except (PermissionError, OSError):
            return None, "locked"

    try:
        resolved = str(p.resolve())
    except OSError:
        resolved = str(p)
    return (resolved, int(st.st_mtime_ns), int(st.st_size)), "ok"


class SeenFingerprintCache:
    """Bounded FIFO cache of `(resolved_path, mtime_ns, size)` tuples to prevent duplicate scans."""

    def __init__(self, *, max_entries: int = MAX_SEEN_FINGERPRINTS):
        self._max_entries = max(1, int(max_entries))
        self._items: OrderedDict[FileFingerprint, None] = OrderedDict()

    def __len__(self) -> int:
        return len(self._items)

    def contains(self, fp: FileFingerprint) -> bool:
        return fp in self._items

    def add(self, fp: FileFingerprint) -> None:
        if fp in self._items:
            self._items.move_to_end(fp)
            return
        self._items[fp] = None
        while len(self._items) > self._max_entries:
            self._items.popitem(last=False)

    def clear(self) -> None:
        self._items.clear()

    def seed_directory(self, directory: str | Path, *, max_size_bytes: int = MAX_FILE_SIZE_BYTES) -> int:
        """Mark all pre-existing regular files in `directory` as already seen so startup doesn't flood scans."""
        root = Path(directory)
        if not root.exists() or not root.is_dir():
            return 0
        count = 0
        try:
            entries = list(root.iterdir())
        except OSError:
            return 0
        for entry in entries:
            fp, status = compute_file_fingerprint(entry, max_size_bytes=max_size_bytes, check_readable=False)
            if status == "ok" and fp is not None:
                self.add(fp)
                count += 1
        return count


class NotificationRateLimiter:
    """Cooldown-based rate limiter preventing system tray notification storms on bulk file copies."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
        clock: Callable[[], float] | None = None,
    ):
        self._cooldown = max(0.0, float(cooldown_seconds))
        self._clock = clock or time.monotonic
        self._last_sent_at: float | None = None
        self._suppressed_count: int = 0

    @property
    def suppressed_count(self) -> int:
        return self._suppressed_count

    def allow_now(self) -> tuple[bool, int]:
        """Return `(allowed, suppressed_since_last)`. Resets suppressed counter when allowed."""
        now = float(self._clock())
        if self._last_sent_at is None or (now - self._last_sent_at) >= self._cooldown:
            suppressed = self._suppressed_count
            self._suppressed_count = 0
            self._last_sent_at = now
            return True, suppressed
        self._suppressed_count += 1
        return False, self._suppressed_count

    def reset(self) -> None:
        self._last_sent_at = None
        self._suppressed_count = 0


def is_suspicious_file_report(report: FileStaticAnalysisReport) -> bool:
    """Return True when a completed read-only static analysis report warrants a Sentinel alert."""
    if not report.ok:
        return False
    if report.risk_level in {"MEDIUM", "HIGH", "CRITICAL"}:
        return True
    if report.rule_matches or report.local_intel_matches:
        return True
    if report.double_extension or report.extension_mismatch:
        return True
    return False


def format_sentinel_alert_text(
    report: FileStaticAnalysisReport,
    *,
    lang: str = "tr",
    suppressed_extra: int = 0,
) -> tuple[str, str]:
    """Build sanitized single-line `(title, body)` notification text for a suspicious downloaded file."""
    fname = _clean_single_line(report.file_name, max_len=64) or "dosya"
    risk = _clean_single_line(report.risk_level, max_len=16) or "HIGH"
    rules_cnt = len(report.rule_matches)
    intel_cnt = len(report.local_intel_matches)

    if str(lang or "tr").strip().lower() == "en":
        title = "Kalkan AI · Active Sentinel"
        parts = [f"Suspicious file: {fname} ({risk})"]
        if rules_cnt:
            parts.append(f"{rules_cnt} rule match(es)")
        if intel_cnt:
            parts.append(f"{intel_cnt} local IOC match(es)")
        if suppressed_extra > 0:
            parts.append(f"+{suppressed_extra} more")
        body = _clean_single_line(" · ".join(parts), max_len=180)
        return title, body

    title = "Kalkan AI · Aktif Nöbetçi"
    parts = [f"Şüpheli dosya: {fname} ({risk})"]
    if rules_cnt:
        parts.append(f"{rules_cnt} kural eşleşmesi")
    if intel_cnt:
        parts.append(f"{intel_cnt} yerel IOC eşleşmesi")
    if suppressed_extra > 0:
        parts.append(f"+{suppressed_extra} ek bildirim")
    body = _clean_single_line(" · ".join(parts), max_len=180)
    return title, body


__all__ = [
    "ALLOWED_IMAP_INTERVAL_MINUTES",
    "DEFAULT_IMAP_INTERVAL_MINUTES",
    "DEFAULT_NOTIFICATION_COOLDOWN_SECONDS",
    "FileFingerprint",
    "IGNORED_EXACT_NAMES",
    "IGNORED_TEMP_PREFIXES",
    "IGNORED_TEMP_SUFFIXES",
    "MAX_SEEN_FINGERPRINTS",
    "NotificationRateLimiter",
    "SENTINEL_SETTINGS_KEY",
    "SeenFingerprintCache",
    "SentinelConfig",
    "compute_file_fingerprint",
    "format_sentinel_alert_text",
    "is_ignored_temp_file",
    "is_suspicious_file_report",
    "normalize_imap_interval",
]
