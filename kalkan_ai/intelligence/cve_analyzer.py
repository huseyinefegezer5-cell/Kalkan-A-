"""Offline-resilient CVE Threat Intelligence analyzer with local SQLite caching and TTL management.

Security & privacy invariants:
- External network requests are strictly limited to NVD API 2.0 and CISA KEV via allowlisted clients.
- API failures, timeouts, rate limits, or malformed payloads NEVER wipe or invalidate local SQLite cache.
- Partial batch persistence errors roll back atomically via UnitOfWork, keeping prior cached data intact.
- CVSS score/severity and CISA KEV status are strictly separated; KEV listing is NEVER presented as
  standalone proof that the local device is vulnerable.
- Turkish summaries use strictly local LM Studio (<UNTRUSTED_INPUT> isolated) and are cached locally.
- Zero patching, software updates, service stopping, or OS configuration changes.
"""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Callable

from kalkan_ai.ai.local_llm import LocalLMStudioClient
from kalkan_ai.ai.prompt_manager import SOC_SYSTEM_PROMPT, build_cve_prompt
from kalkan_ai.ai.response_validator import VulnerabilitySummary
from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials
from kalkan_ai.core.schemas import CveRecord
from kalkan_ai.database.connection import DatabaseManager, UnitOfWork
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.settings_repo import SettingsRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.intelligence.bod2604_classifier import classify_kev_bod2604
from kalkan_ai.intelligence.cisa_kev_client import CisaKevApiError, CisaKevClient, DEFAULT_KEV_URL
from kalkan_ai.intelligence.nvd_client import (
    DEFAULT_NVD_URL,
    NvdApiError,
    NvdClient,
    detect_cve_record_status,
    normalize_exact_cve_id,
)

_logger = get_logger("kalkan_ai.intelligence.cve_analyzer")

SYNC_META_SETTINGS_KEY = "cve_sync_metadata"
CVE_STATUS_SETTINGS_KEY = "cve_record_statuses"
DEFAULT_CACHE_TTL_HOURS = 24
KEV_NON_PROOF_NOTE_TR = (
    "CISA KEV kaydı bu zafiyetin doğada aktif sömürüldüğünü bildirir; tek başına bu cihazda "
    "zafiyet bulunduğunun kesin kanıtı değildir. Kurulu yazılım sürümünü ve yama durumunu doğrulayın."
)
DISPUTED_WARNING_PREFIX_TR = (
    "TARTIŞMALI KAYIT (DISPUTED): Bu CVE kaydının geçerliliği NVD ve üretici kaynakları arasında tartışmalıdır. "
)
_EN_ISSUES_RE = re.compile(r"\bissues\b", re.IGNORECASE)
_EN_ISSUE_RE = re.compile(r"\bissue\b", re.IGNORECASE)


def _normalize_tr_cve_terminology(text: str) -> str:
    """Replace stray untranslated English 'issue/issues' words in Turkish CVE summaries."""
    if not text:
        return text
    cleaned = _EN_ISSUES_RE.sub("güvenlik açıkları", text)
    return _EN_ISSUE_RE.sub("güvenlik açığı", cleaned)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_timestamp_stale(
    iso_timestamp: str,
    *,
    ttl_hours: int = DEFAULT_CACHE_TTL_HOURS,
    now: datetime | None = None,
) -> bool:
    """Return True if timestamp is missing, invalid, or older than ttl_hours."""
    parsed = _parse_iso(iso_timestamp)
    if parsed is None:
        return True
    ref_now = now or _utc_now()
    return (ref_now - parsed) > timedelta(hours=max(1, int(ttl_hours)))


@dataclass(frozen=True)
class CveSyncStatus:
    """Persistent cache freshness and last synchronization telemetry."""

    status: str = "never_synced"  # never_synced | ok | partial | offline_fallback | error
    last_nvd_sync_at: str = ""
    last_kev_sync_at: str = ""
    last_kev_feed_released: str = ""
    last_error: str = ""
    cache_ttl_hours: int = DEFAULT_CACHE_TTL_HOURS
    cached_count: int = 0
    is_stale: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "last_nvd_sync_at": self.last_nvd_sync_at,
            "last_kev_sync_at": self.last_kev_sync_at,
            "last_kev_feed_released": self.last_kev_feed_released,
            "last_error": self.last_error,
            "cache_ttl_hours": self.cache_ttl_hours,
            "cached_count": self.cached_count,
            "is_stale": self.is_stale,
        }


@dataclass(frozen=True)
class CveQueryResult:
    """Structured CVE lookup response separating live results, live not-found, cache hits, and API errors."""

    records: tuple[dict[str, Any], ...]
    source_mode: str  # live | live_partial_kev | live_not_found | cache | offline_cache | api_error_empty
    from_cache: bool
    is_stale: bool
    kev_available: bool
    warning_tr: str = ""
    sync_status: CveSyncStatus = field(default_factory=CveSyncStatus)
    queried_cve_id: str = ""
    exact_match_found: bool | None = None
    nvd_source_status: dict[str, Any] = field(default_factory=dict)
    kev_source_status: dict[str, Any] = field(default_factory=dict)


class CveAnalyzer:
    """Coordinates NVD 2.0 + CISA KEV syncing, offline SQLite cache fallback, and local Turkish summaries."""

    def __init__(
        self,
        *,
        cve_repo: CveRepository,
        settings_repo: SettingsRepository | None = None,
        nvd_client: NvdClient | None = None,
        kev_client: CisaKevClient | None = None,
        llm_client: LocalLMStudioClient | None = None,
        cache_ttl_hours: int = DEFAULT_CACHE_TTL_HOURS,
        now_fn: Callable[[], datetime] = _utc_now,
        threat_intel_repo: ThreatIntelRepository | None = None,
    ):
        self.cve_repo = cve_repo
        self.settings_repo = settings_repo
        self.nvd_client = nvd_client or NvdClient()
        self.kev_client = kev_client or CisaKevClient()
        self.llm_client = llm_client
        self.cache_ttl_hours = max(1, int(cache_ttl_hours))
        self._now = now_fn
        self.threat_intel_repo = threat_intel_repo

    def _is_source_enabled(self, source_key: str) -> bool:
        """Check whether a threat source is enabled; defaults to True when threat_intel_repo is not wired."""
        if self.threat_intel_repo is None:
            return True
        src = self.threat_intel_repo.get_source(source_key)
        if src is None:
            return True
        return bool(src.get("enabled", True))

    def _record_source_success(self, source_key: str) -> None:
        if self.threat_intel_repo is not None:
            self.threat_intel_repo.record_source_success(source_key)

    def _record_source_error(self, source_key: str, error_summary: str) -> None:
        if self.threat_intel_repo is not None:
            self.threat_intel_repo.record_source_error(source_key, error_summary)

    def _build_source_status(
        self,
        *,
        source_key: str,
        source_enabled: bool,
        from_cache: bool,
        cached_at: str,
    ) -> dict[str, Any]:
        return {
            "source_key": source_key,
            "source_enabled": bool(source_enabled),
            "from_cache": bool(from_cache),
            "cached_at": str(cached_at or ""),
            "is_stale": is_timestamp_stale(cached_at, ttl_hours=self.cache_ttl_hours, now=self._now())
            if from_cache
            else False,
        }

    def _atomic_transaction(self):
        db = getattr(self.cve_repo, "db", None)
        if isinstance(db, DatabaseManager):
            return UnitOfWork(db)
        return nullcontext()

    def _load_meta(self) -> dict[str, Any]:
        if self.settings_repo is None:
            return {}
        raw = self.settings_repo.get(SYNC_META_SETTINGS_KEY, default={})
        return dict(raw) if isinstance(raw, dict) else {}

    def _save_meta(self, meta: dict[str, Any]) -> None:
        if self.settings_repo is not None:
            self.settings_repo.set(SYNC_META_SETTINGS_KEY, meta)

    def _load_status_map(self) -> dict[str, str]:
        if self.settings_repo is None:
            return {}
        raw = self.settings_repo.get(CVE_STATUS_SETTINGS_KEY, default={})
        return {str(k).upper(): str(v).upper() for k, v in raw.items()} if isinstance(raw, dict) else {}

    def _save_status_map(self, statuses: dict[str, str]) -> None:
        if self.settings_repo is not None:
            # Keep bounded to avoid unbounded growth in settings table
            bounded = dict(list(statuses.items())[-500:])
            self.settings_repo.set(CVE_STATUS_SETTINGS_KEY, bounded)

    def _resolve_record_status(
        self,
        cve_id: str,
        description: str = "",
        explicit_status: str = "",
    ) -> str:
        from_explicit = detect_cve_record_status(explicit_status, None, description)
        if from_explicit != "ACTIVE":
            return from_explicit
        stored = self._load_status_map().get((cve_id or "").strip().upper(), "")
        if stored in {"REJECTED", "DISPUTED"}:
            return stored
        return "ACTIVE"

    def _sanitize_error(self, message: str) -> str:
        api_key = getattr(self.nvd_client, "_api_key", "")
        return redact_credentials(str(message), api_key)[:400]

    def get_sync_status(self) -> CveSyncStatus:
        """Return current cache freshness, last successful sync timestamps, and last error."""
        meta = self._load_meta()
        cached_count = self.cve_repo.count_cached()
        last_nvd = str(meta.get("last_nvd_sync_at") or "")
        latest_row_ts = self.cve_repo.latest_cached_at()
        effective_ts = last_nvd or latest_row_ts
        stale = cached_count == 0 or is_timestamp_stale(
            effective_ts,
            ttl_hours=self.cache_ttl_hours,
            now=self._now(),
        )
        return CveSyncStatus(
            status=str(meta.get("status") or ("ok" if cached_count > 0 else "never_synced")),
            last_nvd_sync_at=last_nvd,
            last_kev_sync_at=str(meta.get("last_kev_sync_at") or ""),
            last_kev_feed_released=str(meta.get("last_kev_feed_released") or ""),
            last_error=str(meta.get("last_error") or ""),
            cache_ttl_hours=self.cache_ttl_hours,
            cached_count=cached_count,
            is_stale=stale,
        )

    @staticmethod
    def record_to_dict(
        record: CveRecord,
        *,
        kev_entry: dict[str, Any] | None = None,
        kev_check: str = "cached",
        kev_error: str = "",
        kev_feed_released: str = "",
        from_cache: bool = False,
        is_stale: bool = False,
        record_status: str = "",
        vuln_status: str = "",
    ) -> dict[str, Any]:
        """Convert a CveRecord into the UI/engine dictionary separating CVSS, KEV, and NVD record status."""
        cvss_dict = (
            {
                "score": record.cvss_score,
                "severity": record.cvss_severity or None,
                "version": record.cvss_version or None,
            }
            if (record.cvss_score is not None or record.cvss_severity or record.cvss_version)
            else None
        )
        effective_kev = kev_entry
        if effective_kev is None and record.kev_listed:
            effective_kev = {"cveID": record.cve_id, "dueDate": record.kev_due_date}
        bod_26_04 = (
            effective_kev.get("bod_26_04")
            if isinstance(effective_kev, dict) and isinstance(effective_kev.get("bod_26_04"), dict)
            else (classify_kev_bod2604(effective_kev).to_dict() if effective_kev is not None else None)
        )
        resolved_status = (
            record_status.upper()
            if record_status and record_status.upper() in {"ACTIVE", "REJECTED", "DISPUTED"}
            else detect_cve_record_status(vuln_status, None, record.description)
        )
        return {
            "id": record.cve_id,
            "description": record.description,
            "affected_products": list(record.affected_cpes),
            "published": record.published,
            "modified": record.modified,
            "cvss": cvss_dict,
            "kev": effective_kev,
            "kev_listed": bool(record.kev_listed),
            "kev_due_date": record.kev_due_date,
            "bod_26_04": bod_26_04,
            "kev_check": kev_check,
            "kev_error": kev_error,
            "kev_local_vulnerability_proof": False,
            "kev_disclaimer_tr": KEV_NON_PROOF_NOTE_TR if record.kev_listed else "",
            "vuln_status": vuln_status or resolved_status,
            "record_status": resolved_status,
            "turkish_summary": record.turkish_summary,
            "cached_at": record.cached_at,
            "from_cache": from_cache,
            "is_stale": is_stale,
            "retrieved_at": record.cached_at,
            "kev_feed_released": kev_feed_released,
            "source": "Yerel SQLite Önbellek (NVD/KEV)" if from_cache else "NVD API 2.0",
            "kev_source": DEFAULT_KEV_URL,
            "nvd_source": DEFAULT_NVD_URL,
            "url": f"https://nvd.nist.gov/vuln/detail/{record.cve_id}",
        }

    def query_offline_cache(
        self,
        keyword: str = "",
        *,
        limit: int = 15,
        latest: bool = False,
        kev_only: bool = False,
    ) -> CveQueryResult:
        """Query strictly from local SQLite cache with zero external network calls."""
        exact_cve_id = normalize_exact_cve_id(keyword)
        cached_rows = self.cve_repo.search_cached_filtered(
            keyword=exact_cve_id or keyword,
            kev_only=kev_only,
            latest_days=30 if (latest and not exact_cve_id) else None,
            limit=limit,
        )
        sync_status = self.get_sync_status()
        status_map = self._load_status_map()
        records = tuple(
            self.record_to_dict(
                rec,
                kev_check="confirmed" if rec.kev_listed else "cached_not_listed",
                kev_feed_released=sync_status.last_kev_feed_released,
                from_cache=True,
                is_stale=is_timestamp_stale(rec.cached_at, ttl_hours=self.cache_ttl_hours, now=self._now()),
                record_status=status_map.get(rec.cve_id.upper(), ""),
            )
            for rec in cached_rows
        )
        exact_found: bool | None = (
            any(str(r.get("id", "")).upper() == exact_cve_id for r in records)
            if exact_cve_id is not None
            else None
        )
        any_stale = any(bool(r.get("is_stale")) for r in records) or sync_status.is_stale
        warning = ""
        if not records:
            warning = (
                f"Yerel önbellekte {exact_cve_id} için tam eşleşme bulunamadı."
                if exact_cve_id
                else "Yerel önbellekte arama kriterine uyan CVE kaydı bulunamadı."
            )
        elif any_stale:
            warning = (
                "Yerel CVE önbelleği güncelliğini yitirmiş (TTL aşıldı) — gösterilen veriler güncel canlı sonuç değildir. "
                "İnternet bağlantısı sağlandığında 'NVD'den Yenile' ile güncelleme önerilir."
            )
        nvd_enabled = self._is_source_enabled("nvd_api_2")
        kev_enabled = self._is_source_enabled("cisa_kev")
        return CveQueryResult(
            records=records,
            source_mode="cache",
            from_cache=True,
            is_stale=any_stale,
            kev_available=bool(sync_status.last_kev_sync_at or any(r.kev_listed for r in cached_rows)),
            warning_tr=warning,
            sync_status=sync_status,
            queried_cve_id=exact_cve_id or "",
            exact_match_found=exact_found,
            nvd_source_status=self._build_source_status(
                source_key="nvd_api_2",
                source_enabled=nvd_enabled,
                from_cache=True,
                cached_at=sync_status.last_nvd_sync_at,
            ),
            kev_source_status=self._build_source_status(
                source_key="cisa_kev",
                source_enabled=kev_enabled,
                from_cache=True,
                cached_at=sync_status.last_kev_sync_at,
            ),
        )

    def sync_kev_catalog(self, *, force_refresh: bool = True) -> tuple[int, CveSyncStatus]:
        """Sync CISA KEV entries into local SQLite cache atomically without erasing existing NVD details."""
        if not self._is_source_enabled("cisa_kev"):
            raise PermissionError(
                "CISA KEV kaynağı devre dışı bırakılmış. Senkronizasyon için önce İstihbarat Kaynakları sekmesinden etkinleştirin."
            )
        now_iso = self._now().isoformat(timespec="seconds")
        meta = self._load_meta()
        try:
            snapshot = self.kev_client.fetch_kev(force_refresh=force_refresh)
        except CisaKevApiError as exc:
            safe_err = self._sanitize_error(str(exc))
            meta["status"] = "error" if not meta.get("last_nvd_sync_at") else "partial"
            meta["last_error"] = safe_err
            self._save_meta(meta)
            self._record_source_error("cisa_kev", safe_err)
            raise

        records_to_upsert: list[CveRecord] = []
        for cve_id, item in snapshot.entries.items():
            desc = str(item.get("shortDescription") or item.get("vulnerabilityName") or "")
            records_to_upsert.append(
                CveRecord(
                    cve_id=cve_id,
                    published=str(item.get("dateAdded") or ""),
                    modified="",
                    cvss_score=None,
                    cvss_severity="",
                    cvss_version="",
                    kev_listed=True,
                    kev_due_date=str(item.get("dueDate") or ""),
                    description=desc,
                    affected_cpes=[],
                    turkish_summary=None,
                    cached_at=now_iso,
                )
            )

        with self._atomic_transaction():
            self.cve_repo.upsert_many(records_to_upsert, preserve_existing_kev=True)
            meta["last_kev_sync_at"] = now_iso
            meta["last_kev_feed_released"] = snapshot.date_released
            meta["status"] = "ok"
            meta["last_error"] = ""
            self._save_meta(meta)

        self._record_source_success("cisa_kev")
        return len(records_to_upsert), self.get_sync_status()

    def search_cves(
        self,
        keyword: str = "",
        limit: int = 15,
        latest: bool = False,
        *,
        force_refresh: bool = False,
        offline_only: bool = False,
    ) -> CveQueryResult:
        """Search CVEs using exact CVE ID matching, fresh local cache, live NVD+KEV sync, and explicit error states."""
        exact_cve_id = normalize_exact_cve_id(keyword)
        effective_kw = exact_cve_id or (keyword or "").strip()

        if offline_only:
            return self.query_offline_cache(keyword=effective_kw, limit=limit, latest=latest)

        nvd_enabled = self._is_source_enabled("nvd_api_2")
        kev_enabled = self._is_source_enabled("cisa_kev")

        # When NVD is disabled, NEVER make a live NVD HTTP request (even if force_refresh=True).
        # CISA KEV remains completely independent: if KEV is enabled and refresh is needed, sync KEV alone.
        if not nvd_enabled:
            kev_live_refreshed = False
            kev_note = ""
            meta_now = self._load_meta()
            if kev_enabled and (
                force_refresh
                or is_timestamp_stale(
                    str(meta_now.get("last_kev_sync_at") or ""),
                    ttl_hours=self.cache_ttl_hours,
                    now=self._now(),
                )
            ):
                try:
                    self.sync_kev_catalog(force_refresh=force_refresh)
                    kev_live_refreshed = True
                except CisaKevApiError as exc:
                    kev_note = f" CISA KEV senkronizasyonu başarısız oldu ({self._sanitize_error(str(exc))}); mevcut yerel KEV bayrakları korundu."

            fallback = self.query_offline_cache(keyword=effective_kw, limit=limit, latest=latest)
            sync_st = self.get_sync_status()
            nvd_last_str = sync_st.last_nvd_sync_at or "hiç senkronize edilmedi"
            warn_parts = [
                f"NVD API 2.0 kaynağı devre dışı bırakıldığı için canlı sorgu/yenileme yapılmadı (Son NVD: {nvd_last_str})."
            ]
            if fallback.warning_tr:
                warn_parts.append(fallback.warning_tr)
            if not kev_enabled:
                warn_parts.append("CISA KEV kaynağı da devre dışı; mevcut yerel KEV bayrakları korundu.")
            elif kev_live_refreshed:
                warn_parts.append("CISA KEV kataloğu bağımsız olarak güncellendi.")
            elif kev_note:
                warn_parts.append(kev_note.strip())

            return CveQueryResult(
                records=fallback.records,
                source_mode="offline_cache",
                from_cache=True,
                is_stale=fallback.is_stale,
                kev_available=bool(kev_live_refreshed or fallback.kev_available),
                warning_tr=" ".join(warn_parts),
                sync_status=sync_st,
                queried_cve_id=exact_cve_id or "",
                exact_match_found=fallback.exact_match_found,
                nvd_source_status=self._build_source_status(
                    source_key="nvd_api_2",
                    source_enabled=False,
                    from_cache=True,
                    cached_at=sync_st.last_nvd_sync_at,
                ),
                kev_source_status=self._build_source_status(
                    source_key="cisa_kev",
                    source_enabled=kev_enabled,
                    from_cache=not kev_live_refreshed,
                    cached_at=sync_st.last_kev_sync_at,
                ),
            )

        # Serve directly from local cache ONLY when fresh and (for exact CVE queries) an exact match exists.
        if not force_refresh:
            if exact_cve_id is not None:
                exact_rec = self.cve_repo.get(exact_cve_id)
                cached = [exact_rec] if exact_rec is not None else []
            else:
                cached = self.cve_repo.search_cached_filtered(
                    keyword=effective_kw,
                    latest_days=30 if latest else None,
                    limit=limit,
                )
            if cached and all(
                not is_timestamp_stale(r.cached_at, ttl_hours=self.cache_ttl_hours, now=self._now())
                for r in cached
            ):
                sync_status = self.get_sync_status()
                status_map = self._load_status_map()
                records = tuple(
                    self.record_to_dict(
                        rec,
                        kev_check="confirmed" if rec.kev_listed else "cached_not_listed",
                        kev_feed_released=sync_status.last_kev_feed_released,
                        from_cache=True,
                        is_stale=False,
                        record_status=status_map.get(rec.cve_id.upper(), ""),
                    )
                    for rec in cached
                )
                return CveQueryResult(
                    records=records,
                    source_mode="cache",
                    from_cache=True,
                    is_stale=False,
                    kev_available=True,
                    warning_tr="",
                    sync_status=sync_status,
                    queried_cve_id=exact_cve_id or "",
                    exact_match_found=True if exact_cve_id else None,
                    nvd_source_status=self._build_source_status(
                        source_key="nvd_api_2",
                        source_enabled=nvd_enabled,
                        from_cache=True,
                        cached_at=sync_status.last_nvd_sync_at,
                    ),
                    kev_source_status=self._build_source_status(
                        source_key="cisa_kev",
                        source_enabled=kev_enabled,
                        from_cache=True,
                        cached_at=sync_status.last_kev_sync_at,
                    ),
                )

        now_iso = self._now().isoformat(timespec="seconds")
        meta = self._load_meta()

        # 1. Fetch NVD 2.0 (falls back to preserved local SQLite cache on API error — NEVER mislabeled as "not found")
        try:
            nvd_items = self.nvd_client.fetch_cves(keyword=effective_kw, limit=limit, latest=latest)
        except NvdApiError as exc:
            safe_err = self._sanitize_error(str(exc))
            _logger.warning("NVD API senkronizasyonu başarısız; yerel önbelleğe dönülüyor: %s", safe_err)
            meta["status"] = "offline_fallback"
            meta["last_error"] = safe_err
            self._save_meta(meta)
            self._record_source_error("nvd_api_2", safe_err)
            fallback = self.query_offline_cache(keyword=effective_kw, limit=limit, latest=latest)
            if fallback.records:
                warning = (
                    f"NVD API erişilemedi ({safe_err}). Canlı sonuç yerine yerel önbellekteki "
                    f"{len(fallback.records)} kayıt gösteriliyor (güncel canlı veri değildir)."
                )
                mode = "offline_cache"
            else:
                warning = (
                    f"NVD API erişilemedi ({safe_err}). Yerel önbellekte eşleşen kayıt bulunamadı "
                    "(bu durum NVD'de kaydın bulunmadığı anlamına gelmez; bağlantı sağlanınca tekrar deneyin)."
                )
                mode = "api_error_empty"
            sync_st = self.get_sync_status()
            return CveQueryResult(
                records=fallback.records,
                source_mode=mode,
                from_cache=True,
                is_stale=True if fallback.records else fallback.is_stale,
                kev_available=fallback.kev_available,
                warning_tr=warning,
                sync_status=sync_st,
                queried_cve_id=exact_cve_id or "",
                exact_match_found=fallback.exact_match_found,
                nvd_source_status=self._build_source_status(
                    source_key="nvd_api_2",
                    source_enabled=nvd_enabled,
                    from_cache=True,
                    cached_at=sync_st.last_nvd_sync_at,
                ),
                kev_source_status=self._build_source_status(
                    source_key="cisa_kev",
                    source_enabled=kev_enabled,
                    from_cache=True,
                    cached_at=sync_st.last_kev_sync_at,
                ),
            )

        # Live NVD call succeeded with 0 matches: explicitly distinct from API error!
        if not nvd_items:
            meta["last_nvd_sync_at"] = now_iso
            meta["status"] = "ok"
            meta["last_error"] = ""
            self._save_meta(meta)
            self._record_source_success("nvd_api_2")
            not_found_msg = (
                f"NVD veritabanında {exact_cve_id} için tam eşleşme bulunamadı."
                if exact_cve_id
                else "NVD veritabanında arama kriterine uyan kayıt bulunamadı."
            )
            sync_st = self.get_sync_status()
            return CveQueryResult(
                records=(),
                source_mode="live_not_found",
                from_cache=False,
                is_stale=False,
                kev_available=kev_enabled,
                warning_tr=not_found_msg,
                sync_status=sync_st,
                queried_cve_id=exact_cve_id or "",
                exact_match_found=False if exact_cve_id else None,
                nvd_source_status=self._build_source_status(
                    source_key="nvd_api_2",
                    source_enabled=True,
                    from_cache=False,
                    cached_at=now_iso,
                ),
                kev_source_status=self._build_source_status(
                    source_key="cisa_kev",
                    source_enabled=kev_enabled,
                    from_cache=True,
                    cached_at=sync_st.last_kev_sync_at,
                ),
            )

        # 2. Fetch CISA KEV independently (NEVER called when cisa_kev source is disabled)
        kev_entries: dict[str, dict[str, Any]] = {}
        kev_available = False
        kev_error = ""
        kev_disabled_note = ""
        kev_released = str(meta.get("last_kev_feed_released") or "")
        if not kev_enabled:
            kev_disabled_note = "CISA KEV kaynağı devre dışı bırakıldığı için canlı KEV kontrolü yapılmadı; mevcut yerel KEV bayrakları korundu."
        else:
            try:
                kev_snapshot = self.kev_client.fetch_kev(force_refresh=force_refresh)
                kev_entries = kev_snapshot.entries
                kev_available = True
                kev_released = kev_snapshot.date_released or kev_released
                self._record_source_success("cisa_kev")
            except CisaKevApiError as exc:
                kev_error = self._sanitize_error(str(exc))
                _logger.warning("CISA KEV erişilemedi; mevcut yerel KEV bayrakları korunuyor: %s", kev_error)
                self._record_source_error("cisa_kev", kev_error)

        # 3. Build CveRecords and persist atomically inside UnitOfWork (preserving NVD statuses in settings)
        records_to_store: list[CveRecord] = []
        status_map = self._load_status_map()
        live_status_by_id: dict[str, tuple[str, str]] = {}
        for item in nvd_items:
            cve_id = item["id"]
            cvss = item.get("cvss") or {}
            kev_entry = kev_entries.get(cve_id) if kev_available else None
            vuln_st = str(item.get("vuln_status") or "")
            rec_st = str(item.get("record_status") or detect_cve_record_status(vuln_st, None, str(item.get("description") or "")))
            live_status_by_id[cve_id.upper()] = (rec_st, vuln_st)
            if rec_st in {"REJECTED", "DISPUTED"}:
                status_map[cve_id.upper()] = rec_st
            else:
                status_map.pop(cve_id.upper(), None)

            records_to_store.append(
                CveRecord(
                    cve_id=cve_id,
                    published=str(item.get("published") or ""),
                    modified=str(item.get("modified") or ""),
                    cvss_score=float(cvss["score"]) if cvss.get("score") is not None else None,
                    cvss_severity=str(cvss.get("severity") or ""),
                    cvss_version=str(cvss.get("version") or ""),
                    kev_listed=bool(kev_entry),
                    kev_due_date=str(kev_entry.get("dueDate") or "") if kev_entry else "",
                    description=str(item.get("description") or ""),
                    affected_cpes=list(item.get("affected_products") or []),
                    turkish_summary=None,
                    cached_at=now_iso,
                )
            )

        # Atomic persistence: partial DB write errors roll back cleanly without touching previous cache!
        with self._atomic_transaction():
            self.cve_repo.upsert_many(records_to_store, preserve_existing_kev=not kev_available)
            self._save_status_map(status_map)
            meta["last_nvd_sync_at"] = now_iso
            if kev_available:
                meta["last_kev_sync_at"] = now_iso
                meta["last_kev_feed_released"] = kev_released
                meta["status"] = "ok"
                meta["last_error"] = ""
            else:
                meta["status"] = "ok" if not kev_enabled else "partial"
                meta["last_error"] = kev_error
            self._save_meta(meta)

        self._record_source_success("nvd_api_2")

        # Re-read merged rows from SQLite so preserved KEV flags and Turkish summaries stay visible
        output_records: list[dict[str, Any]] = []
        for rec in records_to_store:
            stored = self.cve_repo.get(rec.cve_id) or rec
            kev_entry = kev_entries.get(stored.cve_id) if kev_available else None
            if kev_available:
                kev_check = "confirmed" if stored.kev_listed else "not_listed"
            else:
                kev_check = "cached_confirmed" if stored.kev_listed else "unavailable"
            rec_st, vuln_st = live_status_by_id.get(stored.cve_id.upper(), ("ACTIVE", ""))
            output_records.append(
                self.record_to_dict(
                    stored,
                    kev_entry=kev_entry,
                    kev_check=kev_check,
                    kev_error=kev_error,
                    kev_feed_released=kev_released,
                    from_cache=False,
                    is_stale=False,
                    record_status=rec_st,
                    vuln_status=vuln_st,
                )
            )

        # Consistent ordering matching offline cache (exact CVE ID always first when queried).
        output_records.sort(
            key=lambda item: (
                1 if (exact_cve_id and str(item.get("id", "")).upper() == exact_cve_id) else 0,
                1 if item.get("kev_listed") else 0,
                str(item.get("published") or ""),
                float(
                    (item.get("cvss") or {}).get("score")
                    if (item.get("cvss") or {}).get("score") is not None
                    else -1.0
                ),
                str(item.get("id") or ""),
            ),
            reverse=True,
        )

        exact_found_live: bool | None = (
            any(str(r.get("id", "")).upper() == exact_cve_id for r in output_records)
            if exact_cve_id is not None
            else None
        )
        if kev_available:
            warning = ""
        elif kev_disabled_note:
            warning = kev_disabled_note
        else:
            warning = f"CISA KEV kaynağına erişilemedi ({kev_error}). NVD kayıtları güncellendi ve mevcut yerel KEV bilgileri korundu."
        sync_st = self.get_sync_status()
        return CveQueryResult(
            records=tuple(output_records),
            source_mode="live" if kev_available else "live_partial_kev",
            from_cache=False,
            is_stale=False,
            kev_available=kev_available,
            warning_tr=warning,
            sync_status=sync_st,
            queried_cve_id=exact_cve_id or "",
            exact_match_found=exact_found_live,
            nvd_source_status=self._build_source_status(
                source_key="nvd_api_2",
                source_enabled=True,
                from_cache=False,
                cached_at=now_iso,
            ),
            kev_source_status=self._build_source_status(
                source_key="cisa_kev",
                source_enabled=kev_enabled,
                from_cache=not kev_available,
                cached_at=sync_st.last_kev_sync_at,
            ),
        )

    def summarize_cve(
        self,
        cve: dict[str, Any] | str,
        *,
        force_refresh: bool = False,
        expected_cve_id: str = "",
    ) -> dict[str, Any]:
        """Generate or return a cached Turkish CVE risk summary honoring REJECTED/DISPUTED rules and ID verification."""
        if isinstance(cve, str):
            stored = self.cve_repo.get(cve.strip().upper())
            if stored is None:
                raise KeyError(f"Yerel önbellekte CVE bulunamadı: {cve}")
            cve_dict = self.record_to_dict(stored, from_cache=True)
            cve_id = stored.cve_id
        else:
            cve_dict = dict(cve)
            cve_id = str(cve_dict.get("id") or "").strip().upper()
            stored = self.cve_repo.get(cve_id) if cve_id else None

        norm_expected = normalize_exact_cve_id(expected_cve_id) if expected_cve_id else None
        if norm_expected is not None and cve_id != norm_expected:
            raise ValueError(
                f"Seçili kayıt ({cve_id or 'yok'}) aranan CVE kimliğiyle ({norm_expected}) eşleşmediği için özet üretilmedi."
            )

        record_status = self._resolve_record_status(
            cve_id,
            description=str(cve_dict.get("description") or (stored.description if stored else "")),
            explicit_status=str(cve_dict.get("record_status") or cve_dict.get("vuln_status") or ""),
        )

        # REJECTED records MUST NOT invoke LLM for a normal vulnerability risk summary.
        if record_status == "REJECTED":
            return {
                "aciliyet": "REDDEDİLDİ (REJECTED)",
                "etkilenen_urun": "Geçerli zafiyet kaydı değil (NVD tarafından reddedildi)",
                "risk_ozeti": (
                    f"{cve_id} kaydı NVD tarafından REDDEDİLDİ (REJECTED) olarak işaretlenmiştir. "
                    "Çift kayıt, iptal veya geçersiz bildirim nedeniyle normal zafiyet risk özeti üretilmez."
                ),
                "yama_aksiyonu": (
                    "Bu kayıt için yama veya acil müdahale gerekmez; gerekirse NVD açıklamasındaki iptal gerekçesini "
                    "ve varsa yerine geçen güncel CVE numarasını doğrulayın."
                ),
                "record_status": "REJECTED",
            }

        def _finalize_summary(raw_sum: dict[str, Any]) -> dict[str, Any]:
            out = dict(raw_sum)
            out["risk_ozeti"] = _normalize_tr_cve_terminology(str(out.get("risk_ozeti") or ""))
            out["yama_aksiyonu"] = _normalize_tr_cve_terminology(str(out.get("yama_aksiyonu") or ""))
            out["record_status"] = record_status
            if record_status == "DISPUTED":
                if not str(out["risk_ozeti"]).upper().startswith("TARTIŞMALI KAYIT"):
                    out["risk_ozeti"] = DISPUTED_WARNING_PREFIX_TR + out["risk_ozeti"]
                aciliyet = str(out.get("aciliyet") or "").strip()
                if "TARTIŞMALI" not in aciliyet.upper() and "DISPUTED" not in aciliyet.upper():
                    out["aciliyet"] = f"{aciliyet} (TARTIŞMALI)" if aciliyet else "TARTIŞMALI (DISPUTED)"
            return out

        if not force_refresh and stored is not None and stored.turkish_summary:
            return _finalize_summary(stored.turkish_summary)

        if self.llm_client is None:
            raise RuntimeError("Türkçe CVE özeti oluşturmak için yerel LM Studio istemcisi yapılandırılmamış.")

        prompt = build_cve_prompt(cve_dict)
        summary = self.llm_client.chat_json(
            prompt,
            VulnerabilitySummary,
            system_prompt=SOC_SYSTEM_PROMPT,
            max_repair_retries=1,
        )
        finalized = _finalize_summary(summary)
        if cve_id:
            self.cve_repo.update_turkish_summary(cve_id, finalized)
        return finalized


__all__ = [
    "DEFAULT_CACHE_TTL_HOURS",
    "KEV_NON_PROOF_NOTE_TR",
    "SYNC_META_SETTINGS_KEY",
    "CveQueryResult",
    "CveSyncStatus",
    "CveAnalyzer",
    "is_timestamp_stale",
]
