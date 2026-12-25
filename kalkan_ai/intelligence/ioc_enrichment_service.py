"""IOC Enrichment Service coordinating local feed provenance, cached external intel, and consented lookups (PAKET 2B).

Security & Architectural Invariants:
- Strictly separates local offline feed provenance (`threat_feed_entries`) from external cache (`ioc_enrichments`).
- Fresh cache is returned by default without network calls; `force_refresh=True` requires fresh user consent.
- External lookups NEVER alter `final_score = det_score`, `analyses.risk_score`, or `incidents.risk_score`.
- Provider errors preserve any existing stale cache row instead of deleting it.
- Successful enrichments persist cache update + source timestamp + audit log inside ONE atomic `db.transaction()`.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from kalkan_ai.core.sanitization import redact_credentials
from kalkan_ai.core.schemas import IndicatorRecord
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.repositories.analysis_repo import AnalysisRepository
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.intelligence.consent_broker import ConsentGrant
from kalkan_ai.intelligence.credential_store import ThreatIntelCredentialStore
from kalkan_ai.intelligence.external_reputation import (
    PROVIDER_SUPPORTED_IOC_TYPES,
    ExternalReputationClient,
)


def _utc_now(clock: Callable[[], datetime] | None = None) -> datetime:
    if clock is not None:
        dt = clock()
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def is_enrichment_expired(expires_at: str, *, now_utc: datetime | None = None) -> bool:
    """Return True if an ISO-8601 `expires_at` timestamp is missing, invalid, or in the past."""
    raw = (expires_at or "").strip()
    if not raw:
        return True
    try:
        exp_dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    current = now_utc or datetime.now(timezone.utc)
    return current >= exp_dt


@dataclass(frozen=True)
class IndicatorIntelSummary:
    """Read-only combined intelligence summary separating local feeds from external enrichments."""

    indicator: IndicatorRecord
    offline_feed_entries: tuple[dict[str, Any], ...]
    external_enrichments: tuple[dict[str, Any], ...]

    @property
    def has_any_intel(self) -> bool:
        return bool(self.offline_feed_entries or self.external_enrichments)


@dataclass(frozen=True)
class ExternalEnrichmentOutcome:
    """Result of an explicit external IOC enrichment request."""

    enrichment: dict[str, Any]
    from_cache: bool
    is_stale: bool
    not_found: bool = False


class IocEnrichmentService:
    """Orchestrates read-only IOC intel inspection and user-consented external reputation lookups."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        ioc_repo: IocRepository,
        threat_intel_repo: ThreatIntelRepository,
        analysis_repo: AnalysisRepository,
        credential_store: ThreatIntelCredentialStore,
        reputation_client: ExternalReputationClient,
        now_fn: Callable[[], datetime] | None = None,
    ):
        self.db = db
        self.ioc_repo = ioc_repo
        self.threat_intel_repo = threat_intel_repo
        self.analysis_repo = analysis_repo
        self.credential_store = credential_store
        self.reputation_client = reputation_client
        self._now_fn = now_fn
        self._inflight_guard_lock = threading.Lock()
        self._inflight_locks: dict[tuple[int, str], threading.Lock] = {}

    def _get_inflight_lock(self, indicator_id: int, source_key: str) -> threading.Lock:
        key = (int(indicator_id), source_key)
        with self._inflight_guard_lock:
            lock = self._inflight_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._inflight_locks[key] = lock
            return lock

    def get_indicator_intel_summary(self, indicator_id: int) -> IndicatorIntelSummary | None:
        """Read-only hydration of local offline feed entries and cached external enrichments (zero network)."""
        ind = self.ioc_repo.get_by_id(int(indicator_id))
        if ind is None:
            return None
        now = _utc_now(self._now_fn)
        feed_entries = self.threat_intel_repo.list_feed_entries_for_indicator(int(ind.id), limit=100)
        raw_enrichments = self.threat_intel_repo.list_enrichments_for_indicator(int(ind.id), limit=50)
        annotated_enrichments: list[dict[str, Any]] = []
        for item in raw_enrichments:
            enriched = dict(item)
            enriched["is_stale"] = is_enrichment_expired(str(item.get("expires_at") or ""), now_utc=now)
            annotated_enrichments.append(enriched)
        return IndicatorIntelSummary(
            indicator=ind,
            offline_feed_entries=tuple(feed_entries),
            external_enrichments=tuple(annotated_enrichments),
        )

    def get_cached_enrichment(
        self,
        indicator_id: int,
        source_key: str,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Return `(cached_row, is_fresh)` without any network access."""
        cached = self.threat_intel_repo.get_enrichment(int(indicator_id), source_key)
        if cached is None:
            return None, False
        now = _utc_now(self._now_fn)
        stale = is_enrichment_expired(str(cached.get("expires_at") or ""), now_utc=now)
        annotated = dict(cached)
        annotated["is_stale"] = stale
        return annotated, (not stale)

    def enrich_indicator_external(
        self,
        *,
        indicator_id: int,
        source_key: str,
        consent_grant: ConsentGrant | None,
        force_refresh: bool = False,
        actor: str = "desktop_user",
    ) -> ExternalEnrichmentOutcome:
        """Enrich a single IOC from an enabled external provider.

        - Fresh cache is returned by default without network access (`force_refresh=False`).
        - Any external network call requires a valid single-use `consent_grant` verified by `LookupConsentBroker`.
        - Errors preserve existing cache rows and record redacted error summary on `threat_sources`.
        - Success writes cache + source success + audit log atomically inside one `db.transaction()`.
        """
        clean_src = (source_key or "").strip().lower()
        source = self.threat_intel_repo.get_source(clean_src)
        if source is None:
            raise KeyError(f"İstihbarat kaynağı bulunamadı: {clean_src}")
        if str(source.get("source_type") or "").upper() != "EXTERNAL_REPUTATION":
            raise ValueError(f"'{clean_src}' bir harici itibar kaynağı değildir.")
        if not bool(source.get("enabled", False)):
            raise PermissionError(
                f"{source['display_name']} kaynağı devre dışı. Sorgu için önce İstihbarat Kaynakları sekmesinden etkinleştirin."
            )

        ind = self.ioc_repo.get_by_id(int(indicator_id))
        if ind is None:
            raise KeyError(f"IOC kaydı bulunamadı: {indicator_id}")

        supported = PROVIDER_SUPPORTED_IOC_TYPES.get(clean_src, frozenset())
        if ind.ioc_type not in supported:
            raise ValueError(
                f"{source['display_name']} sağlayıcısı '{ind.ioc_type.value}' IOC türünü desteklemiyor."
            )

        # Serialize concurrent lookups for the same (indicator_id, source_key) so duplicate
        # outbound HTTP requests are prevented when an earlier request populates fresh cache.
        inflight_lock = self._get_inflight_lock(int(ind.id), clean_src)
        with inflight_lock:
            # Default behavior: return fresh cache without calling external provider
            cached, is_fresh = self.get_cached_enrichment(int(ind.id), clean_src)
            if cached is not None and is_fresh and not force_refresh:
                return ExternalEnrichmentOutcome(
                    enrichment=cached,
                    from_cache=True,
                    is_stale=False,
                    not_found=bool((cached.get("details") or {}).get("not_found", False)),
                )

            api_key = self.credential_store.get_api_key(clean_src)
            if not api_key:
                raise ValueError(
                    f"{source['display_name']} için Windows Kimlik Bilgisi Yöneticisi'nde API anahtarı tanımlanmamış."
                )

            try:
                result = self.reputation_client.lookup(
                    indicator_id=int(ind.id),
                    ioc_type=ind.ioc_type,
                    value_norm=ind.value_norm,
                    source_key=clean_src,
                    consent_grant=consent_grant,
                    api_key=api_key,
                )
            except PermissionError:
                # Consent errors are local security blocks — do NOT mark external provider as failing
                raise
            except Exception as exc:
                safe_msg = redact_credentials(str(exc), api_key)
                self.threat_intel_repo.record_source_error(clean_src, safe_msg)
                raise

            now = _utc_now(self._now_fn)
            ttl_hours = (
                float(result.ttl_hours_override)
                if result.ttl_hours_override is not None
                else float(max(1, int(source.get("cache_ttl_hours") or 24)))
            )
            expires_at = (now + timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
            safe_actor = (redact_credentials(str(actor or "desktop_user"), api_key).strip() or "desktop_user")[:40]

            with self.db.transaction():
                saved = self.threat_intel_repo.upsert_enrichment(
                    indicator_id=int(ind.id),
                    source_key=clean_src,
                    verdict=result.verdict,
                    confidence=result.confidence,
                    summary=result.summary,
                    details=result.details,
                    expires_at=expires_at,
                )
                self.threat_intel_repo.record_source_success(clean_src)
                self.analysis_repo.log_audit(
                    action="ioc_external_enrichment",
                    actor=safe_actor,
                    target_type="indicator",
                    target_id=str(ind.id),
                    details={
                        "source_key": clean_src,
                        "ioc_type": ind.ioc_type.value,
                        "verdict": result.verdict,
                        "not_found": bool(result.not_found),
                        "force_refresh": bool(force_refresh),
                    },
                )

        annotated = dict(saved)
        annotated["is_stale"] = False
        return ExternalEnrichmentOutcome(
            enrichment=annotated,
            from_cache=False,
            is_stale=False,
            not_found=bool(result.not_found),
        )


__all__ = [
    "ExternalEnrichmentOutcome",
    "IndicatorIntelSummary",
    "IocEnrichmentService",
    "is_enrichment_expired",
]
