"""Single-use, broker-verified, time-bounded user consent for external IOC lookups (PAKET 2B).

Security Invariants:
- A `ConsentGrant` dataclass alone is NEVER trusted as proof of authorization.
- `LookupConsentBroker` holds a private, thread-safe ledger of issued 256-bit random nonces.
- Every consent grant is strictly bound to 4 fields:
    (indicator_id, ioc_type, value_norm, source_key)
- Maximum TTL is strictly capped at 60 seconds using a monotonic clock (`time.monotonic`).
- Consumption atomically pops the nonce from the broker ledger (`dict.pop`) BEFORE scope checks,
  so any replay, tampering, or concurrent race immediately burns/rejects the token.
"""
from __future__ import annotations

import hmac
import math
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from kalkan_ai.core.schemas import IocType

MAX_CONSENT_TTL_SECONDS = 60.0
DEFAULT_CONSENT_TTL_SECONDS = 60.0
MAX_PENDING_CONSENTS = 64


@dataclass(frozen=True)
class ConsentGrant:
    """Opaque handle returned to the caller; only its `nonce` is verified against the broker's ledger."""

    nonce: str
    indicator_id: int
    ioc_type: IocType
    value_norm: str
    source_key: str
    expires_monotonic: float


@dataclass(frozen=True)
class _PendingConsentRecord:
    nonce: str
    indicator_id: int
    ioc_type: IocType
    value_norm: str
    source_key: str
    expires_monotonic: float


class LookupConsentBroker:
    """Server-side style in-process authority for single-use external IOC lookup consent."""

    def __init__(self, *, clock: Callable[[], float] | None = None):
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingConsentRecord] = {}

    def _prune_expired_locked(self, now: float) -> None:
        expired_keys = [k for k, rec in self._pending.items() if now > rec.expires_monotonic]
        for k in expired_keys:
            self._pending.pop(k, None)

    def issue_consent(
        self,
        *,
        indicator_id: int,
        ioc_type: IocType,
        value_norm: str,
        source_key: str,
        ttl_seconds: float = DEFAULT_CONSENT_TTL_SECONDS,
    ) -> ConsentGrant:
        """Issue a single-use 256-bit nonce strictly bound to (indicator_id, ioc_type, value_norm, source_key)."""
        clean_id = int(indicator_id)
        if clean_id <= 0:
            raise ValueError("Geçerli bir indicator_id gereklidir.")
        if not isinstance(ioc_type, IocType):
            raise ValueError("Geçerli bir IocType gereklidir.")
        clean_val = (value_norm or "").strip().lower()
        clean_src = (source_key or "").strip().lower()
        if not clean_val or not clean_src:
            raise ValueError("IOC değeri ve sağlayıcı anahtarı boş olamaz.")

        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise ValueError("Geçersiz onay süresi (TTL): sayısal bir değer gereklidir.")
        ttl_val = float(ttl_seconds)
        if not math.isfinite(ttl_val) or ttl_val <= 0.0:
            raise ValueError("Geçersiz onay süresi (TTL): pozitif ve sonlu bir sayı gereklidir.")
        clamped_ttl = min(max(1.0, ttl_val), MAX_CONSENT_TTL_SECONDS)
        now = self._clock()
        expires = now + clamped_ttl
        nonce = secrets.token_urlsafe(32)  # 256-bit cryptographically strong random nonce

        record = _PendingConsentRecord(
            nonce=nonce,
            indicator_id=clean_id,
            ioc_type=ioc_type,
            value_norm=clean_val,
            source_key=clean_src,
            expires_monotonic=expires,
        )
        with self._lock:
            self._prune_expired_locked(now)
            if len(self._pending) >= MAX_PENDING_CONSENTS:
                oldest_key = min(self._pending, key=lambda k: self._pending[k].expires_monotonic)
                self._pending.pop(oldest_key, None)
            self._pending[nonce] = record

        return ConsentGrant(
            nonce=nonce,
            indicator_id=clean_id,
            ioc_type=ioc_type,
            value_norm=clean_val,
            source_key=clean_src,
            expires_monotonic=expires,
        )

    def consume_consent(
        self,
        *,
        grant: ConsentGrant | None,
        indicator_id: int,
        ioc_type: IocType,
        value_norm: str,
        source_key: str,
    ) -> None:
        """Atomically verify and burn a single-use consent nonce against the actual request parameters.

        NEVER trusts fields on `grant` other than looking up `grant.nonce` in the broker's private ledger.
        Raises PermissionError on missing, forged, replayed, expired, or scope-mismatched consent.
        """
        if grant is None or not isinstance(grant, ConsentGrant) or not isinstance(grant.nonce, str) or not grant.nonce:
            raise PermissionError(
                "Harici itibar sorgusu için geçerli kullanıcı onayı (LookupConsentBroker) gereklidir."
            )

        now = self._clock()
        with self._lock:
            # Atomic pop guarantees single-use even under concurrent races or scope tampering
            record = self._pending.pop(grant.nonce, None)
            self._prune_expired_locked(now)

        if record is None:
            raise PermissionError(
                "Sorgu onayı geçersiz, sahte veya daha önce kullanılmış. Lütfen yeniden onay verin."
            )

        if now > record.expires_monotonic:
            raise PermissionError(
                "Sorgu onayının süresi (60 sn) dolmuştur. Lütfen yeniden onay verin."
            )

        clean_val = (value_norm or "").strip().lower()
        clean_src = (source_key or "").strip().lower()
        scope_ok = (
            record.indicator_id == int(indicator_id)
            and record.ioc_type == ioc_type
            and hmac.compare_digest(record.value_norm, clean_val)
            and hmac.compare_digest(record.source_key, clean_src)
        )
        if not scope_ok:
            raise PermissionError(
                "Sorgu onayı kapsamı (IOC kimliği, türü, değeri veya sağlayıcı) istekle eşleşmiyor."
            )

    def pending_count(self) -> int:
        """Read-only diagnostic count of currently unexpired pending consent tokens."""
        now = self._clock()
        with self._lock:
            self._prune_expired_locked(now)
            return len(self._pending)


__all__ = [
    "ConsentGrant",
    "DEFAULT_CONSENT_TTL_SECONDS",
    "LookupConsentBroker",
    "MAX_CONSENT_TTL_SECONDS",
    "MAX_PENDING_CONSENTS",
]
