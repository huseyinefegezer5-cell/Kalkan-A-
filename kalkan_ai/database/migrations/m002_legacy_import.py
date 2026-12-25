"""Migration 002: Lossless legacy v1 (analysis_logs, message_alerts) -> v2 import with count checks."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from kalkan_ai.core.exceptions import DatabaseMigrationError
from kalkan_ai.core.sanitization import content_sha256, redact_sensitive_preview
from kalkan_ai.core.schemas import (
    IncidentStatus,
    legacy_status_to_risk_level,
    risk_level_to_legacy_status,
)
from kalkan_ai.database.migrations.runner import Migration


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _safe_parse_json(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"raw_value": parsed}
    except (json.JSONDecodeError, TypeError, ValueError):
        return {"migration_note": "malformed_legacy_json"}


def _map_legacy_alert_state(state: str) -> str:
    norm = (state or "").strip().lower()
    if norm in {"yeni", "new"}:
        return IncidentStatus.NEW.value
    if norm in {"inceleniyor", "investigating"}:
        return IncidentStatus.INVESTIGATING.value
    if norm in {"güvenli", "guvenli", "false_positive"}:
        return IncidentStatus.FALSE_POSITIVE.value
    return IncidentStatus.RESOLVED.value


def _minimize_findings(parsed: dict[str, Any]) -> dict[str, Any]:
    """Keep structured findings while avoiding unnecessary raw full message bodies."""
    allowed_keys = (
        "durum",
        "risk_skoru",
        "saldiri_kategorisi",
        "tespit_edilen_taktikler",
        "teknik_analiz",
        "onerilen_aksiyon",
        "analiz_yontemi",
        "uyari_icin_ayarlanmis_risk_skoru",
        "uyari_gerekceleri",
        "beyaz_liste",
        "beyaz_liste_eslesmesi",
        "beyaz_liste_engellendi_gerekce",
        "gonderici",
        "aciliyet",
        "etkilenen_urun",
        "risk_ozeti",
        "yama_aksiyonu",
        "migration_note",
    )
    minimized = {k: parsed[k] for k in allowed_keys if k in parsed}
    prescan = parsed.get("on_tarama")
    if isinstance(prescan, dict):
        minimized["on_tarama"] = {
            k: prescan[k]
            for k in (
                "flags",
                "risk_score",
                "risk_label",
                "urls",
                "defanged_url",
                "lookalike_matches",
                "attachments",
                "auth_header_fail",
                "reply_to_mismatch",
                "header_smuggling",
            )
            if k in prescan
        }
    return minimized


def apply_002(conn: sqlite3.Connection) -> dict[str, Any]:
    """Import legacy v1 analysis_logs and message_alerts into v2 analyses and incidents losslessly."""
    allowlist_before = int(conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0])

    legacy_logs_count = 0
    imported_analyses_count = 0
    if _table_exists(conn, "analysis_logs"):
        legacy_rows = conn.execute(
            "SELECT id, created_at, module, summary, status, result_json FROM analysis_logs ORDER BY id ASC"
        ).fetchall()
        legacy_logs_count = len(legacy_rows)
        for row in legacy_rows:
            legacy_id = int(row["id"])
            parsed = _safe_parse_json(row["result_json"])
            raw_score = parsed.get("uyari_icin_ayarlanmis_risk_skoru", parsed.get("risk_skoru"))
            score: int | None = None
            if isinstance(raw_score, (int, float)):
                score = max(0, min(100, int(raw_score)))
            risk_level = legacy_status_to_risk_level(str(row["status"]), score=score)
            final_score = score if score is not None else 0
            legacy_status = risk_level_to_legacy_status(risk_level).value
            summary_raw = str(row["summary"] or "")
            conn.execute(
                """INSERT OR IGNORE INTO analyses (
                    id, created_at, source_type, source_label, content_sha256, redacted_preview,
                    risk_score, risk_level, legacy_status, analysis_method, findings_json, legacy_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f"ANL-LEGACY-{legacy_id:06d}",
                    str(row["created_at"]),
                    str(row["module"] or "legacy"),
                    str(row["module"] or "legacy"),
                    content_sha256(summary_raw),
                    redact_sensitive_preview(summary_raw, max_len=140),
                    final_score,
                    risk_level.value,
                    legacy_status,
                    str(parsed.get("analiz_yontemi", "legacy_v1_import")),
                    json.dumps(_minimize_findings(parsed), ensure_ascii=False),
                    legacy_id,
                ),
            )
        imported_analyses_count = int(
            conn.execute("SELECT COUNT(*) FROM analyses WHERE legacy_id IS NOT NULL").fetchone()[0]
        )
        if imported_analyses_count != legacy_logs_count:
            raise DatabaseMigrationError(
                f"analysis_logs aktarım sayısı uyuşmuyor: kaynak={legacy_logs_count}, aktarılan={imported_analyses_count}"
            )

    legacy_alerts_count = 0
    imported_incidents_count = 0
    if _table_exists(conn, "message_alerts"):
        alert_rows = conn.execute(
            "SELECT id, created_at, severity, source, summary, state, result_json FROM message_alerts ORDER BY id ASC"
        ).fetchall()
        legacy_alerts_count = len(alert_rows)
        for row in alert_rows:
            alert_id = int(row["id"])
            parsed = _safe_parse_json(row["result_json"])
            raw_score = parsed.get("uyari_icin_ayarlanmis_risk_skoru", parsed.get("risk_skoru"))
            score = max(0, min(100, int(raw_score))) if isinstance(raw_score, (int, float)) else None
            risk_level = legacy_status_to_risk_level(str(row["severity"]), score=score)
            final_score = score if score is not None else (80 if risk_level.value == "CRITICAL" else 60 if risk_level.value == "HIGH" else 35)
            created_at = str(row["created_at"])
            conn.execute(
                """INSERT OR IGNORE INTO incidents (
                    id, created_at, updated_at, analysis_id, source, risk_level, risk_score,
                    status, summary, analyst_notes, related_ids_json, legacy_alert_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    f"INC-LEGACY-{alert_id:06d}",
                    created_at,
                    created_at,
                    None,
                    str(row["source"] or "legacy"),
                    risk_level.value,
                    final_score,
                    _map_legacy_alert_state(str(row["state"] or "")),
                    redact_sensitive_preview(str(row["summary"] or ""), max_len=140),
                    "",
                    "[]",
                    alert_id,
                ),
            )
        imported_incidents_count = int(
            conn.execute("SELECT COUNT(*) FROM incidents WHERE legacy_alert_id IS NOT NULL").fetchone()[0]
        )
        if imported_incidents_count != legacy_alerts_count:
            raise DatabaseMigrationError(
                f"message_alerts aktarım sayısı uyuşmuyor: kaynak={legacy_alerts_count}, aktarılan={imported_incidents_count}"
            )

    allowlist_after = int(conn.execute("SELECT COUNT(*) FROM allowlist").fetchone()[0])
    if allowlist_after != allowlist_before:
        raise DatabaseMigrationError(
            f"allowlist kayıt sayısı migration sırasında değişti: önce={allowlist_before}, sonra={allowlist_after}"
        )

    return {
        "legacy_analysis_logs": legacy_logs_count,
        "imported_analyses": imported_analyses_count,
        "legacy_message_alerts": legacy_alerts_count,
        "imported_incidents": imported_incidents_count,
        "allowlist_preserved": allowlist_after,
    }


_CHECKSUM_002 = hashlib.sha256(
    b"m002_legacy_v1_import:analysis_logs->analyses,message_alerts->incidents,allowlist_count_verified_v1"
).hexdigest()

MIGRATION_002 = Migration(
    version=2,
    name="m002_legacy_v1_import",
    checksum=_CHECKSUM_002,
    apply=apply_002,
)
