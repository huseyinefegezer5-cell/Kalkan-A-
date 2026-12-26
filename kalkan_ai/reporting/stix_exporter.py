"""Offline OASIS STIX 2.1 JSON exporter and built-in validator (PAKET 4H).

Zero external dependencies: pure Python standard library only (`datetime`, `ipaddress`, `json`, `re`, `uuid`).
Generates deterministic, spec-compliant STIX 2.1 bundles containing:
- `identity` (Kalkan AI Local SOC)
- `indicator` (IPv4/IPv6, domain, URL, SHA-256 file hash, email address with escaped STIX patterns)
- STIX 2.1 Cyber-observable Objects (SCOs) + `observed-data`
- `note` (Phase 1 structured analyst notes & case status summary)
- `report` (incident summary referencing all associated objects)
- `relationship` (`indicates` and `related-to` links)
"""
from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from kalkan_ai.core.sanitization import redact_sensitive_preview, redact_sensitive_text, redact_url_secrets

_KALKAN_STIX_NAMESPACE = uuid.UUID("c1b7a6b2-4e78-4f63-9162-7d0e9c2104f8")

_INVISIBLE_BIDI_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_UUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_STIX_ID_RE = re.compile(rf"^([a-z][a-z0-9-]*)--({_UUID_RE})$")
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")

_SDO_SRO_REQUIRED: dict[str, tuple[str, ...]] = {
    "identity": ("spec_version", "created", "modified", "name", "identity_class"),
    "indicator": ("spec_version", "created", "modified", "pattern", "pattern_type", "valid_from"),
    "observed-data": ("spec_version", "created", "modified", "first_observed", "last_observed", "number_observed"),
    "note": ("spec_version", "created", "modified", "content", "object_refs"),
    "report": ("spec_version", "created", "modified", "name", "published", "object_refs"),
    "relationship": ("spec_version", "created", "modified", "relationship_type", "source_ref", "target_ref"),
}
_TIMESTAMP_FIELDS: tuple[str, ...] = (
    "created",
    "modified",
    "valid_from",
    "first_observed",
    "last_observed",
    "published",
)


def _clean_text(raw: Any, *, max_len: int = 2000) -> str:
    text = str(raw or "")
    text = _INVISIBLE_BIDI_RE.sub("", text)
    text = _CTRL_RE.sub(" ", text)
    text = " ".join(text.split())
    text = redact_sensitive_text(text)
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


def _refang_ioc_value(raw: str) -> str:
    cleaned = _INVISIBLE_BIDI_RE.sub("", str(raw or "")).strip()
    cleaned = _CTRL_RE.sub("", cleaned)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = re.sub(r"(?i)^hxxps://", "https://", cleaned)
    cleaned = re.sub(r"(?i)^hxxp://", "http://", cleaned)
    return cleaned.strip()


def format_stix_timestamp(raw: str | datetime | None = None) -> str:
    """Format any ISO-8601 timestamp or datetime into strict STIX 2.1 RFC 3339 UTC `...Z` format."""
    if isinstance(raw, datetime):
        dt = raw.astimezone(timezone.utc) if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    text = str(raw or "").strip()
    if text:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        except (ValueError, OverflowError):
            pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def deterministic_stix_id(stix_type: str, seed: str) -> str:
    """Create a deterministic STIX 2.1 `<type>--<uuid5>` identifier."""
    clean_type = (stix_type or "x-kalkan").strip().lower()
    uid = uuid.uuid5(_KALKAN_STIX_NAMESPACE, f"{clean_type}::{seed}")
    return f"{clean_type}--{uid}"


def escape_stix_pattern_value(value: str) -> str:
    """Escape a literal string for STIX 2.1 patterning single-quoted literals (backslash & single quote)."""
    cleaned = _INVISIBLE_BIDI_RE.sub("", str(value or ""))
    cleaned = _CTRL_RE.sub("", cleaned)
    return cleaned.replace("\\", "\\\\").replace("'", "\\'")


def normalize_ioc_kind(ioc_type: str, value: str) -> str:
    """Resolve an IOC into one of: ipv4, ipv6, domain, url, sha256, email."""
    t = (ioc_type or "").strip().lower()
    val = _refang_ioc_value(value)
    if t in {"ip", "ipv4", "ipv4-addr", "ipv6", "ipv6-addr"}:
        try:
            ip_obj = ipaddress.ip_address(val)
            return "ipv6" if ip_obj.version == 6 else "ipv4"
        except ValueError as exc:
            raise ValueError(f"Geçersiz IP adresi IOC değeri: {val!r}") from exc
    if t in {"domain", "domain-name"}:
        return "domain"
    if t in {"url", "uri"}:
        return "url"
    if t in {"sha256", "sha-256", "file", "hash"} or _SHA256_RE.fullmatch(val):
        return "sha256"
    if t in {"email", "email-addr", "email_addr"} or _EMAIL_RE.fullmatch(val):
        return "email"
    # Auto-detect fallback
    try:
        ip_obj = ipaddress.ip_address(val)
        return "ipv6" if ip_obj.version == 6 else "ipv4"
    except ValueError:
        pass
    if val.lower().startswith(("http://", "https://")):
        return "url"
    return "domain"


def build_stix_pattern(ioc_type: str, value: str) -> tuple[str, dict[str, Any]]:
    """Build a spec-compliant escaped STIX 2.1 pattern and corresponding Cyber-observable Object (SCO)."""
    refanged = _refang_ioc_value(value)
    kind = normalize_ioc_kind(ioc_type, refanged)
    escaped = escape_stix_pattern_value(refanged)

    if kind == "ipv4":
        pattern = f"[ipv4-addr:value = '{escaped}']"
        sco = {
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": deterministic_stix_id("ipv4-addr", refanged.lower()),
            "value": refanged,
        }
        return pattern, sco

    if kind == "ipv6":
        pattern = f"[ipv6-addr:value = '{escaped}']"
        sco = {
            "type": "ipv6-addr",
            "spec_version": "2.1",
            "id": deterministic_stix_id("ipv6-addr", refanged.lower()),
            "value": refanged,
        }
        return pattern, sco

    if kind == "url":
        safe_url = redact_url_secrets(refanged)
        escaped_url = escape_stix_pattern_value(safe_url)
        pattern = f"[url:value = '{escaped_url}']"
        sco = {
            "type": "url",
            "spec_version": "2.1",
            "id": deterministic_stix_id("url", safe_url),
            "value": safe_url,
        }
        return pattern, sco

    if kind == "sha256":
        digest = refanged.lower()
        escaped_hash = escape_stix_pattern_value(digest)
        pattern = f"[file:hashes.'SHA-256' = '{escaped_hash}']"
        sco = {
            "type": "file",
            "spec_version": "2.1",
            "id": deterministic_stix_id("file", f"sha256:{digest}"),
            "hashes": {"SHA-256": digest},
        }
        return pattern, sco

    if kind == "email":
        pattern = f"[email-addr:value = '{escaped}']"
        sco = {
            "type": "email-addr",
            "spec_version": "2.1",
            "id": deterministic_stix_id("email-addr", refanged.lower()),
            "value": refanged,
        }
        return pattern, sco

    # Default: domain-name
    pattern = f"[domain-name:value = '{escaped}']"
    sco = {
        "type": "domain-name",
        "spec_version": "2.1",
        "id": deterministic_stix_id("domain-name", refanged.lower()),
        "value": refanged,
    }
    return pattern, sco


def validate_stix21_bundle(bundle: Any) -> tuple[bool, list[str]]:
    """Offline STIX 2.1 bundle validator checking structure, IDs, spec_version, timestamps, and object_refs."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return False, ["Bundle must be a JSON object (dict)."]

    if bundle.get("type") != "bundle":
        errors.append(f"Bundle type must be 'bundle', got {bundle.get('type')!r}.")

    bundle_id = str(bundle.get("id") or "")
    m_bid = _STIX_ID_RE.fullmatch(bundle_id)
    if not m_bid or m_bid.group(1) != "bundle":
        errors.append(f"Invalid bundle id format: {bundle_id!r}.")

    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        errors.append("Bundle 'objects' must be a non-empty list.")
        return False, errors

    seen_ids: set[str] = set()
    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            errors.append(f"objects[{idx}] is not a dict.")
            continue
        obj_type = str(obj.get("type") or "")
        obj_id = str(obj.get("id") or "")
        m_id = _STIX_ID_RE.fullmatch(obj_id)
        if not obj_type or not m_id or m_id.group(1) != obj_type:
            errors.append(f"objects[{idx}] invalid type/id pair: type={obj_type!r}, id={obj_id!r}.")
        elif obj_id in seen_ids:
            errors.append(f"Duplicate STIX object id: {obj_id}.")
        else:
            seen_ids.add(obj_id)

        if obj.get("spec_version") != "2.1":
            errors.append(f"objects[{idx}] ({obj_id}) must have spec_version == '2.1'.")

        req_fields = _SDO_SRO_REQUIRED.get(obj_type, ())
        for field in req_fields:
            if field not in obj or obj[field] is None or obj[field] == "":
                errors.append(f"objects[{idx}] ({obj_id}) missing required field '{field}'.")

        parsed_ts: dict[str, datetime] = {}
        for ts_field in _TIMESTAMP_FIELDS:
            if ts_field in obj and obj[ts_field] is not None:
                ts_val = str(obj[ts_field])
                if not _RFC3339_UTC_RE.fullmatch(ts_val):
                    errors.append(f"objects[{idx}] ({obj_id}) invalid RFC 3339 UTC timestamp '{ts_field}': {ts_val!r}.")
                else:
                    try:
                        parsed_ts[ts_field] = datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
                    except ValueError:
                        errors.append(f"objects[{idx}] ({obj_id}) unparseable timestamp '{ts_field}': {ts_val!r}.")

        if "created" in parsed_ts and "modified" in parsed_ts and parsed_ts["modified"] < parsed_ts["created"]:
            errors.append(
                f"objects[{idx}] ({obj_id}) modified ({obj['modified']}) must be >= created ({obj['created']})."
            )
        if (
            "first_observed" in parsed_ts
            and "last_observed" in parsed_ts
            and parsed_ts["last_observed"] < parsed_ts["first_observed"]
        ):
            errors.append(
                f"objects[{idx}] ({obj_id}) last_observed ({obj['last_observed']}) must be >= first_observed ({obj['first_observed']})."
            )

        if obj_type == "indicator":
            pat = str(obj.get("pattern") or "")
            if not (pat.startswith("[") and pat.endswith("]")):
                errors.append(f"objects[{idx}] ({obj_id}) invalid STIX pattern syntax: {pat!r}.")
        elif obj_type == "observed-data":
            num_obs = obj.get("number_observed")
            if not isinstance(num_obs, int) or num_obs < 1:
                errors.append(f"objects[{idx}] ({obj_id}) number_observed must be int >= 1.")
        elif obj_type in {"report", "note"}:
            refs = obj.get("object_refs")
            if not isinstance(refs, list) or not refs:
                errors.append(f"objects[{idx}] ({obj_id}) object_refs must be a non-empty list.")

    # Referential integrity check across all objects in the bundle
    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            continue
        obj_id = str(obj.get("id") or f"index:{idx}")
        for single_ref in ("created_by_ref", "source_ref", "target_ref"):
            ref_val = obj.get(single_ref)
            if ref_val is not None:
                if str(ref_val) not in seen_ids:
                    errors.append(f"{obj_id} has broken {single_ref}: {ref_val!r}.")
        refs = obj.get("object_refs")
        if isinstance(refs, list):
            for ref in refs:
                if str(ref) not in seen_ids:
                    errors.append(f"{obj_id} has broken object_ref: {ref!r}.")

    return len(errors) == 0, errors


class Stix21Exporter:
    """Deterministic OASIS STIX 2.1 bundle builder and JSON file exporter."""

    def build_bundle(
        self,
        incident: dict[str, Any],
        *,
        ioc_links: Iterable[dict[str, Any]] = (),
        notes: Iterable[dict[str, Any]] = (),
        cve_links: Iterable[dict[str, Any]] = (),
        timeline_entries: Iterable[dict[str, Any]] = (),
        demo_mode: bool = False,
    ) -> dict[str, Any]:
        """Build a validated STIX 2.1 bundle dict from an incident, IOCs, Phase 1 notes, and evidence."""
        inc_id = _clean_text(incident.get("id") or "INC-UNKNOWN", max_len=64) or "INC-UNKNOWN"
        created_ts = format_stix_timestamp(incident.get("created_at"))
        modified_ts = format_stix_timestamp(
            incident.get("case_updated_at") or incident.get("updated_at") or incident.get("created_at")
        )
        if datetime.fromisoformat(modified_ts.replace("Z", "+00:00")) < datetime.fromisoformat(created_ts.replace("Z", "+00:00")):
            modified_ts = created_ts
        source_lbl = _clean_text(incident.get("source") or "Kalkan AI", max_len=140)
        summary_txt = _clean_text(incident.get("summary") or f"SOC Incident {inc_id}", max_len=600)
        risk_level = _clean_text(incident.get("risk_level") or "MEDIUM", max_len=24).upper()
        try:
            risk_score = max(0, min(100, int(incident.get("risk_score") or 0)))
        except (TypeError, ValueError):
            risk_score = 0
        case_status = _clean_text(incident.get("case_status") or "open", max_len=32).lower()
        case_priority = _clean_text(incident.get("case_priority") or "medium", max_len=32).lower()
        case_tags = [
            _clean_text(t, max_len=40).lower()
            for t in (incident.get("case_tags") or [])
            if _clean_text(t, max_len=40)
        ]

        objects: list[dict[str, Any]] = []
        objects_by_id: dict[str, dict[str, Any]] = {}

        def _add_obj(obj: dict[str, Any]) -> str:
            oid = str(obj["id"])
            if oid not in objects_by_id:
                objects_by_id[oid] = obj
                objects.append(obj)
            return oid

        # 1. Identity (Kalkan AI Local SOC)
        identity_id = deterministic_stix_id("identity", "kalkan-ai-local-soc")
        _add_obj(
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_id,
                "created": created_ts,
                "modified": created_ts,
                "name": "Kalkan AI Local SOC",
                "identity_class": "system",
                "description": "Privacy-first offline-capable local SOC desktop assistant.",
            }
        )

        # 2. Indicators + SCOs + Observed-Data
        indicator_ids: list[str] = []
        sco_ids: list[str] = []
        for idx, ioc in enumerate(ioc_links or ()):
            if not isinstance(ioc, dict):
                continue
            raw_val = str(ioc.get("value_norm") or ioc.get("value") or "").strip()
            if not raw_val:
                continue
            ioc_type = str(ioc.get("ioc_type") or ioc.get("indicator_type") or "").strip().lower()
            try:
                pattern, sco = build_stix_pattern(ioc_type, raw_val)
            except ValueError:
                continue
            sco_id = _add_obj(sco)
            if sco_id not in sco_ids:
                sco_ids.append(sco_id)

            ind_created_ts = format_stix_timestamp(ioc.get("created_at") or created_ts)
            ind_modified_ts = format_stix_timestamp(ioc.get("updated_at") or modified_ts)
            if datetime.fromisoformat(ind_modified_ts.replace("Z", "+00:00")) < datetime.fromisoformat(ind_created_ts.replace("Z", "+00:00")):
                ind_modified_ts = ind_created_ts

            ind_seed = f"{inc_id}::{ioc_type}::{raw_val.lower()}::{idx}"
            ind_id = deterministic_stix_id("indicator", ind_seed)
            ev_sum = _clean_text(ioc.get("evidence_summary") or f"Observed IOC ({ioc_type}) in {inc_id}", max_len=280)
            _add_obj(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": ind_id,
                    "created_by_ref": identity_id,
                    "created": ind_created_ts,
                    "modified": ind_modified_ts,
                    "name": f"{ioc_type.upper() or 'IOC'}: {redact_sensitive_preview(_refang_ioc_value(raw_val), max_len=96)}",
                    "description": ev_sum,
                    "indicator_types": ["malicious-activity" if risk_level in {"HIGH", "CRITICAL"} else "anomalous-activity"],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": ind_created_ts,
                }
            )
            if ind_id not in indicator_ids:
                indicator_ids.append(ind_id)

        # Create observed-data representing incident telemetry/network/process evidence
        obs_id = deterministic_stix_id("observed-data", f"{inc_id}::observed")
        obs_obj: dict[str, Any] = {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": obs_id,
            "created_by_ref": identity_id,
            "created": created_ts,
            "modified": modified_ts,
            "first_observed": created_ts,
            "last_observed": modified_ts,
            "number_observed": max(1, len(sco_ids) + len(list(timeline_entries or ()))),
            "x_kalkan_source": source_lbl,
            "x_kalkan_risk_level": risk_level,
            "x_kalkan_risk_score": risk_score,
        }
        if sco_ids:
            obs_obj["object_refs"] = list(sco_ids)
        else:
            # Ensure a valid observable object exists even for IOC-less incidents
            artifact_id = deterministic_stix_id("artifact", f"{inc_id}::evidence")
            _add_obj(
                {
                    "type": "artifact",
                    "spec_version": "2.1",
                    "id": artifact_id,
                    "mime_type": "text/plain",
                    "x_kalkan_summary": summary_txt[:240],
                }
            )
            obs_obj["object_refs"] = [artifact_id]
        _add_obj(obs_obj)

        # 3. Relationships (`indicator` -> `indicates` -> `observed-data`)
        relationship_ids: list[str] = []
        for ind_id in indicator_ids:
            rel_id = deterministic_stix_id("relationship", f"{ind_id}::indicates::{obs_id}")
            _add_obj(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": rel_id,
                    "created_by_ref": identity_id,
                    "created": created_ts,
                    "modified": modified_ts,
                    "relationship_type": "indicates",
                    "source_ref": ind_id,
                    "target_ref": obs_id,
                }
            )
            relationship_ids.append(rel_id)

        # 4. Report object (will receive all object_refs including notes & relationships)
        report_id = deterministic_stix_id("report", f"{inc_id}::report")

        # 5. Notes (Case status/priority summary note + Phase 1 analyst notes)
        note_ids: list[str] = []
        case_summary_content = (
            f"Case Status: {case_status} | Priority: {case_priority} | Risk: {risk_level} ({risk_score}/100)"
        )
        if case_tags:
            case_summary_content += f" | Tags: {', '.join(case_tags)}"
        if demo_mode:
            case_summary_content += " | [DEMO MODE SAMPLE DATA]"
        cve_ids = [
            _clean_text(c.get("cve_id"), max_len=32).upper()
            for c in (cve_links or ())
            if isinstance(c, dict) and c.get("cve_id")
        ]
        if cve_ids:
            case_summary_content += f" | Referenced CVEs: {', '.join(cve_ids[:10])}"

        case_note_id = deterministic_stix_id("note", f"{inc_id}::case_summary")
        _add_obj(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": case_note_id,
                "created_by_ref": identity_id,
                "created": created_ts,
                "modified": modified_ts,
                "abstract": f"Case Management Summary ({inc_id})",
                "content": case_summary_content,
                "authors": ["Kalkan AI Local SOC"],
                "object_refs": [report_id, obs_id],
            }
        )
        note_ids.append(case_note_id)

        for idx, note in enumerate(notes or ()):
            if not isinstance(note, dict):
                continue
            body = _clean_text(note.get("body") or "", max_len=2000)
            if not body:
                continue
            author = _clean_text(note.get("author") or "analyst", max_len=80) or "analyst"
            nid = deterministic_stix_id("note", f"{inc_id}::note::{note.get('id', idx)}")
            n_created = format_stix_timestamp(note.get("created_at") or created_ts)
            n_mod = format_stix_timestamp(note.get("updated_at") or n_created)
            _add_obj(
                {
                    "type": "note",
                    "spec_version": "2.1",
                    "id": nid,
                    "created_by_ref": identity_id,
                    "created": n_created,
                    "modified": n_mod,
                    "abstract": f"Analyst Note #{note.get('id', idx + 1)} ({inc_id})",
                    "content": body,
                    "authors": [author],
                    "object_refs": [report_id],
                }
            )
            note_ids.append(nid)

        # Relationship linking observed-data -> related-to -> report
        obs_rel_id = deterministic_stix_id("relationship", f"{obs_id}::related-to::{report_id}")
        _add_obj(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": obs_rel_id,
                "created_by_ref": identity_id,
                "created": created_ts,
                "modified": modified_ts,
                "relationship_type": "related-to",
                "source_ref": obs_id,
                "target_ref": report_id,
            }
        )
        relationship_ids.append(obs_rel_id)

        # Assemble Report object_refs (unique, non-empty, all present in bundle)
        report_refs: list[str] = [identity_id, obs_id]
        for ref in [*indicator_ids, *note_ids, *relationship_ids]:
            if ref not in report_refs and ref != report_id:
                report_refs.append(ref)

        labels = [f"case-status:{case_status}", f"case-priority:{case_priority}", f"risk:{risk_level.lower()}"]
        if demo_mode:
            labels.append("demo-mode")
        labels.extend(case_tags[:10])

        _add_obj(
            {
                "type": "report",
                "spec_version": "2.1",
                "id": report_id,
                "created_by_ref": identity_id,
                "created": created_ts,
                "modified": modified_ts,
                "name": f"Kalkan AI SOC Incident Report: {inc_id}",
                "description": summary_txt,
                "report_types": ["threat-report", "incident"],
                "published": modified_ts,
                "labels": labels,
                "object_refs": report_refs,
            }
        )

        bundle = {
            "type": "bundle",
            "id": deterministic_stix_id("bundle", f"{inc_id}::{modified_ts}"),
            "objects": objects,
        }
        valid, errs = validate_stix21_bundle(bundle)
        if not valid:
            raise ValueError(f"Generated STIX 2.1 bundle failed validation: {'; '.join(errs)}")
        return bundle

    def export_json(self, file_path: str | Path, bundle: dict[str, Any]) -> Path:
        """Validate and write a STIX 2.1 bundle to disk as UTF-8 JSON."""
        valid, errs = validate_stix21_bundle(bundle)
        if not valid:
            raise ValueError(f"Geçersiz STIX 2.1 paketi dışa aktarılamaz: {'; '.join(errs)}")
        out = Path(file_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        return out


__all__ = [
    "Stix21Exporter",
    "build_stix_pattern",
    "deterministic_stix_id",
    "escape_stix_pattern_value",
    "format_stix_timestamp",
    "normalize_ioc_kind",
    "validate_stix21_bundle",
]
