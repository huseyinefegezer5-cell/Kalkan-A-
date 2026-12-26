"""Unified Offline SOC Evidence & Report Package (.zip) exporter with SHA-256 manifest (PAKET 4H / 9B).

Zero external dependencies: pure Python standard library (`hashlib`, `json`, `pathlib`, `re`, `zipfile`).
Produces a Zip-Slip-safe, secret-redacted, BiDi-clean archive containing:
  1. `stix21_bundle.json`          — Validated OASIS STIX 2.1 bundle
  2. `incident_report.html`        — Offline bilingual (TR/EN) HTML incident report
  3. `timeline.json`               — Cross-module correlated timeline (8A signal-strength aware)
  4. `bod2604_triage.json`         — Structured BOD 26-04 5-step non-destructive forensic triage record
  5. `case_metadata_and_notes.json`— Sanitized case metadata, analyst notes, audit log, tags & tasks
  6. `unified_evidence_bundle.json`— Single-schema v2.0 JSON combining STIX 2.1, timeline, BOD 26-04 & hashes
  7. `MANIFEST_SHA256.json`        — Tamper-evident SHA-256 & byte-size integrity manifest for all files
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import kalkan_ai
from kalkan_ai.core.sanitization import (
    redact_sensitive_text,
    redact_url_secrets,
    strip_bidi_controls,
)
from kalkan_ai.engines.mitre_mapper import BOD2604_PLAYBOOK_ID, MitrePlaybookMapper
from kalkan_ai.intelligence.bod2604_classifier import classify_kev_bod2604
from kalkan_ai.reporting.incident_report_exporter import IncidentReportData, IncidentReportExporter
from kalkan_ai.reporting.stix_exporter import Stix21Exporter, format_stix_timestamp, validate_stix21_bundle
from kalkan_ai.services.timeline_correlator import CorrelatedTimeline

UNIFIED_BUNDLE_SCHEMA_VERSION = "2.0"
MAX_VERIFY_ARCHIVE_MEMBERS = 20
MAX_VERIFY_TOTAL_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB Zip Bomb guard

CASE_BUNDLE_FILES: tuple[str, ...] = (
    "stix21_bundle.json",
    "incident_report.html",
    "timeline.json",
    "bod2604_triage.json",
    "case_metadata_and_notes.json",
    "unified_evidence_bundle.json",
    "MANIFEST_SHA256.json",
)

_SAFE_MEMBER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_WIN_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_URL_PREFIX_RE = re.compile(r"(?i)^https?://")


def _safe_int(raw: Any, default: int = 0) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _sanitize_str(raw: Any, *, max_len: int = 4000) -> str:
    text = strip_bidi_controls(str(raw or ""))
    if _URL_PREFIX_RE.match(text.strip()):
        text = redact_url_secrets(text)
    text = redact_sensitive_text(text)
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


def _sanitize_json_value(value: Any, *, depth: int = 0, max_depth: int = 16) -> Any:
    """Recursively strip BiDi control chars and redact sensitive secrets in exported JSON structures."""
    if depth > max_depth:
        return "[TRUNCATED_DEPTH]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _sanitize_str(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            clean_k = strip_bidi_controls(str(k))[:120]
            out[clean_k] = _sanitize_json_value(v, depth=depth + 1, max_depth=max_depth)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item, depth=depth + 1, max_depth=max_depth) for item in value]
    return _sanitize_str(value)


def sanitize_archive_filename(raw_name: str, *, fallback: str = "case_bundle.zip") -> str:
    """Neutralize path traversal / Zip Slip characters and Windows reserved device names."""
    no_null = str(raw_name or "").replace("\x00", "")
    base = Path(no_null).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    if not cleaned or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        return fallback
    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WIN_RESERVED_DEVICE_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned[:120]


def _validate_archive_member_name(name: str) -> str:
    if not _SAFE_MEMBER_NAME_RE.fullmatch(name) or ".." in name or "/" in name or "\\" in name:
        raise ValueError(f"Güvensiz arşiv üye adı reddedildi (Zip Slip koruması): {name!r}")
    return name


def _normalize_bod2604_progress(
    playbook_progress: Mapping[Any, Any] | None,
) -> dict[str, bool]:
    """Extract `{step_id: bool}` completion flags for BOD-26-04 from tuple or string progress keys."""
    result: dict[str, bool] = {}
    if not isinstance(playbook_progress, Mapping):
        return result
    for key, val in playbook_progress.items():
        if isinstance(key, tuple) and len(key) == 2:
            tech_id = str(key[0] or "").strip().upper()
            step_id = str(key[1] or "").strip()
            if tech_id == BOD2604_PLAYBOOK_ID and step_id:
                result[step_id] = bool(val)
        elif isinstance(key, str):
            raw_k = key.strip()
            if "::" in raw_k:
                tech_part, step_part = raw_k.split("::", 1)
                if tech_part.strip().upper() == BOD2604_PLAYBOOK_ID and step_part.strip():
                    result[step_part.strip()] = bool(val)
            elif raw_k.lower().startswith("bod2604_"):
                result[raw_k] = bool(val)
    return result


def build_bod2604_triage_record(
    *,
    incident: dict[str, Any],
    cve_links: Iterable[dict[str, Any]] = (),
    playbook_progress: Mapping[Any, Any] | None = None,
    lang: str = "tr",
    demo_mode: bool = False,
    mitre_mapper: MitrePlaybookMapper | None = None,
) -> dict[str, Any]:
    """Build a structured, non-destructive BOD 26-04 5-step forensic triage evidence record."""
    norm_lang = "en" if str(lang or "").strip().lower() == "en" else "tr"
    mapper = mitre_mapper or MitrePlaybookMapper()
    playbook = mapper.get_bod2604_playbook()
    progress_map = _normalize_bod2604_progress(playbook_progress)

    steps_payload: list[dict[str, Any]] = []
    if playbook is not None:
        for order_idx, step in enumerate(playbook.playbook_steps, start=1):
            steps_payload.append(
                {
                    "order": order_idx,
                    "step_id": _sanitize_str(step.id, max_len=64),
                    "phase": _sanitize_str(step.phase, max_len=32),
                    "title": _sanitize_str(step.title_for(norm_lang), max_len=240),
                    "detail": _sanitize_str(step.detail_for(norm_lang), max_len=600),
                    "completed": bool(progress_map.get(step.id, False)),
                }
            )

    triggered_cves: list[dict[str, Any]] = []
    seen_cves: set[str] = set()
    for cve_item in cve_links or ():
        if not isinstance(cve_item, dict):
            continue
        cve_id = _sanitize_str(cve_item.get("cve_id") or cve_item.get("id") or "", max_len=32).upper()
        if not cve_id or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)

        existing_bod = cve_item.get("bod_26_04")
        if isinstance(existing_bod, dict):
            bod_dict = _sanitize_json_value(existing_bod)
        elif cve_item.get("dateAdded") or cve_item.get("dueDate") or cve_item.get("is_kev") or cve_item.get("kev"):
            kev_entry = {
                "cveID": cve_id,
                "dateAdded": cve_item.get("dateAdded") or cve_item.get("kev_date_added") or "",
                "dueDate": cve_item.get("dueDate") or cve_item.get("kev_due_date") or "",
                "requiredAction": cve_item.get("requiredAction") or cve_item.get("required_action") or "",
                "cwes": cve_item.get("cwes") or [],
            }
            bod_dict = _sanitize_json_value(classify_kev_bod2604(kev_entry).to_dict())
        else:
            continue

        triggered_cves.append(
            {
                "cve_id": cve_id,
                "priority_tier": str(bod_dict.get("priority_tier") or "UNKNOWN"),
                "window_status": str(bod_dict.get("window_status") or "unknown"),
                "is_urgent_3day": bool(bod_dict.get("is_urgent_3day", False)),
                "requires_forensic_triage": bool(bod_dict.get("requires_forensic_triage", False)),
                "critical_cwes": list(bod_dict.get("critical_cwes") or []),
            }
        )

    completed_steps = sum(1 for s in steps_payload if s["completed"])
    total_steps = len(steps_payload)
    completion_ratio = round((completed_steps / total_steps), 4) if total_steps > 0 else 0.0
    applicable = bool(
        triggered_cves
        or completed_steps > 0
        or incident.get("bod_26_04")
        or (
            isinstance(incident.get("result"), dict)
            and incident["result"].get("bod_26_04")
        )
    )

    attestation = (
        "Detection != Blocking — all 5 BOD 26-04 forensic triage steps are strictly read-only and analyst-verified."
        if norm_lang == "en"
        else "Tespit != Engelleme — tüm 5 BOD 26-04 adli triyaj adımı salt okunur ve analist onaylıdır."
    )

    return {
        "schema_version": "1.0",
        "playbook_id": BOD2604_PLAYBOOK_ID,
        "incident_id": _sanitize_str(incident.get("id") or "", max_len=64),
        "lang": norm_lang,
        "demo_mode": bool(demo_mode),
        "applicable": applicable,
        "completed_steps": completed_steps,
        "total_steps": total_steps,
        "completion_ratio": completion_ratio,
        "non_destructive_attestation": attestation,
        "triggered_cves": triggered_cves,
        "steps": steps_payload,
    }


class CaseBundleExporter:
    """Builds and verifies tamper-evident Unified Offline SOC Evidence & Report Packages (.zip)."""

    def __init__(
        self,
        *,
        stix_exporter: Stix21Exporter | None = None,
        report_exporter: IncidentReportExporter | None = None,
        mitre_mapper: MitrePlaybookMapper | None = None,
    ):
        self.stix_exporter = stix_exporter or Stix21Exporter()
        self.report_exporter = report_exporter or IncidentReportExporter()
        self.mitre_mapper = mitre_mapper or MitrePlaybookMapper()

    def export_case_bundle(
        self,
        file_path: str | Path,
        *,
        incident: dict[str, Any],
        report_data: IncidentReportData,
        ioc_links: Iterable[dict[str, Any]] = (),
        cve_links: Iterable[dict[str, Any]] = (),
        notes: Iterable[dict[str, Any]] = (),
        case_audit_log: Iterable[dict[str, Any]] = (),
        tags: Iterable[dict[str, Any]] = (),
        tasks: Iterable[dict[str, Any]] = (),
        timeline: CorrelatedTimeline | dict[str, Any] | None = None,
        playbook_progress: Mapping[Any, Any] | None = None,
        lang: str = "tr",
        demo_mode: bool = False,
    ) -> Path:
        """Export a verified, tamper-evident `.zip` Unified Evidence Bundle with `MANIFEST_SHA256.json`."""
        out = Path(file_path)
        if out.is_symlink():
            raise ValueError(f"Sembolik bağ (symlink) hedefe paket yazılamaz: {out}")

        norm_lang = "en" if str(lang or "").strip().lower() == "en" else "tr"
        ioc_list = [dict(x) for x in (ioc_links or ()) if isinstance(x, dict)]
        cve_list = [dict(x) for x in (cve_links or ()) if isinstance(x, dict)]
        note_list = [_sanitize_json_value(dict(x)) for x in (notes or ()) if isinstance(x, dict)]
        case_audit_list = [_sanitize_json_value(dict(x)) for x in (case_audit_log or ()) if isinstance(x, dict)]
        tag_list = [_sanitize_json_value(dict(x)) for x in (tags or ()) if isinstance(x, dict)]
        task_list = [_sanitize_json_value(dict(x)) for x in (tasks or ()) if isinstance(x, dict)]

        if isinstance(timeline, CorrelatedTimeline):
            timeline_dict = _sanitize_json_value(timeline.to_dict())
        elif isinstance(timeline, dict):
            timeline_dict = _sanitize_json_value(dict(timeline))
        else:
            timeline_dict = {
                "anchor_incident_id": _sanitize_str(incident.get("id") or "", max_len=64),
                "query_indicators": [],
                "entries": [],
                "truncated": False,
                "total_matched": 0,
                "excluded_local_indicators": [],
            }

        generated_at = format_stix_timestamp(datetime.now(timezone.utc))
        inc_id = _sanitize_str(incident.get("id") or "", max_len=64)

        # 1. STIX 2.1 Bundle JSON
        stix_bundle = self.stix_exporter.build_bundle(
            incident,
            ioc_links=ioc_list,
            notes=note_list,
            cve_links=cve_list,
            timeline_entries=timeline_dict.get("entries") or (),
            demo_mode=demo_mode,
        )
        stix_bytes = json.dumps(stix_bundle, ensure_ascii=False, indent=2).encode("utf-8")

        # 2. Offline HTML Incident Report (reuses existing bilingual renderer)
        html_bytes = self.report_exporter.render_html(report_data, lang=norm_lang).encode("utf-8")

        # 3. Cross-Module Correlated Timeline JSON (4D / 8A)
        timeline_bytes = json.dumps(timeline_dict, ensure_ascii=False, indent=2).encode("utf-8")

        # 4. BOD 26-04 5-Step Forensic Triage Evidence Record (7B / 9B)
        bod2604_record = build_bod2604_triage_record(
            incident=incident,
            cve_links=cve_list,
            playbook_progress=playbook_progress,
            lang=norm_lang,
            demo_mode=demo_mode,
            mitre_mapper=self.mitre_mapper,
        )
        bod2604_bytes = json.dumps(bod2604_record, ensure_ascii=False, indent=2).encode("utf-8")

        # 5. Case Metadata & Analyst Notes JSON (4F)
        case_meta_payload = {
            "incident_id": inc_id,
            "source": _sanitize_str(incident.get("source") or "", max_len=140),
            "risk_level": _sanitize_str(incident.get("risk_level") or "", max_len=32),
            "risk_score": max(0, min(100, _safe_int(incident.get("risk_score"), 0))),
            "status_code": _sanitize_str(incident.get("status_code") or "", max_len=32),
            "case_status": _sanitize_str(incident.get("case_status") or "open", max_len=32),
            "case_priority": _sanitize_str(incident.get("case_priority") or "medium", max_len=32),
            "case_tags": [_sanitize_str(t, max_len=64) for t in (incident.get("case_tags") or [])],
            "case_updated_at": _sanitize_str(incident.get("case_updated_at") or incident.get("updated_at") or "", max_len=64),
            "demo_mode": bool(demo_mode),
            "notes": note_list,
            "case_audit_log": case_audit_list,
            "workflow_tags": tag_list,
            "workflow_tasks": task_list,
            "bod2604_summary": {
                "applicable": bod2604_record["applicable"],
                "completed_steps": bod2604_record["completed_steps"],
                "total_steps": bod2604_record["total_steps"],
            },
        }
        case_meta_bytes = json.dumps(case_meta_payload, ensure_ascii=False, indent=2).encode("utf-8")

        # Compute component hashes for the 5 primary artifacts
        primary_files: list[tuple[str, bytes]] = [
            (_validate_archive_member_name("stix21_bundle.json"), stix_bytes),
            (_validate_archive_member_name("incident_report.html"), html_bytes),
            (_validate_archive_member_name("timeline.json"), timeline_bytes),
            (_validate_archive_member_name("bod2604_triage.json"), bod2604_bytes),
            (_validate_archive_member_name("case_metadata_and_notes.json"), case_meta_bytes),
        ]
        component_hashes: dict[str, dict[str, Any]] = {
            fname: {
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }
            for fname, content in primary_files
        }

        # 6. Unified Single-Schema Offline Evidence Bundle JSON (PAKET 9B)
        unified_payload = {
            "schema_version": UNIFIED_BUNDLE_SCHEMA_VERSION,
            "package_type": "kalkan_unified_offline_evidence_bundle",
            "kalkan_ai_version": getattr(kalkan_ai, "__version__", "2.0.0"),
            "generated_at": generated_at,
            "lang": norm_lang,
            "incident_id": inc_id,
            "demo_mode": bool(demo_mode),
            "stix21": stix_bundle,
            "timeline": timeline_dict,
            "bod2604_triage": bod2604_record,
            "case_metadata": case_meta_payload,
            "component_hashes": component_hashes,
        }
        unified_bytes = json.dumps(unified_payload, ensure_ascii=False, indent=2).encode("utf-8")

        payload_files: list[tuple[str, bytes]] = [
            *primary_files,
            (_validate_archive_member_name("unified_evidence_bundle.json"), unified_bytes),
        ]

        # 7. SHA-256 Integrity Manifest covering all 6 payload files in the archive
        files_manifest: dict[str, dict[str, Any]] = {}
        for fname, content in payload_files:
            files_manifest[fname] = {
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }

        manifest_payload = {
            "manifest_version": UNIFIED_BUNDLE_SCHEMA_VERSION,
            "schema_version": UNIFIED_BUNDLE_SCHEMA_VERSION,
            "package_type": "kalkan_unified_offline_evidence_bundle",
            "kalkan_ai_version": getattr(kalkan_ai, "__version__", "2.0.0"),
            "generated_at": generated_at,
            "lang": norm_lang,
            "incident_id": inc_id,
            "demo_mode": bool(demo_mode),
            "bod2604_summary": {
                "applicable": bod2604_record["applicable"],
                "completed_steps": bod2604_record["completed_steps"],
                "total_steps": bod2604_record["total_steps"],
            },
            "files": files_manifest,
        }
        manifest_bytes = json.dumps(manifest_payload, ensure_ascii=False, indent=2).encode("utf-8")

        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, content in payload_files:
                zf.writestr(fname, content)
            zf.writestr(_validate_archive_member_name("MANIFEST_SHA256.json"), manifest_bytes)
        return out


def verify_case_bundle_zip(zip_path: str | Path) -> tuple[bool, list[str]]:
    """Verify a Unified Evidence Bundle `.zip` for Zip-Slip, Zip-Bomb, schema, STIX, BOD 26-04, and SHA-256."""
    errors: list[str] = []
    path = Path(zip_path)
    if not path.is_file():
        return False, [f"Arşiv dosyası bulunamadı: {path}"]

    try:
        zf_ctx = zipfile.ZipFile(path, mode="r")
    except (OSError, zipfile.BadZipFile) as exc:
        return False, [f"Geçersiz ZIP arşivi: {exc}"]

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_VERIFY_ARCHIVE_MEMBERS:
            return False, [
                f"Arşiv üye sayısı üst sınırı aşıyor ({len(infos)} > {MAX_VERIFY_ARCHIVE_MEMBERS})."
            ]
        total_uncompressed = sum(max(0, int(info.file_size)) for info in infos)
        if total_uncompressed > MAX_VERIFY_TOTAL_UNCOMPRESSED_BYTES:
            return False, [
                f"Açılmış arşiv boyutu güvenlik sınırını aşıyor ({total_uncompressed} bayt)."
            ]

        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            errors.append("Arşivde tekrarlanan dosya adları tespit edildi.")
        for name in names:
            if not _SAFE_MEMBER_NAME_RE.fullmatch(name) or ".." in name or "/" in name or "\\" in name:
                errors.append(f"Güvensiz arşiv yolu: {name!r}")

        expected_set = set(CASE_BUNDLE_FILES)
        for req in CASE_BUNDLE_FILES:
            if req not in names:
                errors.append(f"Eksik paket dosyası: {req}")
        for extra in sorted(set(names) - expected_set):
            errors.append(f"Beklenmeyen ekstra arşiv dosyası: {extra!r}")
        if errors:
            return False, errors

        try:
            manifest_raw = zf.read("MANIFEST_SHA256.json").decode("utf-8")
            if strip_bidi_controls(manifest_raw) != manifest_raw:
                errors.append("MANIFEST_SHA256.json yasaklı BiDi kontrol karakteri içeriyor.")
            manifest = json.loads(manifest_raw)
        except Exception as exc:
            return False, [f"MANIFEST_SHA256.json okunamadı: {exc}"]

        manifest_files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(manifest_files, dict):
            return False, ["MANIFEST_SHA256.json 'files' bölümü eksik."]

        expected_payload_files = {f for f in CASE_BUNDLE_FILES if f != "MANIFEST_SHA256.json"}
        for extra_mf in sorted(set(manifest_files.keys()) - expected_payload_files):
            errors.append(f"Manifest içinde beklenmeyen dosya kaydı: {extra_mf!r}")

        raw_payloads: dict[str, bytes] = {}
        for fname in CASE_BUNDLE_FILES:
            if fname == "MANIFEST_SHA256.json":
                continue
            entry = manifest_files.get(fname)
            if not isinstance(entry, dict):
                errors.append(f"Manifest içinde eksik dosya kaydı: {fname}")
                continue
            raw_bytes = zf.read(fname)
            raw_payloads[fname] = raw_bytes
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            expected_sha = str(entry.get("sha256") or "").lower()
            if actual_sha != expected_sha:
                errors.append(f"SHA-256 uyuşmazlığı ({fname}): beklenen={expected_sha}, gerçek={actual_sha}")
            raw_size = entry.get("size_bytes", -1)
            if not isinstance(raw_size, int) or isinstance(raw_size, bool):
                errors.append(f"Geçersiz size_bytes değeri ({fname}): {raw_size!r}")
            elif raw_size != len(raw_bytes):
                errors.append(f"Boyut uyuşmazlığı ({fname})")

        # Validate STIX 2.1 bundle
        try:
            stix_bundle = json.loads(raw_payloads["stix21_bundle.json"].decode("utf-8"))
            stix_ok, stix_errs = validate_stix21_bundle(stix_bundle)
            if not stix_ok:
                errors.extend(stix_errs)
        except Exception as exc:
            errors.append(f"stix21_bundle.json çözümlenemedi: {exc}")

        # Validate BOD 26-04 5-step triage record
        try:
            bod_raw = raw_payloads["bod2604_triage.json"].decode("utf-8")
            if strip_bidi_controls(bod_raw) != bod_raw:
                errors.append("bod2604_triage.json yasaklı BiDi kontrol karakteri içeriyor.")
            bod_doc = json.loads(bod_raw)
            if not isinstance(bod_doc, dict) or bod_doc.get("playbook_id") != BOD2604_PLAYBOOK_ID:
                errors.append("bod2604_triage.json geçersiz playbook_id içeriyor.")
            steps = bod_doc.get("steps") if isinstance(bod_doc, dict) else None
            if not isinstance(steps, list) or len(steps) != 5:
                errors.append("bod2604_triage.json tam 5 adli triyaj adımı içermelidir.")
            elif any(not isinstance(s, dict) or not isinstance(s.get("completed"), bool) for s in steps):
                errors.append("bod2604_triage.json adım biçimi geçersiz.")
        except Exception as exc:
            errors.append(f"bod2604_triage.json çözümlenemedi: {exc}")

        # Validate Unified Evidence Bundle single schema & cross-check component hashes
        try:
            uni_raw = raw_payloads["unified_evidence_bundle.json"].decode("utf-8")
            if strip_bidi_controls(uni_raw) != uni_raw:
                errors.append("unified_evidence_bundle.json yasaklı BiDi kontrol karakteri içeriyor.")
            uni_doc = json.loads(uni_raw)
            if not isinstance(uni_doc, dict):
                errors.append("unified_evidence_bundle.json JSON nesnesi olmalıdır.")
            else:
                if uni_doc.get("schema_version") != UNIFIED_BUNDLE_SCHEMA_VERSION:
                    errors.append(f"Beklenmeyen birleşik şema sürümü: {uni_doc.get('schema_version')!r}")
                if str(uni_doc.get("incident_id") or "") != str(manifest.get("incident_id") or ""):
                    errors.append("unified_evidence_bundle.json incident_id manifest ile uyuşmuyor.")
                comp_hashes = uni_doc.get("component_hashes")
                if not isinstance(comp_hashes, dict):
                    errors.append("unified_evidence_bundle.json component_hashes eksik.")
                else:
                    for comp_name in (
                        "stix21_bundle.json",
                        "incident_report.html",
                        "timeline.json",
                        "bod2604_triage.json",
                        "case_metadata_and_notes.json",
                    ):
                        c_entry = comp_hashes.get(comp_name)
                        m_entry = manifest_files.get(comp_name)
                        if not isinstance(c_entry, dict) or not isinstance(m_entry, dict):
                            errors.append(f"Birleşik şema hash kaydı eksik: {comp_name}")
                        elif str(c_entry.get("sha256") or "").lower() != str(m_entry.get("sha256") or "").lower():
                            errors.append(f"Birleşik şema SHA-256 uyuşmazlığı: {comp_name}")
        except Exception as exc:
            errors.append(f"unified_evidence_bundle.json çözümlenemedi: {exc}")

    return len(errors) == 0, errors


__all__ = [
    "CASE_BUNDLE_FILES",
    "MAX_VERIFY_ARCHIVE_MEMBERS",
    "MAX_VERIFY_TOTAL_UNCOMPRESSED_BYTES",
    "UNIFIED_BUNDLE_SCHEMA_VERSION",
    "CaseBundleExporter",
    "build_bod2604_triage_record",
    "sanitize_archive_filename",
    "verify_case_bundle_zip",
]
