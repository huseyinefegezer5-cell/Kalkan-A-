"""One-click verifiable SOC Case Bundle (.zip) exporter with SHA-256 integrity manifest (PAKET 4H).

Zero external dependencies: pure Python standard library (`hashlib`, `json`, `pathlib`, `re`, `zipfile`).
Produces a Zip-Slip-safe archive containing:
  1. `stix21_bundle.json`
  2. `incident_report.html`
  3. `timeline.json`
  4. `case_metadata_and_notes.json`
  5. `MANIFEST_SHA256.json`
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import kalkan_ai
from kalkan_ai.reporting.incident_report_exporter import IncidentReportData, IncidentReportExporter
from kalkan_ai.reporting.stix_exporter import Stix21Exporter, format_stix_timestamp, validate_stix21_bundle
from kalkan_ai.services.timeline_correlator import CorrelatedTimeline

CASE_BUNDLE_FILES: tuple[str, ...] = (
    "stix21_bundle.json",
    "incident_report.html",
    "timeline.json",
    "case_metadata_and_notes.json",
    "MANIFEST_SHA256.json",
)

_SAFE_MEMBER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
_WIN_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _safe_int(raw: Any, default: int = 0) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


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


class CaseBundleExporter:
    """Builds and verifies tamper-evident SOC Case Bundle (.zip) archives."""

    def __init__(
        self,
        *,
        stix_exporter: Stix21Exporter | None = None,
        report_exporter: IncidentReportExporter | None = None,
    ):
        self.stix_exporter = stix_exporter or Stix21Exporter()
        self.report_exporter = report_exporter or IncidentReportExporter()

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
        lang: str = "tr",
        demo_mode: bool = False,
    ) -> Path:
        """Export a verified, tamper-evident `.zip` Case Bundle with `MANIFEST_SHA256.json`."""
        ioc_list = [dict(x) for x in (ioc_links or ()) if isinstance(x, dict)]
        cve_list = [dict(x) for x in (cve_links or ()) if isinstance(x, dict)]
        note_list = [dict(x) for x in (notes or ()) if isinstance(x, dict)]
        case_audit_list = [dict(x) for x in (case_audit_log or ()) if isinstance(x, dict)]
        tag_list = [dict(x) for x in (tags or ()) if isinstance(x, dict)]
        task_list = [dict(x) for x in (tasks or ()) if isinstance(x, dict)]

        if isinstance(timeline, CorrelatedTimeline):
            timeline_dict = timeline.to_dict()
        elif isinstance(timeline, dict):
            timeline_dict = dict(timeline)
        else:
            timeline_dict = {
                "anchor_incident_id": str(incident.get("id") or ""),
                "query_indicators": [],
                "entries": [],
                "truncated": False,
                "total_matched": 0,
            }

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

        # 2. Offline HTML Incident Report (reuses existing 3I renderer)
        html_bytes = self.report_exporter.render_html(report_data, lang=lang).encode("utf-8")

        # 3. Cross-Module Correlated Timeline JSON (4D)
        timeline_bytes = json.dumps(timeline_dict, ensure_ascii=False, indent=2).encode("utf-8")

        # 4. Case Metadata & Analyst Notes JSON (4F)
        case_meta_payload = {
            "incident_id": str(incident.get("id") or ""),
            "source": str(incident.get("source") or ""),
            "risk_level": str(incident.get("risk_level") or ""),
            "risk_score": max(0, min(100, _safe_int(incident.get("risk_score"), 0))),
            "status_code": str(incident.get("status_code") or ""),
            "case_status": str(incident.get("case_status") or "open"),
            "case_priority": str(incident.get("case_priority") or "medium"),
            "case_tags": list(incident.get("case_tags") or []),
            "case_updated_at": str(incident.get("case_updated_at") or incident.get("updated_at") or ""),
            "demo_mode": bool(demo_mode),
            "notes": note_list,
            "case_audit_log": case_audit_list,
            "workflow_tags": tag_list,
            "workflow_tasks": task_list,
        }
        case_meta_bytes = json.dumps(case_meta_payload, ensure_ascii=False, indent=2).encode("utf-8")

        # 5. SHA-256 Integrity Manifest covering all other files in the archive
        payload_files: list[tuple[str, bytes]] = [
            (_validate_archive_member_name("stix21_bundle.json"), stix_bytes),
            (_validate_archive_member_name("incident_report.html"), html_bytes),
            (_validate_archive_member_name("timeline.json"), timeline_bytes),
            (_validate_archive_member_name("case_metadata_and_notes.json"), case_meta_bytes),
        ]
        files_manifest: dict[str, dict[str, Any]] = {}
        for fname, content in payload_files:
            files_manifest[fname] = {
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
            }

        manifest_payload = {
            "manifest_version": "1.0",
            "kalkan_ai_version": getattr(kalkan_ai, "__version__", "1.5.0"),
            "generated_at": format_stix_timestamp(datetime.now(timezone.utc)),
            "incident_id": str(incident.get("id") or ""),
            "demo_mode": bool(demo_mode),
            "files": files_manifest,
        }
        manifest_bytes = json.dumps(manifest_payload, ensure_ascii=False, indent=2).encode("utf-8")

        out = Path(file_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, content in payload_files:
                zf.writestr(fname, content)
            zf.writestr(_validate_archive_member_name("MANIFEST_SHA256.json"), manifest_bytes)
        return out


def verify_case_bundle_zip(zip_path: str | Path) -> tuple[bool, list[str]]:
    """Verify a Case Bundle `.zip` for Zip Slip safety, required files, STIX validity, and SHA-256 integrity."""
    errors: list[str] = []
    path = Path(zip_path)
    if not path.is_file():
        return False, [f"Arşiv dosyası bulunamadı: {path}"]

    with zipfile.ZipFile(path, mode="r") as zf:
        names = zf.namelist()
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
            manifest = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
        except Exception as exc:
            return False, [f"MANIFEST_SHA256.json okunamadı: {exc}"]

        manifest_files = manifest.get("files") if isinstance(manifest, dict) else None
        if not isinstance(manifest_files, dict):
            return False, ["MANIFEST_SHA256.json 'files' bölümü eksik."]

        expected_payload_files = {f for f in CASE_BUNDLE_FILES if f != "MANIFEST_SHA256.json"}
        for extra_mf in sorted(set(manifest_files.keys()) - expected_payload_files):
            errors.append(f"Manifest içinde beklenmeyen dosya kaydı: {extra_mf!r}")

        for fname in CASE_BUNDLE_FILES:
            if fname == "MANIFEST_SHA256.json":
                continue
            entry = manifest_files.get(fname)
            if not isinstance(entry, dict):
                errors.append(f"Manifest içinde eksik dosya kaydı: {fname}")
                continue
            raw_bytes = zf.read(fname)
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            expected_sha = str(entry.get("sha256") or "").lower()
            if actual_sha != expected_sha:
                errors.append(f"SHA-256 uyuşmazlığı ({fname}): beklenen={expected_sha}, gerçek={actual_sha}")
            raw_size = entry.get("size_bytes", -1)
            if not isinstance(raw_size, int) or isinstance(raw_size, bool):
                errors.append(f"Geçersiz size_bytes değeri ({fname}): {raw_size!r}")
            elif raw_size != len(raw_bytes):
                errors.append(f"Boyut uyuşmazlığı ({fname})")

        try:
            stix_bundle = json.loads(zf.read("stix21_bundle.json").decode("utf-8"))
            stix_ok, stix_errs = validate_stix21_bundle(stix_bundle)
            if not stix_ok:
                errors.extend(stix_errs)
        except Exception as exc:
            errors.append(f"stix21_bundle.json çözümlenemedi: {exc}")

    return len(errors) == 0, errors


__all__ = [
    "CASE_BUNDLE_FILES",
    "CaseBundleExporter",
    "sanitize_archive_filename",
    "verify_case_bundle_zip",
]
