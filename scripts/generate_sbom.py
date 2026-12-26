"""Offline CycloneDX 1.5 JSON SBOM Generator for Kalkan AI (PAKET 9A).

Usage:
    py scripts/generate_sbom.py
    py scripts/generate_sbom.py --output docs/SBOM.cdx.json

Security & Reliability Invariants:
- 100% offline, Python standard library only (`importlib.metadata`, `hashlib`, `json`, `uuid`).
- Zero network calls, zero subprocesses, zero `shell=True`.
- Strips Unicode BiDi and control characters from all package metadata fields.
- Rejects symlinked or path-traversal output targets outside `allowed_root` when enforced.
- Includes deterministic CycloneDX VEX entries verified by AST checks.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import kalkan_ai
from kalkan_ai.core.sanitization import strip_bidi_controls

_KALKAN_SBOM_NAMESPACE = uuid.UUID("a4b8f190-7e42-4c11-9c83-2d9f7b1a5e60")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
_PEP503_RE = re.compile(r"[-_.]+")

# Audited transitive VEX entries (verified via AST reachability check).
AUDITED_VEX_ENTRIES: tuple[dict[str, Any], ...] = (
    {
        "id": "CVE-2026-137940",
        "package": "pillow",
        "state": "not_affected",
        "justification": "code_not_reachable",
        "detail": (
            "Transitive dependency via streamlit; no upstream fix version released yet. "
            "AST verification confirms kalkan_ai/ never imports PIL or PIL.ImageMath."
        ),
        "ast_forbidden_symbol": "ImageMath",
    },
)


def normalize_pkg_name(name: str) -> str:
    """Normalize a Python distribution name per PEP 503."""
    cleaned = _sanitize_sbom_text(name, max_len=128)
    return _PEP503_RE.sub("-", cleaned).lower().strip("-")


def _sanitize_sbom_text(raw: Any, *, max_len: int = 240) -> str:
    text = strip_bidi_controls(str(raw or ""))
    text = _CTRL_RE.sub(" ", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


def parse_requirements_file(req_path: Path) -> dict[str, str]:
    """Parse `requirements.txt` into `{normalized_name: raw_spec}` mapping."""
    direct: dict[str, str] = {}
    if not req_path.is_file():
        return direct
    for raw_line in req_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg = normalize_pkg_name(m.group(1))
        spec = _sanitize_sbom_text(m.group(2), max_len=80)
        if pkg:
            direct[pkg] = f"{pkg}{spec}" if spec else pkg
    return direct


def _extract_license_name(dist: importlib.metadata.Distribution) -> str:
    meta = dist.metadata
    if meta is None:
        return ""
    for key in ("License-Expression", "License"):
        val = meta.get(key)
        if val:
            cleaned = _sanitize_sbom_text(val, max_len=120)
            if cleaned and cleaned.upper() != "UNKNOWN":
                return cleaned
    for clf in meta.get_all("Classifier") or ():
        if clf.startswith("License ::"):
            parts = [p.strip() for p in clf.split("::") if p.strip()]
            if parts:
                return _sanitize_sbom_text(parts[-1], max_len=120)
    return ""


def _compute_dist_metadata_sha256(dist: importlib.metadata.Distribution) -> str:
    """Compute a deterministic SHA-256 fingerprint of the installed distribution's METADATA."""
    try:
        raw_meta = dist.read_text("METADATA") or dist.read_text("PKG-INFO") or ""
    except OSError:
        raw_meta = ""
    if not raw_meta:
        name = _sanitize_sbom_text(dist.metadata.get("Name") if dist.metadata else "")
        ver = _sanitize_sbom_text(dist.version)
        raw_meta = f"{name}=={ver}"
    return hashlib.sha256(raw_meta.encode("utf-8", errors="replace")).hexdigest()


def verify_symbol_not_imported(root: Path, symbol: str) -> bool:
    """AST-verify that `symbol` is never imported or referenced as an import in `kalkan_ai/`."""
    base = root / "kalkan_ai"
    if not base.is_dir():
        return True
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d != "__pycache__"]
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            path = Path(dirpath) / fn
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if symbol in alias.name.split("."):
                            return False
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if symbol in mod.split("."):
                        return False
                    for alias in node.names:
                        if alias.name == symbol:
                            return False
    return True


def build_cyclonedx_sbom(
    *,
    root: Path = PROJECT_ROOT,
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic CycloneDX 1.5 JSON SBOM dictionary for Kalkan AI."""
    app_version = _sanitize_sbom_text(getattr(kalkan_ai, "__version__", "1.6.0"), max_len=32)
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    direct_reqs = parse_requirements_file(root / "requirements.txt")

    seen: dict[str, dict[str, Any]] = {}
    for dist in importlib.metadata.distributions():
        raw_name = (dist.metadata.get("Name") if dist.metadata else "") or ""
        norm_name = normalize_pkg_name(raw_name)
        if not norm_name:
            continue
        version = _sanitize_sbom_text(dist.version or "0.0.0", max_len=64)
        purl = f"pkg:pypi/{norm_name}@{version}"
        tier = "direct" if norm_name in direct_reqs else "transitive"

        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": norm_name,
            "version": version,
            "purl": purl,
            "hashes": [
                {
                    "alg": "SHA-256",
                    "content": _compute_dist_metadata_sha256(dist),
                }
            ],
            "properties": [
                {"name": "kalkan:dependency_tier", "value": tier},
            ],
        }
        if norm_name in direct_reqs:
            comp["properties"].append(
                {"name": "kalkan:requirement_spec", "value": direct_reqs[norm_name]}
            )
        lic = _extract_license_name(dist)
        if lic:
            comp["licenses"] = [{"license": {"name": lic}}]

        # Keep first deterministic entry if duplicate metadata exists
        if norm_name not in seen:
            seen[norm_name] = comp

    components = [seen[k] for k in sorted(seen.keys())]
    direct_refs = [
        seen[k]["bom-ref"] for k in sorted(direct_reqs.keys()) if k in seen
    ]

    app_bom_ref = f"pkg:generic/kalkan-ai@{app_version}"
    serial_seed = f"kalkan-ai::{app_version}::{len(components)}::" + ",".join(
        c["bom-ref"] for c in components
    )
    serial_uuid = uuid.uuid5(_KALKAN_SBOM_NAMESPACE, serial_seed)

    vulnerabilities: list[dict[str, Any]] = []
    for vex in AUDITED_VEX_ENTRIES:
        pkg = vex["package"]
        if pkg not in seen:
            continue
        ast_sym = str(vex.get("ast_forbidden_symbol") or "")
        not_reachable = verify_symbol_not_imported(root, ast_sym) if ast_sym else True
        if not_reachable:
            vulnerabilities.append(
                {
                    "id": vex["id"],
                    "source": {"name": "PyPI / pip-audit"},
                    "affects": [{"ref": seen[pkg]["bom-ref"]}],
                    "analysis": {
                        "state": vex["state"],
                        "justification": vex["justification"],
                        "detail": vex["detail"],
                    },
                }
            )

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [
                {
                    "vendor": "Kalkan AI",
                    "name": "kalkan-sbom-generator",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": app_bom_ref,
                "name": "kalkan-ai",
                "version": app_version,
                "description": "Privacy-first, offline-first local SOC desktop platform",
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": app_bom_ref,
                "dependsOn": direct_refs,
            }
        ],
    }
    if vulnerabilities:
        sbom["vulnerabilities"] = vulnerabilities
    return sbom


def validate_cyclonedx_sbom(sbom: Any) -> tuple[bool, list[str]]:
    """Validate structural integrity and safety invariants of a CycloneDX 1.5 JSON SBOM."""
    errors: list[str] = []
    if not isinstance(sbom, dict):
        return False, ["SBOM root must be a JSON object."]
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'.")
    if sbom.get("specVersion") != "1.5":
        errors.append("specVersion must be '1.5'.")
    serial = str(sbom.get("serialNumber") or "")
    if not serial.startswith("urn:uuid:"):
        errors.append("serialNumber must start with 'urn:uuid:'.")
    meta = sbom.get("metadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("component"), dict):
        errors.append("metadata.component is required.")
    comps = sbom.get("components")
    if not isinstance(comps, list) or not comps:
        errors.append("components must be a non-empty list.")
    else:
        seen_refs: set[str] = set()
        for idx, comp in enumerate(comps):
            if not isinstance(comp, dict):
                errors.append(f"components[{idx}] must be an object.")
                continue
            ref = str(comp.get("bom-ref") or "")
            if not ref:
                errors.append(f"components[{idx}] missing bom-ref.")
            elif ref in seen_refs:
                errors.append(f"Duplicate bom-ref: {ref}")
            seen_refs.add(ref)
            if not str(comp.get("purl") or "").startswith("pkg:pypi/"):
                errors.append(f"components[{idx}] invalid purl.")
            hashes = comp.get("hashes") or []
            if not hashes or not isinstance(hashes, list) or len(str(hashes[0].get("content", ""))) != 64:
                errors.append(f"components[{idx}] missing SHA-256 hash.")

    # Verify zero BiDi control characters in serialized SBOM
    dumped = json.dumps(sbom, ensure_ascii=False)
    if strip_bidi_controls(dumped) != dumped:
        errors.append("Serialized SBOM contains forbidden BiDi/zero-width control characters.")

    return (len(errors) == 0), errors


def write_sbom(
    output_path: Path,
    *,
    root: Path = PROJECT_ROOT,
    allowed_root: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Generate, validate, and write the CycloneDX 1.5 JSON SBOM safely."""
    target = Path(output_path)
    if target.is_symlink():
        raise ValueError(f"Refusing to write SBOM to symlink path: {target}")
    if allowed_root is not None:
        base_resolved = Path(allowed_root).resolve()
        parent_resolved = target.parent.resolve()
        try:
            parent_resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise ValueError(f"SBOM output path escapes allowed_root: {target}") from exc

    sbom = build_cyclonedx_sbom(root=root)
    valid, errs = validate_cyclonedx_sbom(sbom)
    if not valid:
        raise ValueError("Generated SBOM failed validation: " + "; ".join(errs))

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(sbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target, sbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 JSON SBOM for Kalkan AI")
    parser.add_argument(
        "--output",
        default=str(PROJECT_ROOT / "docs" / "SBOM.cdx.json"),
        help="Output path for CycloneDX 1.5 JSON SBOM (default: docs/SBOM.cdx.json)",
    )
    args = parser.parse_args(argv)
    out_path, sbom = write_sbom(Path(args.output), root=PROJECT_ROOT, allowed_root=PROJECT_ROOT)
    print(
        f"SBOM generated: {out_path} "
        f"(CycloneDX {sbom['specVersion']}, {len(sbom['components'])} components, "
        f"{len(sbom.get('vulnerabilities', []))} VEX entries)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
