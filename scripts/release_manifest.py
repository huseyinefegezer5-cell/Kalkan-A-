"""Offline CLI for building, signing, and verifying Kalkan AI Release Manifests (PAKET 2.0A).

Usage:
    py scripts/release_manifest.py build --version 2.0.0 --output RELEASE_MANIFEST.json file1:installer file2:portable
    py scripts/release_manifest.py verify --manifest RELEASE_MANIFEST.json --artifact-dir release/
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from kalkan_ai.core.release_integrity import (
    build_release_manifest,
    sign_release_manifest,
    verify_release_manifest,
)


def _cmd_build(args: argparse.Namespace) -> int:
    artifacts: list[tuple[Path, str]] = []
    for spec in args.artifacts:
        if ":" in spec:
            path_part, kind = spec.rsplit(":", 1)
        else:
            path_part, kind = spec, "other"
        artifacts.append((Path(path_part), kind))

    manifest = build_release_manifest(
        version=args.version,
        artifacts=artifacts,
        min_upgrade_from=args.min_upgrade_from,
    )
    key = os.environ.get(args.signing_key_env, "") if args.signing_key_env else ""
    if key:
        manifest = sign_release_manifest(manifest, signing_key=key, key_id=args.key_id)

    out = Path(args.output)
    if out.is_symlink():
        print(f"ERROR: Refusing to write manifest to symlink: {out}", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    signed_lbl = "signed (HMAC-SHA256)" if "signature" in manifest else "unsigned"
    print(f"Release manifest written: {out} (v{manifest['version']}, {len(manifest['artifacts'])} artifacts, {signed_lbl})")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    mpath = Path(args.manifest)
    if not mpath.is_file() or mpath.is_symlink():
        print(f"ERROR: Manifest file missing or symlink: {mpath}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Could not parse manifest JSON: {exc}", file=sys.stderr)
        return 2

    key = os.environ.get(args.signing_key_env, "") if args.signing_key_env else ""
    ok, errs = verify_release_manifest(
        manifest,
        artifact_dir=Path(args.artifact_dir) if args.artifact_dir else mpath.parent,
        signing_key=key or None,
        require_signature=bool(args.require_signature),
        current_version=args.current_version or None,
    )
    if ok:
        print(f"PASS: Release manifest v{manifest.get('version')} verified ({len(manifest.get('artifacts', []))} artifacts).")
        return 0
    print(f"FAIL: Release manifest verification failed ({len(errs)} issue(s)):", file=sys.stderr)
    for err in errs:
        print(f"  - {err}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Kalkan AI Release Manifest Tool (PAKET 2.0A)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build (and optionally sign) a release manifest JSON")
    p_build.add_argument("--version", required=True, help="Target SemVer version (e.g. 2.0.0)")
    p_build.add_argument("--min-upgrade-from", default="1.5.0", help="Minimum supported upgrade base version")
    p_build.add_argument("--output", required=True, help="Output JSON file path")
    p_build.add_argument("--signing-key-env", default="", help="Env var holding HMAC-SHA256 signing key")
    p_build.add_argument("--key-id", default="kalkan-release-key-v2", help="Signing key identifier")
    p_build.add_argument("artifacts", nargs="+", help="Artifact paths as path[:kind]")

    p_verify = sub.add_parser("verify", help="Verify a release manifest and its on-disk artifacts")
    p_verify.add_argument("--manifest", required=True, help="Path to RELEASE_MANIFEST.json")
    p_verify.add_argument("--artifact-dir", default="", help="Directory containing release artifacts")
    p_verify.add_argument("--signing-key-env", default="", help="Env var holding HMAC-SHA256 signing key")
    p_verify.add_argument("--require-signature", action="store_true", help="Fail if signature is missing")
    p_verify.add_argument("--current-version", default="", help="Current installed version for anti-downgrade check")

    args = parser.parse_args(argv)
    if args.command == "build":
        return _cmd_build(args)
    return _cmd_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
