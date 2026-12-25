"""Centralized package resource path resolver compatible with both source runs and PyInstaller bundles."""
from __future__ import annotations

import sys
from pathlib import Path


def resource_base_dir() -> Path:
    """Return the root directory for bundled package resources (PyInstaller _MEIPASS or source root)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[2]


def resource_path(*parts: str) -> Path:
    """Resolve a relative resource path under the application root without relying on Path.cwd()."""
    base = resource_base_dir()
    cleaned = [str(p).strip("/\\") for p in parts if str(p).strip("/\\")]
    if not cleaned:
        return base
    return base.joinpath(*cleaned)


__all__ = ["resource_base_dir", "resource_path"]
