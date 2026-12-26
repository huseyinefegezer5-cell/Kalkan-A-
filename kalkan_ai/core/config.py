"""Centralized application configuration, deterministic portable isolation, and PyInstaller-safe asset resolution."""
from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

PORTABLE_MARKER_FILENAME = "portable.mode"
INSTALLED_KEYRING_SERVICE = "KalkanAI-IMAP"
PORTABLE_KEYRING_PREFIX = "KalkanAI-IMAP-Portable-"
INSTALLED_THREAT_INTEL_KEYRING_SERVICE = "KalkanAI-ThreatIntel"
PORTABLE_THREAT_INTEL_KEYRING_PREFIX = "KalkanAI-ThreatIntel-Portable-"

LLM_BACKEND_LM_STUDIO = "lm_studio"
LLM_BACKEND_OLLAMA = "ollama"
LLM_BACKEND_LLAMA_SERVER = "llama_server"
LM_STUDIO_DEFAULT_URL = "http://127.0.0.1:1234/v1"
OLLAMA_DEFAULT_URL = "http://127.0.0.1:11434/v1"
LLAMA_SERVER_DEFAULT_URL = "http://127.0.0.1:8080/v1"
LLM_BACKEND_SETTINGS_KEY = "llm_backend"


def installed_data_dir(env: Mapping[str, str] | None = None) -> Path:
    """Return the standard installed user data directory (%LOCALAPPDATA%\\KalkanAI on Windows)."""
    source_env = os.environ if env is None else env
    local_app_data = source_env.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "KalkanAI"
    return Path.home() / "AppData" / "Local" / "KalkanAI"


def detect_portable_mode(
    *,
    frozen: bool | None = None,
    executable_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, Path | None]:
    """Deterministically detect portable mode without silently falling back to the wrong data profile.

    Detection rules (strict priority):
    1. Explicit non-empty `KALKAN_DATA_DIR` environment variable -> isolated portable/custom data dir.
    2. Frozen PyInstaller bundle (`sys.frozen` is True) AND `<exe_dir>/portable.mode` marker file exists
       -> portable mode using `<exe_dir>/data`.
    3. Otherwise -> installed mode (`False, None`), preserving `%LOCALAPPDATA%\\KalkanAI`.
    """
    source_env = os.environ if env is None else env
    override = (source_env.get("KALKAN_DATA_DIR") or "").strip()
    if override:
        return True, Path(override)

    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else bool(frozen)
    if is_frozen:
        exe_path = Path(sys.executable if executable_path is None else executable_path).resolve()
        exe_dir = exe_path.parent
        marker = exe_dir / PORTABLE_MARKER_FILENAME
        if marker.is_file():
            return True, exe_dir / "data"

    return False, None


def default_data_dir(
    *,
    frozen: bool | None = None,
    executable_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return portable `<exe_dir>/data` when portable mode is active, otherwise `%LOCALAPPDATA%\\KalkanAI`."""
    is_portable, portable_dir = detect_portable_mode(
        frozen=frozen,
        executable_path=executable_path,
        env=env,
    )
    if is_portable and portable_dir is not None:
        return portable_dir
    return installed_data_dir(env=env)


def compute_keyring_service(
    data_dir: Path,
    *,
    is_portable: bool = False,
    env: Mapping[str, str] | None = None,
) -> str:
    """Return isolated Credential Manager service name for portable/custom dirs, preserving `KalkanAI-IMAP` for installed."""
    resolved_dir = Path(data_dir).resolve()
    resolved_installed = installed_data_dir(env=env).resolve()
    if not is_portable and resolved_dir == resolved_installed:
        return INSTALLED_KEYRING_SERVICE
    digest = hashlib.sha256(str(resolved_dir).lower().encode("utf-8")).hexdigest()[:8].upper()
    return f"{PORTABLE_KEYRING_PREFIX}{digest}"


def compute_threat_intel_keyring_service(
    data_dir: Path,
    *,
    is_portable: bool = False,
    env: Mapping[str, str] | None = None,
) -> str:
    """Return isolated Credential Manager service name for Threat Intel API keys (installed vs portable)."""
    resolved_dir = Path(data_dir).resolve()
    resolved_installed = installed_data_dir(env=env).resolve()
    if not is_portable and resolved_dir == resolved_installed:
        return INSTALLED_THREAT_INTEL_KEYRING_SERVICE
    digest = hashlib.sha256(str(resolved_dir).lower().encode("utf-8")).hexdigest()[:8].upper()
    return f"{PORTABLE_THREAT_INTEL_KEYRING_PREFIX}{digest}"


def project_root() -> Path:
    """Return project root directory (handling PyInstaller frozen bundles via sys._MEIPASS)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[2]


def resolve_asset_path(filename: str) -> Path:
    """Resolve an asset file safely across source execution and PyInstaller bundles."""
    clean_name = Path(filename).name
    candidates = [
        project_root() / "assets" / clean_name,
        Path(__file__).resolve().parents[2] / "assets" / clean_name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


@dataclass(frozen=True)
class AppConfig:
    """Immutable runtime configuration for Kalkan AI."""

    lm_studio_base_url: str = field(
        default_factory=lambda: os.getenv("LM_STUDIO_BASE_URL", LM_STUDIO_DEFAULT_URL).rstrip("/")
    )
    ollama_base_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", OLLAMA_DEFAULT_URL).rstrip("/")
    )
    llama_server_base_url: str = field(
        default_factory=lambda: os.getenv("LLAMA_SERVER_BASE_URL", LLAMA_SERVER_DEFAULT_URL).rstrip("/")
    )
    llm_backend: str = field(
        default_factory=lambda: os.getenv("KALKAN_LLM_BACKEND", LLM_BACKEND_LM_STUDIO).strip().lower()
        or LLM_BACKEND_LM_STUDIO
    )
    lm_studio_api_key: str = "lm-studio"
    default_model: str = field(
        default_factory=lambda: os.getenv("KALKAN_DEFAULT_MODEL", "qwen/qwen3.5-9b")
    )
    http_timeout: int = 20
    llm_timeout: int = 60
    retention_days: int = 90
    data_dir: Path = field(default_factory=default_data_dir)
    is_portable: bool = field(default_factory=lambda: detect_portable_mode()[0])
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "soc_logs.sqlite3"

    @property
    def models_dir(self) -> Path:
        return self.data_dir / "models"

    @property
    def imap_profile_path(self) -> Path:
        return self.data_dir / "imap_profile.json"

    @property
    def keyring_service(self) -> str:
        return compute_keyring_service(self.data_dir, is_portable=self.is_portable)

    @property
    def threat_intel_keyring_service(self) -> str:
        return compute_threat_intel_keyring_service(self.data_dir, is_portable=self.is_portable)

    def ensure_data_dir(self) -> Path:
        """Create data_dir safely; NEVER silently falls back to another profile on permission errors."""
        if self.data_dir.exists() and not self.data_dir.is_dir():
            raise OSError(f"Veri dizini yolu geçerli bir klasör değil: {self.data_dir}")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return self.data_dir
