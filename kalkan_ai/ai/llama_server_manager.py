"""Managed local `llama-server` lifecycle, opt-in verified downloads, and zombie prevention (PAKET 5A).

Security invariants:
- 100% opt-in offline default: binaries and `.gguf` models are NEVER bundled into `Setup.exe` and
  NEVER downloaded automatically without explicit user action.
- Strictly `shell=False` with fixed argument lists; user input is never interpolated into a shell.
- Loopback-only binding (`127.0.0.1` strictly enforced; `0.0.0.0` / non-loopback rejected) on a free
  ephemeral local port with a fresh per-session random `--api-key`.
- Verified downloads: HTTPS-only + strict host allowlist + `allow_redirects=False` (SSRF/3xx guard)
  + streaming SHA-256 verification into a `.part` temp file + atomic `os.replace()` only on match;
  partial/corrupt files are deleted immediately on error, cancellation, or hash mismatch.
- Zero zombie processes: Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), `atexit` hook,
  and explicit `stop()` / `closeEvent` termination.
"""
from __future__ import annotations

import atexit
import ctypes
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials
from kalkan_ai.services.hardware_profile import TIER_LIGHT, TIER_MEDIUM, TIER_STRONG

_logger = get_logger("kalkan_ai.ai.llama_server_manager")

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,160}$")

ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset({
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})

DEFAULT_MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024 * 1024  # 20 GiB safety ceiling


class DownloadSecurityError(ValueError):
    """Raised when a download URL violates HTTPS, allowlist, or anti-redirect/SSRF rules."""


class IntegrityVerificationError(ValueError):
    """Raised when a downloaded artifact fails SHA-256 integrity verification."""


class DownloadCancelledError(RuntimeError):
    """Raised when an opt-in model/binary download is cancelled by the user."""


@dataclass(frozen=True)
class ModelManifestEntry:
    """Verified catalog entry for an opt-in local GGUF model."""

    model_id: str
    display_name: str
    tier: str  # "light" | "medium" | "strong"
    parameter_size: str
    quantization: str
    filename: str
    download_url: str
    sha256: str
    size_bytes_approx: int
    min_vram_gb: float
    min_ram_gb: float


# Curated opt-in model catalog aligned with HardwareProfile tiers (zero bundled weights).
DEFAULT_MODEL_CATALOG: tuple[ModelManifestEntry, ...] = (
    ModelManifestEntry(
        model_id="qwen2.5-3b-instruct-q4_k_m",
        display_name="Qwen 2.5 3B Instruct (Q4_K_M · Hafif)",
        tier=TIER_LIGHT,
        parameter_size="3B",
        quantization="Q4_K_M",
        filename="qwen2.5-3b-instruct-q4_k_m.gguf",
        download_url="https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf",
        sha256="626b4a6678b86442240e33df819e00132d3bab7ddffe1a3230ed0c29b3135376",
        size_bytes_approx=2_104_932_736,
        min_vram_gb=0.0,
        min_ram_gb=6.0,
    ),
    ModelManifestEntry(
        model_id="qwen2.5-7b-instruct-q4_k_m",
        display_name="Qwen 2.5 7B Instruct (Q4_K_M · Orta)",
        tier=TIER_MEDIUM,
        parameter_size="7B",
        quantization="Q4_K_M",
        filename="qwen2.5-7b-instruct-q4_k_m.gguf",
        download_url="https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/resolve/main/qwen2.5-7b-instruct-q4_k_m.gguf",
        sha256="65b8fcd92af6b4fefa935c625d1ac27ea29dcb6ee14589c55a8f115ceaaa1423",
        size_bytes_approx=4_683_073_952,
        min_vram_gb=6.0,
        min_ram_gb=12.0,
    ),
    ModelManifestEntry(
        model_id="qwen2.5-14b-instruct-q4_k_m",
        display_name="Qwen 2.5 14B Instruct (Q4_K_M · Güçlü)",
        tier=TIER_STRONG,
        parameter_size="14B",
        quantization="Q4_K_M",
        filename="Qwen2.5-14B-Instruct-Q4_K_M.gguf",
        download_url="https://huggingface.co/bartowski/Qwen2.5-14B-Instruct-GGUF/resolve/main/Qwen2.5-14B-Instruct-Q4_K_M.gguf",
        sha256="e47ad95dad6ff848b431053b375adb5d39321290ea2c638682577dafca87c008",
        size_bytes_approx=8_988_112_000,
        min_vram_gb=12.0,
        min_ram_gb=16.0,
    ),
)


def validate_download_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
) -> str:
    """Strictly validate an opt-in download URL: HTTPS-only, allowlisted host, no IP literals or userinfo."""
    cleaned = str(url or "").strip()
    if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n", "\t")):
        raise DownloadSecurityError("İndirme URL'si boş veya geçersiz kontrol karakteri içeriyor.")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise DownloadSecurityError(f"Yalnızca HTTPS indirmelerine izin verilir (reddedilen şema: {parsed.scheme!r}).")
    if parsed.username or parsed.password:
        raise DownloadSecurityError("İndirme URL'sinde kullanıcı bilgisi (userinfo) yasaktır.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise DownloadSecurityError("İndirme URL'sinde geçersiz port numarası.") from exc
    if port not in (None, 443):
        raise DownloadSecurityError(f"Standart dışı HTTPS portu reddedildi: {port}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise DownloadSecurityError("İndirme URL'sinde geçerli alan adı bulunamadı.")
    try:
        ipaddress.ip_address(host)
        raise DownloadSecurityError(f"Doğrudan IP adresinden indirme yasaktır: {host}")
    except ValueError:
        pass
    if host not in {h.lower() for h in allowed_hosts}:
        raise DownloadSecurityError(
            f"İzinli indirme kaynakları (allowlist) dışındaki alan adı reddedildi: {host}"
        )
    return cleaned


def validate_manifest_entry(
    entry: ModelManifestEntry,
    *,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
) -> ModelManifestEntry:
    """Validate a model manifest entry's URL, SHA-256 format, and filename safety."""
    validate_download_url(entry.download_url, allowed_hosts=allowed_hosts)
    if not _SHA256_HEX_RE.fullmatch(str(entry.sha256 or "").strip()):
        raise IntegrityVerificationError(f"Geçersiz SHA-256 manifest özeti: {entry.sha256!r}")
    fname = str(entry.filename or "").strip()
    if not _SAFE_FILENAME_RE.fullmatch(fname) or ".." in fname or "/" in fname or "\\" in fname:
        raise ValueError(f"Güvensiz model dosya adı: {fname!r}")
    if not fname.lower().endswith((".gguf", ".zip", ".exe")):
        raise ValueError(f"Desteklenmeyen dosya uzantısı: {fname!r}")
    return entry


def verify_file_sha256(file_path: str | Path, expected_sha256: str) -> tuple[bool, str]:
    """Compute streaming SHA-256 of a local file and compare in constant time."""
    if not _SHA256_HEX_RE.fullmatch(str(expected_sha256 or "").strip()):
        raise IntegrityVerificationError(f"Geçersiz beklenen SHA-256: {expected_sha256!r}")
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    return hmac.compare_digest(actual, expected_sha256.strip().lower()), actual


def download_verified_file(
    url: str,
    dest_path: str | Path,
    *,
    expected_sha256: str,
    session: requests.Session | None = None,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
    on_progress: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    chunk_size: int = 256 * 1024,
) -> Path:
    """Download a file via HTTPS allowlist with anti-3xx SSRF guard, SHA-256 verification, and atomic rename.

    Any error, redirect, cancellation, or SHA-256 mismatch deletes the temporary `.part` file immediately
    and never touches `dest_path`.
    """
    safe_url = validate_download_url(url, allowed_hosts=allowed_hosts)
    if not _SHA256_HEX_RE.fullmatch(str(expected_sha256 or "").strip()):
        raise IntegrityVerificationError(f"Geçersiz beklenen SHA-256: {expected_sha256!r}")

    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    part_path = target.with_name(f"{target.name}.{secrets.token_hex(6)}.part")

    own_session = session is None
    http = session or requests.Session()
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        if cancel_event is not None and cancel_event.is_set():
            raise DownloadCancelledError("İndirme kullanıcı tarafından iptal edildi.")

        resp = http.get(safe_url, stream=True, timeout=(15, 60), allow_redirects=False)
        try:
            if 300 <= resp.status_code < 400:
                raise DownloadSecurityError(
                    f"Beklenmeyen HTTP {resp.status_code} yönlendirmesi güvenlik (SSRF) gereği reddedildi."
                )
            resp.raise_for_status()
            try:
                total_bytes = int(resp.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total_bytes = 0
            if total_bytes > max_bytes:
                raise ValueError(f"Dosya boyutu güvenlik sınırını aşıyor ({total_bytes} > {max_bytes}).")

            with open(part_path, "wb") as out_fh:
                for chunk in resp.iter_content(chunk_size=max(4096, int(chunk_size))):
                    if cancel_event is not None and cancel_event.is_set():
                        raise DownloadCancelledError("İndirme kullanıcı tarafından iptal edildi.")
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise ValueError(f"İndirme boyutu güvenlik sınırını aşıyor ({downloaded} > {max_bytes}).")
                    hasher.update(chunk)
                    out_fh.write(chunk)
                    if on_progress is not None:
                        try:
                            on_progress(downloaded, total_bytes)
                        except Exception:
                            pass
        finally:
            resp.close()

        actual_sha = hasher.hexdigest().lower()
        if not hmac.compare_digest(actual_sha, expected_sha256.strip().lower()):
            raise IntegrityVerificationError(
                f"SHA-256 doğrulaması başarısız (beklenen={expected_sha256.lower()}, gerçek={actual_sha})."
            )

        os.replace(part_path, target)
        return target
    except BaseException:
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError:
            pass
        raise
    finally:
        if own_session:
            try:
                http.close()
            except Exception:
                pass


def find_free_loopback_port() -> int:
    """Allocate an available ephemeral TCP port strictly bound to 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def generate_session_api_key() -> str:
    """Generate a high-entropy random per-session local API bearer token."""
    return f"kalkan-local-{secrets.token_urlsafe(24)}"


def build_server_command(
    binary_path: str | Path,
    model_path: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int,
    api_key: str,
    ctx_size: int = 4096,
    gpu_layers: int = 0,
    threads: int | None = None,
) -> list[str]:
    """Build a fixed, shell-free `llama-server` argv list enforcing loopback-only binding."""
    clean_host = str(host or "").strip()
    if clean_host != "127.0.0.1":
        raise ValueError(
            f"Güvenlik kuralı gereği llama-server yalnızca 127.0.0.1 adresine bağlanabilir (reddedilen: {clean_host!r})."
        )
    port_int = int(port)
    if not (1024 <= port_int <= 65535):
        raise ValueError(f"Geçersiz yerel port aralığı (1024-65535 olmalı): {port_int}")
    clean_key = str(api_key or "").strip()
    if len(clean_key) < 16 or any(c.isspace() for c in clean_key):
        raise ValueError("Geçerli bir oturum API anahtarı (en az 16 karakter, boşluksuz) zorunludur.")

    bin_str = str(Path(binary_path))
    mod_str = str(Path(model_path))
    for label, raw_p in (("İkili", bin_str), ("Model", mod_str)):
        if any(ch in raw_p for ch in ("\x00", "\r", "\n")):
            raise ValueError(f"{label} yolunda geçersiz kontrol karakteri tespit edildi.")
        if raw_p.lstrip().startswith("-"):
            raise ValueError(f"{label} yolu '-' ile başlayamaz (argüman enjeksiyonu koruması).")

    argv = [
        bin_str,
        "--model",
        mod_str,
        "--host",
        "127.0.0.1",
        "--port",
        str(port_int),
        "--api-key",
        clean_key,
        "--ctx-size",
        str(max(512, min(32768, int(ctx_size)))),
        "--n-gpu-layers",
        str(max(0, min(999, int(gpu_layers)))),
    ]
    if threads is not None:
        argv.extend(["--threads", str(max(1, min(128, int(threads))))])
    return argv


class _WindowsJobGuard:
    """Optional Windows Job Object with KILL_ON_JOB_CLOSE to prevent zombie child processes on crash."""

    def __init__(self) -> None:
        self._handle: int | None = None

    def attach(self, pid: int) -> bool:
        if sys.platform != "win32" or pid <= 0:
            return False
        try:
            kernel32 = ctypes.windll.kernel32
            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                return False

            class _IoCounters(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class _BasicLimitInfo(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", ctypes.c_uint32),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", ctypes.c_uint32),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", ctypes.c_uint32),
                    ("SchedulingClass", ctypes.c_uint32),
                ]

            class _ExtendedLimitInfo(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _BasicLimitInfo),
                    ("IoInfo", _IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
            JobObjectExtendedLimitInformation = 9
            info = _ExtendedLimitInfo()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

            ok = kernel32.SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                kernel32.CloseHandle(job)
                return False

            PROCESS_SET_QUOTA = 0x0100
            PROCESS_TERMINATE = 0x0001
            proc_handle = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
            if not proc_handle:
                kernel32.CloseHandle(job)
                return False
            try:
                assigned = kernel32.AssignProcessToJobObject(job, proc_handle)
            finally:
                kernel32.CloseHandle(proc_handle)

            if not assigned:
                kernel32.CloseHandle(job)
                return False
            self._handle = int(job)
            return True
        except Exception:
            return False

    def close(self) -> None:
        if self._handle is not None and sys.platform == "win32":
            try:
                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


@dataclass(frozen=True)
class LlamaServerStatus:
    """Snapshot of the managed `llama-server` process state."""

    running: bool
    healthy: bool
    host: str
    port: int
    base_url: str
    model_path: str
    pid: int | None


class LlamaServerManager:
    """Manages an isolated, loopback-only local `llama-server` child process and verified model files."""

    def __init__(
        self,
        *,
        models_dir: str | Path,
        binary_path: str | Path | None = None,
        catalog: tuple[ModelManifestEntry, ...] = DEFAULT_MODEL_CATALOG,
        popen_factory: Callable[..., Any] | None = None,
        http_session: requests.Session | None = None,
    ):
        self.models_dir = Path(models_dir)
        self.binary_path = Path(binary_path) if binary_path is not None else (self.models_dir / "bin" / "llama-server.exe")
        self.catalog = tuple(catalog)
        self._popen_factory = popen_factory or subprocess.Popen
        self._http_session = http_session
        self._lock = threading.RLock()
        self._proc: Any | None = None
        self._job_guard = _WindowsJobGuard()
        self._port: int = 0
        self._api_key: str = ""
        self._model_path: str = ""
        self._last_cmd: list[str] = []
        self._atexit_registered: bool = False

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        return self._port

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def base_url(self) -> str:
        if self._port > 0:
            return f"http://127.0.0.1:{self._port}/v1"
        return "http://127.0.0.1:8080/v1"

    @property
    def last_command(self) -> tuple[str, ...]:
        return tuple(self._last_cmd)

    @property
    def redacted_last_command(self) -> tuple[str, ...]:
        """Return last launch argv with `--api-key` value masked for safe logging/UI display."""
        out: list[str] = []
        mask_next = False
        for tok in self._last_cmd:
            if mask_next:
                out.append("***REDACTED***")
                mask_next = False
            else:
                out.append(tok)
                if tok == "--api-key":
                    mask_next = True
        return tuple(out)

    def list_catalog(self, *, tier: str | None = None) -> list[ModelManifestEntry]:
        if not tier:
            return list(self.catalog)
        t = tier.strip().lower()
        return [m for m in self.catalog if m.tier == t]

    def get_catalog_entry(self, model_id: str) -> ModelManifestEntry | None:
        mid = (model_id or "").strip().lower()
        for entry in self.catalog:
            if entry.model_id.lower() == mid:
                return entry
        return None

    def model_file_path(self, entry: ModelManifestEntry) -> Path:
        validate_manifest_entry(entry)
        return self.models_dir / entry.filename

    def is_model_downloaded(self, entry: ModelManifestEntry) -> bool:
        path = self.model_file_path(entry)
        return path.is_file() and path.stat().st_size > 0

    def download_model(
        self,
        entry: ModelManifestEntry,
        *,
        on_progress: Callable[[int, int], None] | None = None,
        cancel_event: threading.Event | None = None,
        session: requests.Session | None = None,
    ) -> Path:
        """Opt-in verified download of a catalog GGUF model with SHA-256 check and atomic placement."""
        validate_manifest_entry(entry)
        dest = self.model_file_path(entry)
        return download_verified_file(
            entry.download_url,
            dest,
            expected_sha256=entry.sha256,
            session=session or self._http_session,
            on_progress=on_progress,
            cancel_event=cancel_event,
        )

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def check_health(self, *, timeout: float = 2.0) -> bool:
        """Check local loopback `/health` endpoint without following redirects."""
        with self._lock:
            if self._proc is None or self._proc.poll() is not None or self._port <= 0:
                return False
            url = f"http://127.0.0.1:{self._port}/health"
            api_key = self._api_key
        http = self._http_session or requests
        try:
            resp = http.get(
                url,
                headers={"Authorization": f"Bearer {api_key}"},
                timeout=max(0.2, float(timeout)),
                allow_redirects=False,
            )
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def status(self) -> LlamaServerStatus:
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            pid = getattr(self._proc, "pid", None) if running else None
            port = self._port if running else 0
            base = self.base_url
            mpath = self._model_path if running else ""
        healthy = self.check_health(timeout=1.0) if running else False
        return LlamaServerStatus(
            running=running,
            healthy=healthy,
            host=self.host,
            port=port,
            base_url=base,
            model_path=mpath,
            pid=pid,
        )

    def start(
        self,
        model_path: str | Path,
        *,
        binary_path: str | Path | None = None,
        port: int | None = None,
        ctx_size: int = 4096,
        gpu_layers: int = 0,
        threads: int | None = None,
        wait_for_health_seconds: float = 0.0,
    ) -> LlamaServerStatus:
        """Start managed `llama-server` strictly on `127.0.0.1` with `shell=False` and random session key."""
        bin_path = Path(binary_path) if binary_path is not None else self.binary_path
        mod_path = Path(model_path)
        if not bin_path.is_file():
            raise FileNotFoundError(f"llama-server ikilisi bulunamadı: {bin_path}")
        if not mod_path.is_file():
            raise FileNotFoundError(f"Yerel GGUF model dosyası bulunamadı: {mod_path}")

        with self._lock:
            if self.is_running():
                self.stop()

            chosen_port = int(port) if port is not None else find_free_loopback_port()
            session_key = generate_session_api_key()
            cmd = build_server_command(
                bin_path,
                mod_path,
                host="127.0.0.1",
                port=chosen_port,
                api_key=session_key,
                ctx_size=ctx_size,
                gpu_layers=gpu_layers,
                threads=threads,
            )
            popen_kwargs: dict[str, Any] = {
                "shell": False,
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = _CREATE_NO_WINDOW

            proc = self._popen_factory(cmd, **popen_kwargs)
            self._proc = proc
            self._port = chosen_port
            self._api_key = session_key
            self._model_path = str(mod_path)
            self._last_cmd = list(cmd)

            pid = getattr(proc, "pid", None)
            if isinstance(pid, int) and pid > 0:
                self._job_guard.attach(pid)

            if not self._atexit_registered:
                atexit.register(self._atexit_cleanup)
                self._atexit_registered = True

        if wait_for_health_seconds > 0:
            deadline = time.monotonic() + float(wait_for_health_seconds)
            while time.monotonic() < deadline:
                if not self.is_running():
                    break
                if self.check_health(timeout=0.5):
                    break
                time.sleep(0.1)

        return self.status()

    def stop(self, *, timeout: float = 5.0) -> bool:
        """Terminate the managed `llama-server` process cleanly (terminate -> wait -> kill fallback)."""
        with self._lock:
            proc = self._proc
            secret_key = self._api_key
            self._proc = None
            self._port = 0
            self._api_key = ""
            self._model_path = ""
            job = self._job_guard
            self._job_guard = _WindowsJobGuard()

        stopped = False
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=max(0.2, float(timeout)))
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
                stopped = True
            except Exception as exc:
                _logger.warning("llama-server sonlandırma uyarısı: %s", redact_credentials(str(exc), secret_key))
            finally:
                for stream_name in ("stdout", "stderr"):
                    stream = getattr(proc, stream_name, None)
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass
        job.close()
        return stopped

    def _atexit_cleanup(self) -> None:
        try:
            self.stop(timeout=2.0)
        except Exception:
            pass


__all__ = [
    "ALLOWED_DOWNLOAD_HOSTS",
    "DEFAULT_MAX_DOWNLOAD_BYTES",
    "DEFAULT_MODEL_CATALOG",
    "DownloadCancelledError",
    "DownloadSecurityError",
    "IntegrityVerificationError",
    "LlamaServerManager",
    "LlamaServerStatus",
    "ModelManifestEntry",
    "build_server_command",
    "download_verified_file",
    "find_free_loopback_port",
    "generate_session_api_key",
    "validate_download_url",
    "validate_manifest_entry",
    "verify_file_sha256",
]
