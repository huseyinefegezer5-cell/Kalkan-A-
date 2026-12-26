"""Read-only local hardware telemetry probe (RAM, available memory, GPU/VRAM, CPU cores).

Security invariants:
- Strictly read-only OS/hardware queries; zero system modification.
- All subprocess calls use `shell=False`, fixed argument lists, and tight timeouts.
- Always degrades gracefully if GPU utilities are absent or restricted.
"""
from __future__ import annotations

import ctypes
import logging
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass

from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


@dataclass(frozen=True)
class RawHardwareSnapshot:
    """Raw read-only hardware metrics collected from the local host."""

    total_ram_gb: float
    available_ram_gb: float
    gpu_name: str = ""
    gpu_vram_gb: float = 0.0
    gpu_vendor: str = "cpu"  # "nvidia" | "amd" | "intel" | "other" | "cpu"
    cpu_cores: int = 1
    platform_name: str = ""
    probe_notes: tuple[str, ...] = ()


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _probe_ram_gb() -> tuple[float, float]:
    """Read total and available physical RAM in GiB without external dependencies."""
    if sys.platform == "win32":
        try:
            stat = _MemoryStatusEx()
            stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                gib = float(1024 ** 3)
                return round(stat.ullTotalPhys / gib, 2), round(stat.ullAvailPhys / gib, 2)
        except Exception as exc:
            logger.debug("Windows RAM probe failed: %s", sanitize_exception_for_log(exc))
    # POSIX / fallback via /proc/meminfo
    try:
        if os.path.isfile("/proc/meminfo"):
            total_kb = 0
            avail_kb = 0
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
            if total_kb > 0:
                return round(total_kb / (1024 ** 2), 2), round(avail_kb / (1024 ** 2), 2)
    except Exception as exc:
        logger.debug("POSIX RAM probe failed: %s", sanitize_exception_for_log(exc))
    return 0.0, 0.0


def _detect_vendor(gpu_name: str) -> str:
    low = (gpu_name or "").lower()
    if "nvidia" in low or "geforce" in low or "rtx" in low or "gtx" in low or "quadro" in low or "tesla" in low:
        return "nvidia"
    if "amd" in low or "radeon" in low:
        return "amd"
    if "intel" in low or "arc" in low or "uhd" in low or "iris" in low:
        return "intel"
    return "other" if low else "cpu"


def _probe_nvidia_smi() -> tuple[str, float] | None:
    """Query dedicated NVIDIA GPU name and VRAM (GiB) via read-only `nvidia-smi` (`shell=False`)."""
    nvidia_smi = shutil.which("nvidia-smi")
    if not nvidia_smi:
        return None
    try:
        proc = subprocess.run(
            [nvidia_smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=3,
            shell=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        best_name = ""
        best_vram_gb = 0.0
        for line in proc.stdout.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2:
                continue
            try:
                mib = float(parts[1])
            except ValueError:
                continue
            vram_gb = round(mib / 1024.0, 2)
            if vram_gb > best_vram_gb:
                best_vram_gb = vram_gb
                best_name = parts[0]
        if best_name:
            return best_name, best_vram_gb
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _probe_windows_cim_gpu() -> tuple[str, float] | None:
    """Fallback read-only GPU query via PowerShell `Get-CimInstance Win32_VideoController` (`shell=False`)."""
    if sys.platform != "win32":
        return None
    pwsh_bin = shutil.which("powershell")
    if not pwsh_bin:
        return None
    try:
        proc = subprocess.run(
            [
                pwsh_bin,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance Win32_VideoController | ForEach-Object { \"$($_.Name)|$($_.AdapterRAM)\" }",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        best_name = ""
        best_vram_gb = 0.0
        for line in proc.stdout.strip().splitlines():
            if "|" not in line:
                continue
            name, raw_ram = line.split("|", 1)
            name = name.strip()
            try:
                ram_bytes = int(raw_ram.strip() or 0)
            except ValueError:
                ram_bytes = 0
            vram_gb = round(ram_bytes / float(1024 ** 3), 2) if ram_bytes > 0 else 0.0
            if vram_gb > best_vram_gb or (not best_name and name):
                best_vram_gb = vram_gb
                best_name = name
        if best_name:
            return best_name, best_vram_gb
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def probe_local_hardware() -> RawHardwareSnapshot:
    """Collect a read-only snapshot of local RAM, CPU cores, and GPU/VRAM."""
    total_ram, avail_ram = _probe_ram_gb()
    notes: list[str] = []
    gpu_name = ""
    gpu_vram = 0.0

    nv = _probe_nvidia_smi()
    if nv is not None:
        gpu_name, gpu_vram = nv
        notes.append("gpu_source=nvidia-smi")
    else:
        cim = _probe_windows_cim_gpu()
        if cim is not None:
            gpu_name, gpu_vram = cim
            notes.append("gpu_source=win32_videocontroller")
        else:
            notes.append("gpu_source=none")

    return RawHardwareSnapshot(
        total_ram_gb=total_ram,
        available_ram_gb=avail_ram,
        gpu_name=gpu_name,
        gpu_vram_gb=gpu_vram,
        gpu_vendor=_detect_vendor(gpu_name),
        cpu_cores=max(1, int(os.cpu_count() or 1)),
        platform_name=platform.platform(),
        probe_notes=tuple(notes),
    )


__all__ = ["RawHardwareSnapshot", "probe_local_hardware"]
