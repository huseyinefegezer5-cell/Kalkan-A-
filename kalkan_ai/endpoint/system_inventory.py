"""Strictly read-only Windows system & installed software inventory collector.

Security & privacy invariants:
- 100% read-only: NEVER writes to Windows Registry, NEVER stops/starts services, NEVER kills processes,
  NEVER scans file contents, NEVER executes user files, and NEVER sends inventory to external servers.
- Zero external dependencies: uses only Python stdlib (`winreg`, `ctypes`, `shutil`, `platform`, `subprocess`).
- Subprocess execution is restricted strictly to an immutable allowlist of fixed, read-only PowerShell
  commands (`shell=False`), with strict timeout and output byte caps. User input is NEVER interpolated.
- Every collected section reports an explicit `CollectionStatus` (`collected`, `permission_denied`,
  `not_supported`, `unavailable`, `error`) and never fabricates missing data.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.schemas import InventoryItem
from kalkan_ai.database.repositories.inventory_repo import InventoryRepository

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # Non-Windows platforms
    winreg = None  # type: ignore[assignment]

_logger = get_logger("kalkan_ai.endpoint.system_inventory")

MAX_COMMAND_OUTPUT_BYTES = 262_144  # 256 KB hard cap
DEFAULT_COMMAND_TIMEOUT = 8.0
MAX_COMMAND_TIMEOUT = 15.0
MAX_SOFTWARE_ITEMS = 1_000
MAX_PROCESSES = 150
MAX_ADAPTERS = 32

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_PS_UTF8_PREFIX = (
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
    "$OutputEncoding = [Console]::OutputEncoding; "
)


def _decode_ps_output(raw: bytes) -> str:
    """Decode PowerShell bytes strictly as UTF-8 first, falling back to Turkish Windows OEM/ANSI codepages."""
    if not raw:
        return ""
    for encoding in ("utf-8-sig", "utf-8", "cp857", "cp1254"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")

_ACCESS_DENIED_MARKERS = (
    "access is denied",
    "accessdenied",
    "unauthorizedaccess",
    "unauthorized operation",
    "permissionerror",
    "erişim engellendi",
    "erisim engellendi",
    "yetkisiz işlem",
    "yetkisiz islem",
    "0x80070005",
    "elevation required",
)

# Immutable allowlist of fixed, strictly read-only PowerShell commands.
# User input is NEVER accepted or concatenated into any command string.
ALLOWED_READONLY_PS_COMMANDS: dict[str, str] = {
    "net_adapters": (
        "Get-NetAdapter | Select-Object -First 32 Name,InterfaceDescription,Status,LinkSpeed "
        "| ConvertTo-Json -Compress"
    ),
    "running_processes": (
        "Get-Process | Select-Object -First 150 Name,Id,CPU,WorkingSet64 "
        "| ConvertTo-Json -Compress"
    ),
    "defender_status": (
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,"
        "AMServiceEnabled,AntivirusSignatureLastUpdated,AntivirusSignatureAge,NISEnabled "
        "| ConvertTo-Json -Compress"
    ),
    "firewall_profiles": (
        "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction "
        "| ConvertTo-Json -Compress"
    ),
    "windows_hotfixes": (
        "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 "
        "HotFixID,Description,InstalledOn | ConvertTo-Json -Compress"
    ),
    "active_tcp_connections": (
        "Get-NetTCPConnection -State Established,Listen | Select-Object -First 200 "
        "LocalAddress,LocalPort,RemoteAddress,RemotePort,"
        "@{Name='State';Expression={$_.State.ToString()}},OwningProcess "
        "| ConvertTo-Json -Compress"
    ),
    "process_paths": (
        "Get-CimInstance Win32_Process | Select-Object -First 250 "
        "ProcessId,Name,ExecutablePath,ParentProcessId "
        "| ConvertTo-Json -Compress"
    ),
    "process_command_lines": (
        "Get-CimInstance Win32_Process | Select-Object -First 250 "
        "ProcessId,Name,ExecutablePath,ParentProcessId,"
        "@{Name='CommandLine';Expression={if($_.CommandLine){$_.CommandLine.Substring(0,[Math]::Min($_.CommandLine.Length,512))}else{''}}} "
        "| ConvertTo-Json -Compress"
    ),
    "scheduled_tasks_readonly": (
        "Get-ScheduledTask | Select-Object -First 200 "
        "TaskName,TaskPath,@{Name='State';Expression={$_.State.ToString()}},"
        "@{Name='Execute';Expression={($_.Actions | ForEach-Object {$_.Execute}) -join '; '}},"
        "@{Name='Arguments';Expression={($_.Actions | ForEach-Object {$_.Arguments}) -join '; '}} "
        "| ConvertTo-Json -Compress"
    ),
    "eventlog_system_24h": (
        "Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-24); Id=7045,7040,104} "
        "-MaxEvents 100 | Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
        "Id,LevelDisplayName,ProviderName,"
        "@{Name='Message';Expression={if($_.Message){$_.Message.Substring(0,[Math]::Min($_.Message.Length,400))}else{''}}} "
        "| ConvertTo-Json -Compress"
    ),
    "eventlog_powershell_24h": (
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; StartTime=(Get-Date).AddHours(-24); Id=4104} "
        "-MaxEvents 100 | Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
        "Id,LevelDisplayName,ProviderName,"
        "@{Name='Message';Expression={if($_.Message){$_.Message.Substring(0,[Math]::Min($_.Message.Length,400))}else{''}}} "
        "| ConvertTo-Json -Compress"
    ),
    "eventlog_security_24h": (
        "Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddHours(-24); Id=4625,4720,1102} "
        "-MaxEvents 100 | Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
        "Id,LevelDisplayName,ProviderName,"
        "@{Name='Message';Expression={if($_.Message){$_.Message.Substring(0,[Math]::Min($_.Message.Length,400))}else{''}}} "
        "| ConvertTo-Json -Compress"
    ),
    "eventlog_sysmon_24h": (
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=(Get-Date).AddHours(-24); Id=1,3,22} "
        "-MaxEvents 100 | Select-Object @{Name='TimeCreated';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
        "Id,LevelDisplayName,ProviderName,"
        "@{Name='Message';Expression={if($_.Message){$_.Message.Substring(0,[Math]::Min($_.Message.Length,1200))}else{''}}} "
        "| ConvertTo-Json -Compress"
    ),
}


class CollectionStatus(str, Enum):
    """Explicit 5-state collection outcome (never guesses when data is missing)."""

    COLLECTED = "collected"
    PERMISSION_DENIED = "permission_denied"
    NOT_SUPPORTED = "not_supported"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


@dataclass(frozen=True)
class CollectedSection:
    """Single read-only telemetry section with explicit status and source attribution."""

    name: str
    status: CollectionStatus
    data: Any = None
    source: str = ""
    message_tr: str = ""
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "data": self.data,
            "source": self.source,
            "message_tr": self.message_tr,
            "truncated": self.truncated,
        }


@dataclass(frozen=True)
class CommandResult:
    """Bounded result of running an allowlisted read-only command."""

    status: CollectionStatus
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    message_tr: str = ""


def _is_access_denied_text(text: str) -> bool:
    lower = (text or "").lower()
    return any(marker in lower for marker in _ACCESS_DENIED_MARKERS)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_allowlisted_powershell(
    command_id: str,
    *,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
    max_output_bytes: int = MAX_COMMAND_OUTPUT_BYTES,
    platform_name: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess] | None = None,
) -> CommandResult:
    """Execute ONLY a fixed, predefined read-only PowerShell command with timeout and byte bounds."""
    if command_id not in ALLOWED_READONLY_PS_COMMANDS:
        raise ValueError(f"İzinsiz komut kimliği reddedildi: {command_id}")

    eff_platform = platform_name if platform_name is not None else sys.platform
    if eff_platform != "win32":
        return CommandResult(
            status=CollectionStatus.NOT_SUPPORTED,
            message_tr="Bu salt okunur denetim yalnızca Windows ortamında desteklenir.",
        )

    bounded_timeout = max(1.0, min(MAX_COMMAND_TIMEOUT, float(timeout)))
    bounded_bytes = max(1024, min(MAX_COMMAND_OUTPUT_BYTES, int(max_output_bytes)))
    script = _PS_UTF8_PREFIX + ALLOWED_READONLY_PS_COMMANDS[command_id]
    argv = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]
    exec_fn = runner or subprocess.run
    try:
        completed = exec_fn(
            argv,
            capture_output=True,
            timeout=bounded_timeout,
            shell=False,
            creationflags=_CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        _logger.warning("Salt okunur komut zaman aşımına uğradı: %s (%.1fs)", command_id, bounded_timeout)
        return CommandResult(
            status=CollectionStatus.ERROR,
            message_tr=f"Salt okunur komut {bounded_timeout:.0f} saniye içinde yanıt vermedi (zaman aşımı).",
        )
    except PermissionError:
        return CommandResult(
            status=CollectionStatus.PERMISSION_DENIED,
            message_tr="Yetki yetersizliği nedeniyle salt okunur komut çalıştırılamadı.",
        )
    except FileNotFoundError:
        return CommandResult(
            status=CollectionStatus.UNAVAILABLE,
            message_tr="Windows PowerShell bu sistemde bulunamadı.",
        )
    except OSError as exc:
        _logger.warning("Salt okunur komut işletim sistemi hatası (%s): %s", command_id, type(exc).__name__)
        return CommandResult(
            status=CollectionStatus.ERROR,
            message_tr=f"Komut çalıştırma hatası: {type(exc).__name__}",
        )

    raw_stdout = completed.stdout if isinstance(completed.stdout, (bytes, bytearray)) else str(completed.stdout or "").encode("utf-8", errors="replace")
    raw_stderr = completed.stderr if isinstance(completed.stderr, (bytes, bytearray)) else str(completed.stderr or "").encode("utf-8", errors="replace")

    truncated = len(raw_stdout) > bounded_bytes
    stdout_text = _decode_ps_output(bytes(raw_stdout[:bounded_bytes])).strip()
    stderr_text = _decode_ps_output(bytes(raw_stderr[:4096])).strip()

    if completed.returncode != 0:
        if _is_access_denied_text(stderr_text) or _is_access_denied_text(stdout_text):
            return CommandResult(
                status=CollectionStatus.PERMISSION_DENIED,
                stderr=stderr_text[:300],
                message_tr="Yetki nedeniyle bu güvenlik bilgisine erişilemedi.",
            )
        if not stdout_text:
            return CommandResult(
                status=CollectionStatus.UNAVAILABLE if "not recognized" in stderr_text.lower() else CollectionStatus.ERROR,
                stderr=stderr_text[:300],
                message_tr="Salt okunur sorgu başarısız oldu veya veri döndürmedi.",
            )

    if not stdout_text:
        return CommandResult(
            status=CollectionStatus.UNAVAILABLE,
            message_tr="Sistemden bu alan için veri dönmedi.",
        )
    return CommandResult(
        status=CollectionStatus.COLLECTED,
        stdout=stdout_text,
        stderr=stderr_text[:300],
        truncated=truncated,
    )


def _parse_ps_json_list(raw_json: str) -> list[dict[str, Any]]:
    """Parse PowerShell ConvertTo-Json output (single object or list) safely."""
    parsed = json.loads(raw_json)
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    raise ValueError("Beklenen JSON nesne veya liste biçimi değil.")


def mask_hostname(hostname: str) -> str:
    """Mask a computer hostname for privacy-conscious display or export."""
    clean = (hostname or "").strip()
    if not clean:
        return ""
    if len(clean) <= 3:
        return clean[0] + "***"
    return f"{clean[:2]}***{clean[-1]}"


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
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


@dataclass(frozen=True)
class SystemInventoryReport:
    """Structured read-only snapshot of Windows hardware, OS, runtime, and installed software."""

    snapshot_id: str
    captured_at: str
    platform: str
    os_info: CollectedSection
    computer_name: CollectedSection
    cpu_info: CollectedSection
    memory_info: CollectedSection
    disks: CollectedSection
    network_adapters: CollectedSection
    running_processes: CollectedSection
    installed_software: CollectedSection
    software_items: tuple[InventoryItem, ...] = ()

    def to_dict(self, *, mask_sensitive: bool = True) -> dict[str, Any]:
        comp = self.computer_name.to_dict()
        if mask_sensitive and isinstance(comp.get("data"), str) and comp["data"]:
            comp["data"] = mask_hostname(comp["data"])
        return {
            "snapshot_id": self.snapshot_id,
            "captured_at": self.captured_at,
            "platform": self.platform,
            "os_info": self.os_info.to_dict(),
            "computer_name": comp,
            "cpu_info": self.cpu_info.to_dict(),
            "memory_info": self.memory_info.to_dict(),
            "disks": self.disks.to_dict(),
            "network_adapters": self.network_adapters.to_dict(),
            "running_processes": self.running_processes.to_dict(),
            "installed_software": self.installed_software.to_dict(),
        }


class SystemInventoryCollector:
    """Collects strictly read-only system and software inventory without admin requirement."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        winreg_module: Any = None,
        ps_runner: Callable[[str], CommandResult] | None = None,
        inventory_repo: InventoryRepository | None = None,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
    ):
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self._winreg = winreg_module if winreg_module is not None else winreg
        self._ps_runner = ps_runner
        self.inventory_repo = inventory_repo
        self.command_timeout = command_timeout

    def _run_ps(self, command_id: str) -> CommandResult:
        if self._ps_runner is not None:
            return self._ps_runner(command_id)
        return run_allowlisted_powershell(
            command_id,
            timeout=self.command_timeout,
            platform_name=self.platform_name,
        )

    def _reg_query_str(self, key: Any, value_name: str) -> str:
        try:
            val, _ = self._winreg.QueryValueEx(key, value_name)
            return str(val).strip() if val is not None else ""
        except OSError:
            return ""

    def collect_os_info(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="os_info",
                status=CollectionStatus.NOT_SUPPORTED,
                source="platform",
                message_tr="Windows sürüm/build envanteri yalnızca Windows sistemlerde desteklenir.",
            )
        if self._winreg is None:
            return CollectedSection(
                name="os_info",
                status=CollectionStatus.UNAVAILABLE,
                source="winreg",
                message_tr="Windows kayıt defteri okuma modülü kullanılamıyor.",
            )
        try:
            with self._winreg.OpenKey(
                self._winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                0,
                self._winreg.KEY_READ,
            ) as key:
                product = self._reg_query_str(key, "ProductName")
                display_ver = self._reg_query_str(key, "DisplayVersion") or self._reg_query_str(key, "ReleaseId")
                build = self._reg_query_str(key, "CurrentBuild") or self._reg_query_str(key, "CurrentBuildNumber")
                ubr = self._reg_query_str(key, "UBR")
                edition = self._reg_query_str(key, "EditionID")
            try:
                build_num = int(build) if build else 0
            except ValueError:
                build_num = 0
            if build_num >= 22000 and product.startswith("Windows 10"):
                product = product.replace("Windows 10", "Windows 11", 1)
            full_build = f"{build}.{ubr}" if build and ubr else build
            return CollectedSection(
                name="os_info",
                status=CollectionStatus.COLLECTED,
                data={
                    "product_name": product or platform.platform(),
                    "display_version": display_ver,
                    "build": build,
                    "full_build": full_build,
                    "edition": edition,
                    "architecture": platform.machine(),
                },
                source="winreg_readonly",
            )
        except PermissionError:
            return CollectedSection(
                name="os_info",
                status=CollectionStatus.PERMISSION_DENIED,
                source="winreg_readonly",
                message_tr="Windows sürüm kayıt defteri anahtarına erişim reddedildi.",
            )
        except OSError as exc:
            return CollectedSection(
                name="os_info",
                status=CollectionStatus.ERROR,
                source="winreg_readonly",
                message_tr=f"Windows sürüm bilgisi okunamadı: {type(exc).__name__}",
            )

    def collect_computer_name(self) -> CollectedSection:
        name = (platform.node() or os.environ.get("COMPUTERNAME", "")).strip()
        if not name:
            return CollectedSection(
                name="computer_name",
                status=CollectionStatus.UNAVAILABLE,
                source="platform",
                message_tr="Bilgisayar adı mevcut değil.",
            )
        return CollectedSection(
            name="computer_name",
            status=CollectionStatus.COLLECTED,
            data=name,
            source="platform",
        )

    def collect_cpu_info(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="cpu_info",
                status=CollectionStatus.NOT_SUPPORTED,
                source="platform",
                message_tr="Windows işlemci envanteri yalnızca Windows sistemlerde desteklenir.",
            )
        model_name = ""
        if self._winreg is not None:
            try:
                with self._winreg.OpenKey(
                    self._winreg.HKEY_LOCAL_MACHINE,
                    r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                    0,
                    self._winreg.KEY_READ,
                ) as key:
                    model_name = self._reg_query_str(key, "ProcessorNameString")
            except PermissionError:
                return CollectedSection(
                    name="cpu_info",
                    status=CollectionStatus.PERMISSION_DENIED,
                    source="winreg_readonly",
                    message_tr="İşlemci kayıt defteri bilgisine erişim reddedildi.",
                )
            except OSError:
                model_name = ""
        logical_cores = os.cpu_count()
        if not model_name and not logical_cores:
            return CollectedSection(
                name="cpu_info",
                status=CollectionStatus.UNAVAILABLE,
                source="winreg_readonly",
                message_tr="İşlemci bilgisi alınamadı.",
            )
        return CollectedSection(
            name="cpu_info",
            status=CollectionStatus.COLLECTED,
            data={
                "model": model_name or platform.processor() or "Bilinmiyor",
                "logical_cores": logical_cores,
                "architecture": platform.machine(),
            },
            source="winreg_readonly",
        )

    def collect_memory_info(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="memory_info",
                status=CollectionStatus.NOT_SUPPORTED,
                source="win32_api",
                message_tr="RAM kapasitesi denetimi bu modülde yalnızca Windows sistemlerde desteklenir.",
            )
        try:
            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            ok = ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))  # type: ignore[attr-defined]
            if not ok or status.ullTotalPhys == 0:
                return CollectedSection(
                    name="memory_info",
                    status=CollectionStatus.UNAVAILABLE,
                    source="win32_api",
                    message_tr="Bellek kapasitesi bilgisi alınamadı.",
                )
            total_gb = round(status.ullTotalPhys / (1024 ** 3), 2)
            avail_gb = round(status.ullAvailPhys / (1024 ** 3), 2)
            return CollectedSection(
                name="memory_info",
                status=CollectionStatus.COLLECTED,
                data={
                    "total_gb": total_gb,
                    "available_gb": avail_gb,
                    "used_percent": int(status.dwMemoryLoad),
                },
                source="win32_api",
            )
        except (AttributeError, OSError) as exc:
            return CollectedSection(
                name="memory_info",
                status=CollectionStatus.ERROR,
                source="win32_api",
                message_tr=f"Bellek bilgisi okunamadı: {type(exc).__name__}",
            )

    def collect_disks(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="disks",
                status=CollectionStatus.NOT_SUPPORTED,
                source="shutil_disk_usage",
                message_tr="Windows disk envanteri yalnızca Windows sistemlerde desteklenir.",
            )
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()  # type: ignore[attr-defined]
            disks: list[dict[str, Any]] = []
            for idx in range(26):
                if not (bitmask & (1 << idx)):
                    continue
                drive = f"{chr(65 + idx)}:\\"
                # DRIVE_FIXED = 3 (skip floppy/CD/network drives to stay local and fast)
                drive_type = ctypes.windll.kernel32.GetDriveTypeW(drive)  # type: ignore[attr-defined]
                if drive_type != 3:
                    continue
                try:
                    usage = shutil.disk_usage(drive)
                except OSError:
                    continue
                total_gb = round(usage.total / (1024 ** 3), 2)
                free_gb = round(usage.free / (1024 ** 3), 2)
                used_pct = round(((usage.total - usage.free) / usage.total) * 100.0, 1) if usage.total else 0.0
                disks.append({
                    "drive": drive,
                    "total_gb": total_gb,
                    "free_gb": free_gb,
                    "used_percent": used_pct,
                })
            if not disks:
                return CollectedSection(
                    name="disks",
                    status=CollectionStatus.UNAVAILABLE,
                    source="shutil_disk_usage",
                    message_tr="Sabit disk bilgisi bulunamadı.",
                )
            return CollectedSection(
                name="disks",
                status=CollectionStatus.COLLECTED,
                data=disks,
                source="shutil_disk_usage",
            )
        except (AttributeError, OSError) as exc:
            return CollectedSection(
                name="disks",
                status=CollectionStatus.ERROR,
                source="shutil_disk_usage",
                message_tr=f"Disk bilgileri okunamadı: {type(exc).__name__}",
            )

    def collect_network_adapters(self) -> CollectedSection:
        res = self._run_ps("net_adapters")
        if res.status != CollectionStatus.COLLECTED:
            return CollectedSection(
                name="network_adapters",
                status=res.status,
                source="powershell_readonly",
                message_tr=res.message_tr,
                truncated=res.truncated,
            )
        try:
            raw_list = _parse_ps_json_list(res.stdout)
        except (ValueError, TypeError):
            return CollectedSection(
                name="network_adapters",
                status=CollectionStatus.ERROR,
                source="powershell_readonly",
                message_tr="Ağ adaptörü çıktısı ayrıştırılamadı.",
                truncated=res.truncated,
            )
        adapters = [
            {
                "name": str(item.get("Name") or "")[:100],
                "description": str(item.get("InterfaceDescription") or "")[:140],
                "status": str(item.get("Status") or "")[:40],
                "link_speed": str(item.get("LinkSpeed") or "")[:40],
            }
            for item in raw_list[:MAX_ADAPTERS]
        ]
        return CollectedSection(
            name="network_adapters",
            status=CollectionStatus.COLLECTED if adapters else CollectionStatus.UNAVAILABLE,
            data=adapters if adapters else None,
            source="powershell_readonly",
            message_tr="" if adapters else "Ağ adaptörü kaydı bulunamadı.",
            truncated=res.truncated or len(raw_list) > MAX_ADAPTERS,
        )

    def collect_running_processes(self) -> CollectedSection:
        res = self._run_ps("running_processes")
        if res.status != CollectionStatus.COLLECTED:
            return CollectedSection(
                name="running_processes",
                status=res.status,
                source="powershell_readonly",
                message_tr=res.message_tr,
                truncated=res.truncated,
            )
        try:
            raw_list = _parse_ps_json_list(res.stdout)
        except (ValueError, TypeError):
            return CollectedSection(
                name="running_processes",
                status=CollectionStatus.ERROR,
                source="powershell_readonly",
                message_tr="Çalışan süreç listesi ayrıştırılamadı.",
                truncated=res.truncated,
            )
        processes = []
        for item in raw_list[:MAX_PROCESSES]:
            ws = item.get("WorkingSet64")
            mem_mb = round(float(ws) / (1024 ** 2), 1) if isinstance(ws, (int, float)) else None
            processes.append({
                "name": str(item.get("Name") or "")[:100],
                "pid": int(item["Id"]) if isinstance(item.get("Id"), int) else None,
                "memory_mb": mem_mb,
            })
        return CollectedSection(
            name="running_processes",
            status=CollectionStatus.COLLECTED if processes else CollectionStatus.UNAVAILABLE,
            data=processes if processes else None,
            source="powershell_readonly",
            message_tr="" if processes else "Çalışan süreç listesi boş döndü.",
            truncated=res.truncated or len(raw_list) > MAX_PROCESSES,
        )

    def collect_installed_software(self, *, snapshot_id: str, captured_at: str) -> tuple[CollectedSection, tuple[InventoryItem, ...]]:
        """Read installed software strictly via winreg.KEY_READ across HKLM, WOW6432Node, and HKCU."""
        if self.platform_name != "win32":
            return (
                CollectedSection(
                    name="installed_software",
                    status=CollectionStatus.NOT_SUPPORTED,
                    source="winreg_readonly",
                    message_tr="Kurulu yazılım envanteri yalnızca Windows sistemlerde desteklenir.",
                ),
                (),
            )
        if self._winreg is None:
            return (
                CollectedSection(
                    name="installed_software",
                    status=CollectionStatus.UNAVAILABLE,
                    source="winreg_readonly",
                    message_tr="Windows kayıt defteri okuma modülü kullanılamıyor.",
                ),
                (),
            )

        roots = (
            (self._winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "registry_hklm"),
            (self._winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "registry_hklm_wow64"),
            (self._winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "registry_hkcu"),
        )

        items: list[InventoryItem] = []
        seen: set[tuple[str, str]] = set()
        permission_errors = 0
        opened_any = False
        truncated = False

        for hive, subkey_path, source_tag in roots:
            try:
                root_key = self._winreg.OpenKey(hive, subkey_path, 0, self._winreg.KEY_READ)
            except PermissionError:
                permission_errors += 1
                continue
            except OSError:
                continue

            opened_any = True
            with root_key:
                try:
                    subkey_count, _, _ = self._winreg.QueryInfoKey(root_key)
                except OSError:
                    continue
                for i in range(int(subkey_count)):
                    if len(items) >= MAX_SOFTWARE_ITEMS:
                        truncated = True
                        break
                    try:
                        sub_name = self._winreg.EnumKey(root_key, i)
                        with self._winreg.OpenKey(root_key, sub_name, 0, self._winreg.KEY_READ) as entry_key:
                            display_name = self._reg_query_str(entry_key, "DisplayName")
                            if not display_name:
                                continue
                            version = self._reg_query_str(entry_key, "DisplayVersion")
                            publisher = self._reg_query_str(entry_key, "Publisher")
                            dedup_key = (display_name.lower(), version.lower())
                            if dedup_key in seen:
                                continue
                            seen.add(dedup_key)
                            items.append(
                                InventoryItem(
                                    snapshot_id=snapshot_id,
                                    captured_at=captured_at,
                                    software_name=display_name[:160],
                                    version=version[:64],
                                    publisher=publisher[:120],
                                    source=source_tag,
                                )
                            )
                    except PermissionError:
                        permission_errors += 1
                        continue
                    except OSError:
                        continue

        if not opened_any and permission_errors > 0:
            return (
                CollectedSection(
                    name="installed_software",
                    status=CollectionStatus.PERMISSION_DENIED,
                    source="winreg_readonly",
                    message_tr="Kurulu yazılım kayıt defteri anahtarlarına erişim yetkisi yok.",
                ),
                (),
            )
        if not items:
            return (
                CollectedSection(
                    name="installed_software",
                    status=CollectionStatus.UNAVAILABLE,
                    source="winreg_readonly",
                    message_tr="Kayıt defterinde kurulu yazılım kaydı bulunamadı.",
                ),
                (),
            )

        items.sort(key=lambda x: x.software_name.lower())
        summary_data = {
            "count": len(items),
            "items": [
                {
                    "software_name": it.software_name,
                    "version": it.version,
                    "publisher": it.publisher,
                    "source": it.source,
                }
                for it in items
            ],
        }
        note = (
            f"{permission_errors} alt anahtar yetki nedeniyle atlandı."
            if permission_errors > 0
            else ""
        )
        return (
            CollectedSection(
                name="installed_software",
                status=CollectionStatus.COLLECTED,
                data=summary_data,
                source="winreg_readonly",
                message_tr=note,
                truncated=truncated,
            ),
            tuple(items),
        )

    def collect(self, *, persist_snapshot: bool = False) -> SystemInventoryReport:
        """Collect all read-only system and software inventory sections safely."""
        snapshot_id = f"INV-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
        captured_at = _now_iso()

        sw_section, sw_items = self.collect_installed_software(snapshot_id=snapshot_id, captured_at=captured_at)
        if persist_snapshot and self.inventory_repo is not None and sw_items:
            self.inventory_repo.save_snapshot(list(sw_items))

        return SystemInventoryReport(
            snapshot_id=snapshot_id,
            captured_at=captured_at,
            platform=self.platform_name,
            os_info=self.collect_os_info(),
            computer_name=self.collect_computer_name(),
            cpu_info=self.collect_cpu_info(),
            memory_info=self.collect_memory_info(),
            disks=self.collect_disks(),
            network_adapters=self.collect_network_adapters(),
            running_processes=self.collect_running_processes(),
            installed_software=sw_section,
            software_items=sw_items,
        )


__all__ = [
    "ALLOWED_READONLY_PS_COMMANDS",
    "DEFAULT_COMMAND_TIMEOUT",
    "MAX_COMMAND_OUTPUT_BYTES",
    "MAX_SOFTWARE_ITEMS",
    "CollectionStatus",
    "CollectedSection",
    "CommandResult",
    "SystemInventoryReport",
    "SystemInventoryCollector",
    "mask_hostname",
    "run_allowlisted_powershell",
]
