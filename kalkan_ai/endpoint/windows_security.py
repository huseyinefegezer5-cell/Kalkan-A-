"""Strictly read-only Windows Defender, Firewall, and Windows Update status collector.

Security invariants:
- 100% read-only: NEVER modifies Defender, Firewall profiles, Windows Update settings, or services.
- Never requires administrator privileges; reports `permission_denied` cleanly if access is restricted.
- Never guesses missing security states.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any, Callable

from kalkan_ai.endpoint.system_inventory import (
    CollectedSection,
    CollectionStatus,
    CommandResult,
    DEFAULT_COMMAND_TIMEOUT,
    run_allowlisted_powershell,
)

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None  # type: ignore[assignment]


@dataclass(frozen=True)
class WindowsSecurityReport:
    """Read-only snapshot of Windows Defender, Firewall, and Windows Update telemetry."""

    defender: CollectedSection
    firewall: CollectedSection
    windows_update: CollectedSection

    def to_dict(self) -> dict[str, Any]:
        return {
            "defender": self.defender.to_dict(),
            "firewall": self.firewall.to_dict(),
            "windows_update": self.windows_update.to_dict(),
        }


class WindowsSecurityCollector:
    """Inspects Windows Defender, Firewall, and Update status strictly read-only."""

    def __init__(
        self,
        *,
        platform_name: str | None = None,
        winreg_module: Any = None,
        ps_runner: Callable[[str], CommandResult] | None = None,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
    ):
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self._winreg = winreg_module if winreg_module is not None else winreg
        self._ps_runner = ps_runner
        self.command_timeout = command_timeout

    def _run_ps(self, command_id: str) -> CommandResult:
        if self._ps_runner is not None:
            return self._ps_runner(command_id)
        return run_allowlisted_powershell(
            command_id,
            timeout=self.command_timeout,
            platform_name=self.platform_name,
        )

    def collect_defender_status(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="defender",
                status=CollectionStatus.NOT_SUPPORTED,
                source="powershell_readonly",
                message_tr="Windows Defender denetimi yalnızca Windows sistemlerde desteklenir.",
            )
        res = self._run_ps("defender_status")
        if res.status != CollectionStatus.COLLECTED:
            return CollectedSection(
                name="defender",
                status=res.status,
                source="powershell_readonly",
                message_tr=res.message_tr,
                truncated=res.truncated,
            )
        try:
            parsed = json.loads(res.stdout)
            if not isinstance(parsed, dict):
                raise ValueError("Beklenen JSON nesnesi değil.")
        except (ValueError, TypeError):
            return CollectedSection(
                name="defender",
                status=CollectionStatus.ERROR,
                source="powershell_readonly",
                message_tr="Windows Defender durum çıktısı ayrıştırılamadı.",
            )

        sig_age = parsed.get("AntivirusSignatureAge")
        return CollectedSection(
            name="defender",
            status=CollectionStatus.COLLECTED,
            data={
                "antivirus_enabled": parsed.get("AntivirusEnabled"),
                "realtime_protection_enabled": parsed.get("RealTimeProtectionEnabled"),
                "am_service_enabled": parsed.get("AMServiceEnabled"),
                "nis_enabled": parsed.get("NISEnabled"),
                "signature_age_days": int(sig_age) if isinstance(sig_age, (int, float)) else None,
                "signature_last_updated": str(parsed.get("AntivirusSignatureLastUpdated") or "")[:64],
            },
            source="powershell_readonly",
        )

    def _collect_firewall_from_registry(self) -> CollectedSection | None:
        """Read-only registry fallback when PowerShell Get-NetFirewallProfile is restricted."""
        if self._winreg is None:
            return None
        profile_keys = (
            ("Domain", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
            ("Private", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
            ("Public", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
        )
        profiles: list[dict[str, Any]] = []
        denied = 0
        for name, subkey in profile_keys:
            try:
                with self._winreg.OpenKey(self._winreg.HKEY_LOCAL_MACHINE, subkey, 0, self._winreg.KEY_READ) as key:
                    val, _ = self._winreg.QueryValueEx(key, "EnableFirewall")
                    profiles.append({"name": name, "enabled": bool(int(val))})
            except PermissionError:
                denied += 1
            except (OSError, ValueError, TypeError):
                continue
        if profiles:
            return CollectedSection(
                name="firewall",
                status=CollectionStatus.COLLECTED,
                data={"profiles": profiles},
                source="winreg_readonly",
                message_tr="Kayıt defteri salt okunur geri dönüşünden okundu.",
            )
        if denied > 0:
            return CollectedSection(
                name="firewall",
                status=CollectionStatus.PERMISSION_DENIED,
                source="winreg_readonly",
                message_tr="Güvenlik duvarı kayıt defteri anahtarlarına erişim yetkisi yok.",
            )
        return None

    def collect_firewall_status(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="firewall",
                status=CollectionStatus.NOT_SUPPORTED,
                source="powershell_readonly",
                message_tr="Windows Güvenlik Duvarı denetimi yalnızca Windows sistemlerde desteklenir.",
            )
        res = self._run_ps("firewall_profiles")
        if res.status == CollectionStatus.COLLECTED:
            try:
                parsed = json.loads(res.stdout)
                raw_list = [parsed] if isinstance(parsed, dict) else parsed if isinstance(parsed, list) else None
                if raw_list is None:
                    raise ValueError("Beklenen profil listesi değil.")
                profiles = [
                    {
                        "name": str(item.get("Name") or "")[:40],
                        "enabled": bool(item.get("Enabled")) if item.get("Enabled") is not None else None,
                        "default_inbound": str(item.get("DefaultInboundAction") or "")[:40],
                        "default_outbound": str(item.get("DefaultOutboundAction") or "")[:40],
                    }
                    for item in raw_list
                    if isinstance(item, dict)
                ]
                if profiles:
                    return CollectedSection(
                        name="firewall",
                        status=CollectionStatus.COLLECTED,
                        data={"profiles": profiles},
                        source="powershell_readonly",
                    )
            except (ValueError, TypeError):
                return CollectedSection(
                    name="firewall",
                    status=CollectionStatus.ERROR,
                    source="powershell_readonly",
                    message_tr="Güvenlik duvarı çıktısı ayrıştırılamadı.",
                )

        reg_fallback = self._collect_firewall_from_registry()
        if reg_fallback is not None:
            return reg_fallback
        return CollectedSection(
            name="firewall",
            status=res.status,
            source="powershell_readonly",
            message_tr=res.message_tr,
        )

    def collect_windows_update_status(self) -> CollectedSection:
        if self.platform_name != "win32":
            return CollectedSection(
                name="windows_update",
                status=CollectionStatus.NOT_SUPPORTED,
                source="powershell_readonly",
                message_tr="Windows güncelleme durumu yalnızca Windows sistemlerde desteklenir.",
            )
        last_success = ""
        if self._winreg is not None:
            try:
                with self._winreg.OpenKey(
                    self._winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
                    0,
                    self._winreg.KEY_READ,
                ) as key:
                    val, _ = self._winreg.QueryValueEx(key, "LastSuccessTime")
                    last_success = str(val or "").strip()
            except OSError:
                last_success = ""

        res = self._run_ps("windows_hotfixes")
        hotfixes: list[dict[str, Any]] = []
        if res.status == CollectionStatus.COLLECTED:
            try:
                parsed = json.loads(res.stdout)
                raw_list = [parsed] if isinstance(parsed, dict) else parsed if isinstance(parsed, list) else []
                for item in raw_list[:10]:
                    if not isinstance(item, dict):
                        continue
                    hotfixes.append({
                        "hotfix_id": str(item.get("HotFixID") or "")[:40],
                        "description": str(item.get("Description") or "")[:80],
                        "installed_on": str(item.get("InstalledOn") or "")[:64],
                    })
            except (ValueError, TypeError):
                return CollectedSection(
                    name="windows_update",
                    status=CollectionStatus.ERROR,
                    source="powershell_readonly",
                    message_tr="Windows güncelleme (HotFix) çıktısı ayrıştırılamadı.",
                )

        if hotfixes or last_success:
            return CollectedSection(
                name="windows_update",
                status=CollectionStatus.COLLECTED,
                data={
                    "last_install_success_time": last_success,
                    "recent_hotfixes": hotfixes,
                    "hotfix_count_sampled": len(hotfixes),
                },
                source="powershell_readonly+winreg" if (hotfixes and last_success) else ("powershell_readonly" if hotfixes else "winreg_readonly"),
            )

        return CollectedSection(
            name="windows_update",
            status=res.status,
            source="powershell_readonly",
            message_tr=res.message_tr or "Windows güncelleme bilgisi mevcut değil.",
        )

    def collect(self) -> WindowsSecurityReport:
        """Collect all read-only Windows security status checks safely."""
        return WindowsSecurityReport(
            defender=self.collect_defender_status(),
            firewall=self.collect_firewall_status(),
            windows_update=self.collect_windows_update_status(),
        )


__all__ = ["WindowsSecurityReport", "WindowsSecurityCollector"]
