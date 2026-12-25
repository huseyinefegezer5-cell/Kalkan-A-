"""Read-only endpoint security health assessment and offline CVE inventory matcher integration.

Security & analytical invariants:
- Strictly read-only: zero patching, zero service restarts, zero OS modification, zero external uploads.
- Never fabricates security conclusions from missing/permission-denied telemetry.
- Separates exact CPE version-range matches (`exact_version_matches`) from unverified/estimated
  product-only matches (`estimated_matches`).
- Keeps CVSS and CISA KEV strictly separate and never treats KEV presence as standalone proof
  that the local endpoint is vulnerable.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from kalkan_ai.core.schemas import CveRecord, InventoryItem
from kalkan_ai.database.repositories.cve_repo import CveRepository
from kalkan_ai.database.repositories.inventory_repo import InventoryRepository
from kalkan_ai.endpoint.system_inventory import (
    CollectionStatus,
    SystemInventoryCollector,
    SystemInventoryReport,
)
from kalkan_ai.endpoint.windows_security import WindowsSecurityCollector, WindowsSecurityReport
from kalkan_ai.intelligence.inventory_matcher import InventoryCveMatch, InventoryMatcher

ENDPOINT_CVE_DATA_SOURCE = "Yerel SQLite CVE Önbelleği (NVD/KEV) + Salt Okunur Windows Registry"
MISSING_DATA_DISCLAIMER_TR = (
    "Bazı sistem veya güvenlik alanları yetki/erişim nedeniyle toplanamadığı için kesin genel "
    "güvenlik hükmü verilmemiştir; eksik alanları yönetici denetim araçlarıyla doğrulayın."
)


@dataclass(frozen=True)
class EndpointCveMatchReport:
    """Structured separation of exact-version vs estimated CVE matches against local inventory."""

    data_source: str
    cached_cve_count: int
    inventory_software_count: int
    exact_version_matches: tuple[InventoryCveMatch, ...]
    estimated_matches: tuple[InventoryCveMatch, ...]
    warning_tr: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "data_source": self.data_source,
            "cached_cve_count": self.cached_cve_count,
            "inventory_software_count": self.inventory_software_count,
            "exact_version_match_count": len(self.exact_version_matches),
            "estimated_match_count": len(self.estimated_matches),
            "exact_version_matches": [m.to_dict() for m in self.exact_version_matches],
            "estimated_matches": [m.to_dict() for m in self.estimated_matches],
            "warning_tr": self.warning_tr,
        }


@dataclass(frozen=True)
class EndpointHealthReport:
    """Combined read-only endpoint inventory, Windows security posture, and offline CVE match report."""

    generated_at: str
    completeness_status: str  # complete | partial | insufficient_data
    posture_findings_tr: tuple[str, ...]
    missing_sections: tuple[str, ...]
    inventory: SystemInventoryReport
    windows_security: WindowsSecurityReport
    cve_matching: EndpointCveMatchReport
    disclaimer_tr: str = ""

    def to_dict(self, *, mask_sensitive: bool = True) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "completeness_status": self.completeness_status,
            "posture_findings_tr": list(self.posture_findings_tr),
            "missing_sections": list(self.missing_sections),
            "inventory": self.inventory.to_dict(mask_sensitive=mask_sensitive),
            "windows_security": self.windows_security.to_dict(),
            "cve_matching": self.cve_matching.to_dict(),
            "disclaimer_tr": self.disclaimer_tr,
        }


class EndpointHealthAnalyzer:
    """Coordinates read-only system inventory, Windows security checks, and offline CVE matching."""

    def __init__(
        self,
        *,
        inventory_collector: SystemInventoryCollector | None = None,
        security_collector: WindowsSecurityCollector | None = None,
        cve_repo: CveRepository | None = None,
        inventory_repo: InventoryRepository | None = None,
        matcher: InventoryMatcher | None = None,
    ):
        self.inventory_collector = inventory_collector or SystemInventoryCollector(inventory_repo=inventory_repo)
        self.security_collector = security_collector or WindowsSecurityCollector()
        self.cve_repo = cve_repo
        self.inventory_repo = inventory_repo
        self.matcher = matcher or InventoryMatcher()

    def match_software_with_cached_cves(
        self,
        software_items: list[InventoryItem] | tuple[InventoryItem, ...],
        *,
        cached_cves: list[CveRecord] | None = None,
    ) -> EndpointCveMatchReport:
        """Match collected software inventory against cached SQLite CVE records completely offline."""
        items_list = list(software_items)
        if cached_cves is not None:
            cve_list = list(cached_cves)
        elif self.cve_repo is not None:
            cve_list = self.cve_repo.search_cached_filtered(limit=500)
        else:
            cve_list = []

        if not items_list:
            return EndpointCveMatchReport(
                data_source=ENDPOINT_CVE_DATA_SOURCE,
                cached_cve_count=len(cve_list),
                inventory_software_count=0,
                exact_version_matches=(),
                estimated_matches=(),
                warning_tr="Kurulu yazılım envanteri toplanamadığı için CVE eşleştirmesi yapılmadı; sistem güvenli varsayılmamalıdır.",
            )
        if not cve_list:
            return EndpointCveMatchReport(
                data_source=ENDPOINT_CVE_DATA_SOURCE,
                cached_cve_count=0,
                inventory_software_count=len(items_list),
                exact_version_matches=(),
                estimated_matches=(),
                warning_tr="Yerel CVE önbelleği boş; eşleştirme için önce NVD/CISA senkronizasyonu yapılmalıdır.",
            )

        all_matches = self.matcher.match(items_list, cve_list)
        exact = tuple(m for m in all_matches if m.match_confidence == "exact_version_range")
        estimated = tuple(m for m in all_matches if m.match_confidence != "exact_version_range")

        warning = ""
        if estimated and not exact:
            warning = (
                f"{len(estimated)} adet tahmini (sürüm aralığı doğrulanamayan) ürün eşleşmesi bulundu; "
                "kesin etkilenme sonucu değildir."
            )
        elif estimated:
            warning = (
                f"{len(exact)} kesin sürüm aralığı eşleşmesine ek olarak {len(estimated)} adet tahmini "
                "(sürüm doğrulanamayan) eşleşme listelendi."
            )
        return EndpointCveMatchReport(
            data_source=ENDPOINT_CVE_DATA_SOURCE,
            cached_cve_count=len(cve_list),
            inventory_software_count=len(items_list),
            exact_version_matches=exact,
            estimated_matches=estimated,
            warning_tr=warning,
        )

    def assess(
        self,
        *,
        persist_inventory: bool = False,
        cached_cves: list[CveRecord] | None = None,
    ) -> EndpointHealthReport:
        """Run full read-only endpoint assessment without mutating OS settings or guessing missing fields."""
        inv_report = self.inventory_collector.collect(persist_snapshot=persist_inventory)
        sec_report = self.security_collector.collect()
        cve_match_report = self.match_software_with_cached_cves(
            inv_report.software_items,
            cached_cves=cached_cves,
        )

        sections = (
            inv_report.os_info,
            inv_report.computer_name,
            inv_report.cpu_info,
            inv_report.memory_info,
            inv_report.disks,
            inv_report.network_adapters,
            inv_report.running_processes,
            inv_report.installed_software,
            sec_report.defender,
            sec_report.firewall,
            sec_report.windows_update,
        )
        missing = tuple(s.name for s in sections if s.status != CollectionStatus.COLLECTED)

        findings: list[str] = []
        # Defender posture (strictly when collected)
        if sec_report.defender.status == CollectionStatus.COLLECTED and isinstance(sec_report.defender.data, dict):
            d = sec_report.defender.data
            if d.get("realtime_protection_enabled") is False:
                findings.append("Windows Defender gerçek zamanlı koruma kapalı görünüyor (salt okunur tespit).")
            elif d.get("realtime_protection_enabled") is True:
                findings.append("Windows Defender gerçek zamanlı koruma aktif.")
            sig_age = d.get("signature_age_days")
            if isinstance(sig_age, int) and sig_age > 7:
                findings.append(f"Defender imza veritabanı yaşı {sig_age} gün; güncelleme kontrolü önerilir.")

        # Firewall posture (strictly when collected)
        if sec_report.firewall.status == CollectionStatus.COLLECTED and isinstance(sec_report.firewall.data, dict):
            profiles = sec_report.firewall.data.get("profiles") or []
            disabled = [str(p.get("name", "")) for p in profiles if p.get("enabled") is False]
            if disabled:
                findings.append(f"Kapalı Windows Güvenlik Duvarı profili tespit edildi: {', '.join(disabled)}.")
            elif profiles:
                findings.append("Okunan Windows Güvenlik Duvarı profilleri aktif.")

        # Disk headroom note
        if inv_report.disks.status == CollectionStatus.COLLECTED and isinstance(inv_report.disks.data, list):
            for disk in inv_report.disks.data:
                if isinstance(disk, dict) and float(disk.get("used_percent", 0)) >= 90.0:
                    findings.append(f"Disk doluluk uyarısı: {disk.get('drive')} %{disk.get('used_percent')} dolu.")

        # CVE matching summary
        if cve_match_report.exact_version_matches:
            kev_hits = sum(1 for m in cve_match_report.exact_version_matches if m.kev_listed)
            findings.append(
                f"Yerel önbellekte {len(cve_match_report.exact_version_matches)} kesin sürüm aralığı CVE eşleşmesi "
                f"bulundu ({kev_hits} adet KEV listeli — yama durumunu bağımsız doğrulayın)."
            )

        collected_security_count = sum(
            1
            for s in (sec_report.defender, sec_report.firewall, sec_report.windows_update)
            if s.status == CollectionStatus.COLLECTED
        )
        if not missing:
            completeness = "complete"
            disclaimer = ""
        elif collected_security_count == 0 and inv_report.installed_software.status != CollectionStatus.COLLECTED:
            completeness = "insufficient_data"
            disclaimer = MISSING_DATA_DISCLAIMER_TR
        else:
            completeness = "partial"
            disclaimer = MISSING_DATA_DISCLAIMER_TR

        return EndpointHealthReport(
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            completeness_status=completeness,
            posture_findings_tr=tuple(findings),
            missing_sections=missing,
            inventory=inv_report,
            windows_security=sec_report,
            cve_matching=cve_match_report,
            disclaimer_tr=disclaimer,
        )


__all__ = [
    "ENDPOINT_CVE_DATA_SOURCE",
    "MISSING_DATA_DISCLAIMER_TR",
    "EndpointCveMatchReport",
    "EndpointHealthReport",
    "EndpointHealthAnalyzer",
]
