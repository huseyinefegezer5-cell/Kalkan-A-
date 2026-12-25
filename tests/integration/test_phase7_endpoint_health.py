"""PHASE 7 integration tests: EndpointHealthAnalyzer + InventoryRepository + offline CVE matching + isolation."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from kalkan_ai.core.schemas import CveRecord, InventoryItem
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    IncidentRepository,
    InventoryRepository,
    IocRepository,
)
from kalkan_ai.endpoint import (
    CollectedSection,
    CollectionStatus,
    CommandResult,
    EndpointHealthAnalyzer,
    SystemInventoryCollector,
    WindowsSecurityCollector,
)
from kalkan_ai.services import AnalysisService


class _MockRegistryKey:
    def __init__(self, values: dict[str, object], subkeys: dict[str, "_MockRegistryKey"] | None = None):
        self.values = values
        self.subkeys = subkeys or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _MockRegistry:
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 0x20019

    def __init__(self, tree):
        self.tree = tree

    def OpenKey(self, hive, subkey, reserved=0, access=0):
        if isinstance(hive, _MockRegistryKey):
            if subkey not in hive.subkeys:
                raise FileNotFoundError(subkey)
            return hive.subkeys[subkey]
        if (hive, subkey) not in self.tree:
            raise FileNotFoundError(subkey)
        return self.tree[(hive, subkey)]

    def QueryInfoKey(self, key):
        return (len(key.subkeys), len(key.values), 0)

    def EnumKey(self, key, i):
        return list(key.subkeys.keys())[i]

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return (key.values[name], 1)


class Phase7EndpointHealthIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(Path(self._tmp.name) / "phase7_int.sqlite3")
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        self.cve_repo = CveRepository(self.db)
        self.inventory_repo = InventoryRepository(self.db)

        # Seed local SQLite CVE cache with 2 CVEs (1 with KEV + exact range, 1 without KEV)
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2026-4242",
                cvss_score=9.8,
                cvss_severity="CRITICAL",
                kev_listed=True,
                kev_due_date="2027-01-10",
                description="Critical RCE in ExampleApp",
                affected_cpes=[
                    {
                        "criteria": "cpe:2.3:a:acme:exampleapp:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "2.0.0",
                        "versionEndExcluding": "2.4.1",
                    }
                ],
                cached_at="2026-12-23T10:00:00+00:00",
            )
        )
        self.cve_repo.upsert(
            CveRecord(
                cve_id="CVE-2026-3000",
                cvss_score=7.5,
                cvss_severity="HIGH",
                kev_listed=False,
                description="DoS in SampleTool",
                affected_cpes=[
                    {
                        "criteria": "cpe:2.3:a:vendor:sampletool:*:*:*:*:*:*:*:*",
                    }
                ],
                cached_at="2026-12-23T10:00:00+00:00",
            )
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_full_endpoint_assessment_separates_exact_vs_estimated_cve_matches_and_persists_snapshot(self):
        fake_reg = _MockRegistry({
            ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"): _MockRegistryKey({
                "ProductName": "Windows 10 Pro",
                "DisplayVersion": "24H2",
                "CurrentBuild": "26100",
                "UBR": 1000,
                "EditionID": "Professional",
            }),
            ("HKLM", r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"): _MockRegistryKey({
                "ProcessorNameString": "Mock CPU x64",
            }),
            ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"): _MockRegistryKey(
                {},
                subkeys={
                    "VulnApp": _MockRegistryKey({"DisplayName": "ExampleApp", "DisplayVersion": "2.3.5", "Publisher": "Acme"}),
                    "PatchedApp": _MockRegistryKey({"DisplayName": "ExampleApp", "DisplayVersion": "2.5.0", "Publisher": "Acme"}),
                    "NoVerTool": _MockRegistryKey({"DisplayName": "SampleTool", "DisplayVersion": "", "Publisher": "Vendor"}),
                },
            ),
        })

        def mock_ps(cmd_id: str) -> CommandResult:
            payloads = {
                "net_adapters": json.dumps([{"Name": "Wi-Fi", "InterfaceDescription": "Intel Wi-Fi", "Status": "Up", "LinkSpeed": "866 Mbps"}]),
                "running_processes": json.dumps([{"Name": "explorer", "Id": 100, "WorkingSet64": 52428800}]),
                "defender_status": json.dumps({
                    "AntivirusEnabled": True,
                    "RealTimeProtectionEnabled": True,
                    "AMServiceEnabled": True,
                    "AntivirusSignatureAge": 1,
                    "NISEnabled": True,
                }),
                "firewall_profiles": json.dumps([
                    {"Name": "Domain", "Enabled": True, "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow"},
                    {"Name": "Private", "Enabled": True, "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow"},
                    {"Name": "Public", "Enabled": False, "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow"},
                ]),
                "windows_hotfixes": json.dumps([{"HotFixID": "KB5048667", "Description": "Security Update", "InstalledOn": "2026-12-10"}]),
            }
            return CommandResult(status=CollectionStatus.COLLECTED, stdout=payloads[cmd_id])

        inv_col = SystemInventoryCollector(
            platform_name="win32",
            winreg_module=fake_reg,
            ps_runner=mock_ps,
            inventory_repo=self.inventory_repo,
        )
        sec_col = WindowsSecurityCollector(
            platform_name="win32",
            winreg_module=fake_reg,
            ps_runner=mock_ps,
        )
        analyzer = EndpointHealthAnalyzer(
            inventory_collector=inv_col,
            security_collector=sec_col,
            cve_repo=self.cve_repo,
            inventory_repo=self.inventory_repo,
        )

        report = analyzer.assess(persist_inventory=True)
        # Snapshot persisted in isolated temp SQLite
        self.assertEqual(len(self.inventory_repo.get_latest_snapshot()), 3)

        # Exact version range match vs estimated product-only match cleanly separated
        self.assertEqual(len(report.cve_matching.exact_version_matches), 1)
        exact = report.cve_matching.exact_version_matches[0]
        self.assertEqual(exact.cve_id, "CVE-2026-4242")
        self.assertEqual(exact.installed_version, "2.3.5")
        self.assertEqual(exact.cvss_score, 9.8)
        self.assertTrue(exact.kev_listed)
        self.assertFalse(exact.definitive_local_proof)

        self.assertEqual(len(report.cve_matching.estimated_matches), 1)
        est = report.cve_matching.estimated_matches[0]
        self.assertEqual(est.cve_id, "CVE-2026-3000")
        self.assertEqual(est.match_confidence, "unverified_version")
        self.assertFalse(est.definitive_local_proof)

        # Disabled Public firewall profile reported honestly
        self.assertTrue(any("Public" in f for f in report.posture_findings_tr))

        # Masked export hides real computer hostname
        safe_dict = report.to_dict(mask_sensitive=True)
        if report.inventory.computer_name.data:
            self.assertNotEqual(safe_dict["inventory"]["computer_name"]["data"], report.inventory.computer_name.data)

    def test_missing_inventory_never_claims_safe_and_errors_do_not_impact_other_modules(self):
        inv_col = SystemInventoryCollector(
            platform_name="linux",
            ps_runner=lambda _c: CommandResult(status=CollectionStatus.NOT_SUPPORTED, message_tr="Desteklenmiyor"),
        )
        sec_col = WindowsSecurityCollector(platform_name="linux")
        analyzer = EndpointHealthAnalyzer(
            inventory_collector=inv_col,
            security_collector=sec_col,
            cve_repo=self.cve_repo,
        )
        report = analyzer.assess(persist_inventory=False)
        self.assertEqual(report.completeness_status, "insufficient_data")
        self.assertTrue(report.disclaimer_tr)
        self.assertIn("güvenli varsayılmamalıdır", report.cve_matching.warning_tr.lower())

        # Verify core AnalysisService (Phishing + IOC + Incident) works completely unaffected
        svc = AnalysisService(
            analysis_repo=AnalysisRepository(self.db),
            incident_repo=IncidentRepository(self.db),
            ioc_repo=IocRepository(self.db),
        )
        outcome = svc.analyze_message("HGS borcunuz var. Hemen ödeyin: https://hgs-borc.xyz/pay", use_llm=False)
        self.assertEqual(outcome.result["durum"], "TEHLIKELI")


if __name__ == "__main__":
    unittest.main()
