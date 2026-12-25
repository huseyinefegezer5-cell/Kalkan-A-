"""PHASE 7 unit tests: non-Windows behavior, permission denied, malformed output, timeout, byte caps, masking."""
from __future__ import annotations

import json
import subprocess
import unittest
from unittest.mock import Mock

from kalkan_ai.endpoint import (
    CollectionStatus,
    CommandResult,
    SystemInventoryCollector,
    WindowsSecurityCollector,
    mask_hostname,
    run_allowlisted_powershell,
)


class _FakeWinRegKey:
    def __init__(self, values: dict[str, object], subkeys: dict[str, "_FakeWinRegKey"] | None = None):
        self.values = values
        self.subkeys = subkeys or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _FakeWinRegModule:
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 0x20019

    def __init__(self, tree: dict[tuple[str, str], _FakeWinRegKey | Exception]):
        self.tree = tree
        self.opened_access_flags: list[int] = []

    def OpenKey(self, hive, subkey, reserved=0, access=0):
        self.opened_access_flags.append(access)
        if isinstance(hive, _FakeWinRegKey):
            child = hive.subkeys.get(subkey)
            if child is None:
                raise FileNotFoundError(subkey)
            return child
        entry = self.tree.get((hive, subkey))
        if entry is None:
            raise FileNotFoundError(subkey)
        if isinstance(entry, Exception):
            raise entry
        return entry

    def QueryInfoKey(self, key: _FakeWinRegKey):
        return (len(key.subkeys), len(key.values), 0)

    def EnumKey(self, key: _FakeWinRegKey, index: int):
        return list(key.subkeys.keys())[index]

    def QueryValueEx(self, key: _FakeWinRegKey, name: str):
        if name not in key.values:
            raise FileNotFoundError(name)
        return (key.values[name], 1)


class Phase7EndpointInventoryUnitTests(unittest.TestCase):
    def test_non_windows_platform_returns_not_supported_cleanly(self):
        inv = SystemInventoryCollector(platform_name="linux").collect(persist_snapshot=False)
        sec = WindowsSecurityCollector(platform_name="linux").collect()

        self.assertEqual(inv.os_info.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.cpu_info.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.memory_info.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.disks.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.network_adapters.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.running_processes.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(inv.installed_software.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(sec.defender.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(sec.firewall.status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(sec.windows_update.status, CollectionStatus.NOT_SUPPORTED)

    def test_permission_denied_in_registry_and_powershell_never_guesses(self):
        denied_reg = _FakeWinRegModule({
            ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"): PermissionError("denied"),
            ("HKLM", r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"): PermissionError("denied"),
            ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"): PermissionError("denied"),
            ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"): PermissionError("denied"),
            ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"): PermissionError("denied"),
            ("HKLM", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"): PermissionError("denied"),
        })

        def denied_runner(*_args, **_kwargs):
            return subprocess.CompletedProcess(
                args=[], returncode=1, stdout=b"", stderr=b"Get-MpComputerStatus : AccessDenied (0x80070005)"
            )

        ps_res = run_allowlisted_powershell("defender_status", platform_name="win32", runner=denied_runner)
        self.assertEqual(ps_res.status, CollectionStatus.PERMISSION_DENIED)

        inv_collector = SystemInventoryCollector(
            platform_name="win32",
            winreg_module=denied_reg,
            ps_runner=lambda cid: run_allowlisted_powershell(cid, platform_name="win32", runner=denied_runner),
        )
        self.assertEqual(inv_collector.collect_os_info().status, CollectionStatus.PERMISSION_DENIED)
        self.assertEqual(inv_collector.collect_cpu_info().status, CollectionStatus.PERMISSION_DENIED)
        sw_sec, sw_items = inv_collector.collect_installed_software(snapshot_id="s1", captured_at="2026-12-23T00:00:00Z")
        self.assertEqual(sw_sec.status, CollectionStatus.PERMISSION_DENIED)
        self.assertEqual(sw_items, ())

        sec_collector = WindowsSecurityCollector(
            platform_name="win32",
            winreg_module=denied_reg,
            ps_runner=lambda cid: run_allowlisted_powershell(cid, platform_name="win32", runner=denied_runner),
        )
        self.assertEqual(sec_collector.collect_defender_status().status, CollectionStatus.PERMISSION_DENIED)
        self.assertEqual(sec_collector.collect_firewall_status().status, CollectionStatus.PERMISSION_DENIED)

    def test_command_timeout_and_malformed_json_are_handled_safely(self):
        def timeout_runner(*_args, **_kwargs):
            raise subprocess.TimeoutExpired(cmd="powershell.exe", timeout=2.0)

        res = run_allowlisted_powershell("running_processes", timeout=2.0, platform_name="win32", runner=timeout_runner)
        self.assertEqual(res.status, CollectionStatus.ERROR)
        self.assertIn("zaman aşımı", res.message_tr.lower())

        bad_json_collector = SystemInventoryCollector(
            platform_name="win32",
            ps_runner=lambda _cid: CommandResult(status=CollectionStatus.COLLECTED, stdout="{broken json"),
        )
        self.assertEqual(bad_json_collector.collect_network_adapters().status, CollectionStatus.ERROR)
        self.assertEqual(bad_json_collector.collect_running_processes().status, CollectionStatus.ERROR)

        bad_sec = WindowsSecurityCollector(
            platform_name="win32",
            ps_runner=lambda _cid: CommandResult(status=CollectionStatus.COLLECTED, stdout="not-json"),
        )
        self.assertEqual(bad_sec.collect_defender_status().status, CollectionStatus.ERROR)

    def test_large_output_byte_cap_and_hostname_masking(self):
        huge_stdout = b"[" + (b'{"Name":"proc","Id":1,"WorkingSet64":1048576},' * 8000) + b"]"

        def huge_runner(*_args, **_kwargs):
            return subprocess.CompletedProcess(args=[], returncode=0, stdout=huge_stdout, stderr=b"")

        res = run_allowlisted_powershell(
            "running_processes",
            max_output_bytes=4096,
            platform_name="win32",
            runner=huge_runner,
        )
        self.assertTrue(res.truncated)
        self.assertLessEqual(len(res.stdout.encode("utf-8")), 4096)

        self.assertEqual(mask_hostname("CORP-LAPTOP-09"), "CO***9")
        self.assertEqual(mask_hostname("PC"), "P***")

    def test_windows_11_build_normalization_and_readonly_registry_software_collection(self):
        fake_reg = _FakeWinRegModule({
            ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"): _FakeWinRegKey({
                "ProductName": "Windows 10 Pro",
                "DisplayVersion": "24H2",
                "CurrentBuild": "26100",
                "UBR": 2605,
                "EditionID": "Professional",
            }),
            ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"): _FakeWinRegKey(
                {},
                subkeys={
                    "App1": _FakeWinRegKey({"DisplayName": "ExampleApp", "DisplayVersion": "2.3.5", "Publisher": "Acme"}),
                    "Empty": _FakeWinRegKey({"DisplayName": ""}),
                },
            ),
            ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"): _FakeWinRegKey(
                {},
                subkeys={
                    "App1Dup": _FakeWinRegKey({"DisplayName": "ExampleApp", "DisplayVersion": "2.3.5", "Publisher": "Acme"}),
                    "App2": _FakeWinRegKey({"DisplayName": "OpenSSL Toolkit", "DisplayVersion": "", "Publisher": "OpenSSL"}),
                },
            ),
        })
        collector = SystemInventoryCollector(platform_name="win32", winreg_module=fake_reg)
        os_sec = collector.collect_os_info()
        self.assertEqual(os_sec.status, CollectionStatus.COLLECTED)
        self.assertEqual(os_sec.data["product_name"], "Windows 11 Pro")
        self.assertEqual(os_sec.data["full_build"], "26100.2605")

        sw_sec, sw_items = collector.collect_installed_software(snapshot_id="INV-1", captured_at="2026-12-23T00:00:00Z")
        self.assertEqual(sw_sec.status, CollectionStatus.COLLECTED)
        self.assertEqual(len(sw_items), 2)  # Deduplicated App1 + App2
        # Verify strictly KEY_READ was used on every registry OpenKey call!
        self.assertTrue(all(flag == _FakeWinRegModule.KEY_READ for flag in fake_reg.opened_access_flags))


if __name__ == "__main__":
    unittest.main()
