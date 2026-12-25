"""PHASE 7 security tests: strict command allowlist, zero write/mutation AST audit, zero network upload, log privacy."""
from __future__ import annotations

import ast
import logging
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from kalkan_ai.endpoint import (
    ALLOWED_READONLY_PS_COMMANDS,
    CollectionStatus,
    CommandResult,
    EndpointHealthAnalyzer,
    SystemInventoryCollector,
    WindowsSecurityCollector,
    run_allowlisted_powershell,
)


class Phase7EndpointSecurityTests(unittest.TestCase):
    def test_unlisted_or_injected_powershell_commands_are_strictly_rejected(self):
        for forbidden_cmd in (
            "whoami",
            "net_adapters; Remove-Item C:\\",
            "Stop-Service WinDefend",
            "Set-MpPreference -DisableRealtimeMonitoring $true",
            "",
        ):
            with self.assertRaises(ValueError, msg=forbidden_cmd):
                run_allowlisted_powershell(forbidden_cmd, platform_name="win32")

        # Verify every allowlisted PowerShell command contains ONLY read-only verbs (zero mutating verbs)
        forbidden_ps_verbs = (
            "set-", "remove-", "stop-", "disable-", "restart-", "new-", "clear-",
            "invoke-expression", "iex ", "start-process", "add-", "enable-", "uninstall-",
            "reg add", "reg delete", "netsh ", "sc config", "sc stop", "taskkill",
        )
        for cmd_id, script in ALLOWED_READONLY_PS_COMMANDS.items():
            lower_script = script.lower()
            for verb in forbidden_ps_verbs:
                self.assertNotIn(verb, lower_script, f"Mutating verb {verb!r} found in {cmd_id}")

    def test_endpoint_package_ast_confirms_strict_readonly_and_zero_network_imports(self):
        root = Path(__file__).resolve().parents[2]
        forbidden_imports = {"requests", "urllib", "http", "socket", "webbrowser", "ftplib", "smtplib", "imaplib"}
        forbidden_reg_attrs = {"KEY_WRITE", "KEY_SET_VALUE", "KEY_ALL_ACCESS", "CreateKey", "CreateKeyEx", "SetValue", "SetValueEx", "DeleteKey", "DeleteValue"}

        for path in (root / "kalkan_ai" / "endpoint").glob("*.py"):
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_imports, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports, str(path))
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(node.attr, forbidden_reg_attrs, f"Forbidden write registry attr {node.attr} in {path}")
                elif isinstance(node, ast.keyword) and node.arg == "shell":
                    # shell=True is strictly forbidden
                    if isinstance(node.value, ast.Constant):
                        self.assertIs(node.value.value, False, f"shell=True forbidden in {path}")

    def test_endpoint_assessment_never_sends_inventory_to_network_and_never_logs_hostname(self):
        fake_hostname = "SECRET-CORP-HOST-9988"
        inv_col = SystemInventoryCollector(
            platform_name="linux",
            ps_runner=lambda _c: CommandResult(status=CollectionStatus.NOT_SUPPORTED),
        )
        sec_col = WindowsSecurityCollector(platform_name="linux")
        analyzer = EndpointHealthAnalyzer(inventory_collector=inv_col, security_collector=sec_col)

        root_logger = logging.getLogger("kalkan_ai.endpoint")
        records: list[str] = []

        class _CaptureHandler(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))

        handler = _CaptureHandler()
        root_logger.addHandler(handler)
        try:
            with patch("platform.node", return_value=fake_hostname), \
                 patch.object(socket, "getaddrinfo", side_effect=AssertionError("Network forbidden")), \
                 patch.object(socket, "create_connection", side_effect=AssertionError("Socket forbidden")), \
                 patch("requests.Session.get", side_effect=AssertionError("HTTP GET forbidden")), \
                 patch("requests.Session.post", side_effect=AssertionError("HTTP POST forbidden")):
                report = analyzer.assess(persist_inventory=False)
        finally:
            root_logger.removeHandler(handler)

        self.assertEqual(report.inventory.computer_name.data, fake_hostname)
        self.assertNotIn(fake_hostname, "\n".join(records))
        self.assertNotIn(fake_hostname, str(report.to_dict(mask_sensitive=True)))


if __name__ == "__main__":
    unittest.main()
