"""Offscreen unit tests for FAZ 3 / PAKET 3E: Read-Only Live Connection & Process Hunter."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QAbstractItemView, QApplication

from kalkan_ai.core.config import AppConfig
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.resources import resource_path
from kalkan_ai.core.schemas import IocType
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import IocRepository, ThreatIntelRepository
from kalkan_ai.endpoint.network_process_hunter import (
    NetworkHuntReport,
    NetworkProcessHunter,
    is_external_public_ip,
    normalize_tcp_state,
    parse_ps_json_items,
    strip_ipv6_zone,
)
from kalkan_ai.endpoint.system_inventory import (
    ALLOWED_READONLY_PS_COMMANDS,
    CollectionStatus,
    CommandResult,
    run_allowlisted_powershell,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow
from kalkan_ai.ui.desktop.pages.endpoint_page import EndpointPage
from kalkan_ai.ui.desktop.theme.tokens import DARK_TOKENS, LIGHT_TOKENS
from tests.qt_cleanup import cleanup_qt_widgets


class TestPkg3eNetworkHunter(unittest.TestCase):
    """Zero-PowerShell, zero-network deterministic offscreen tests for PAKET 3E."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="kalkan_pkg3e_")
        self.tmp_dir = Path(self._tmp.name)
        self.win: KalkanWindow | None = None

    def tearDown(self) -> None:
        if self.win is not None:
            cleanup_qt_widgets(self.win)
            self.win = None
        else:
            cleanup_qt_widgets()
        self._tmp.cleanup()

    def _wait_for(self, predicate, *, timeout_s: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            time.sleep(0.02)
        self.app.processEvents()
        return bool(predicate())

    # 1. Allowlist & Salt Okunur Güvenlik Doğrulaması
    def test_allowlist_commands_are_strictly_readonly_and_use_shell_false(self) -> None:
        for cmd_id in ("active_tcp_connections", "process_paths"):
            self.assertIn(cmd_id, ALLOWED_READONLY_PS_COMMANDS)
            cmd_text = ALLOWED_READONLY_PS_COMMANDS[cmd_id]
            low = cmd_text.lower()
            for forbidden in ("stop-process", "remove-", "set-", "new-netfirewallrule", "taskkill", "kill "):
                self.assertNotIn(forbidden, low)

        with self.assertRaises(ValueError):
            run_allowlisted_powershell("unlisted_command", platform_name="win32")

        runner_spy = MagicMock(
            return_value=subprocess.CompletedProcess(
                args=["powershell.exe"], returncode=0, stdout=b"[]", stderr=b""
            )
        )
        res = run_allowlisted_powershell("active_tcp_connections", platform_name="win32", runner=runner_spy)
        self.assertEqual(res.status, CollectionStatus.COLLECTED)
        runner_spy.assert_called_once()
        self.assertIs(runner_spy.call_args.kwargs.get("shell"), False)

    # 2. ConvertTo-Json, State Enum & IPv6 Zone Normalizasyonu
    def test_ps_json_normalization_state_enums_and_ipv6_zone_stripping(self) -> None:
        # Empty / null / single dict / array / corrupt JSON
        self.assertEqual(parse_ps_json_items(""), ([], True))
        self.assertEqual(parse_ps_json_items("null"), ([], True))
        self.assertEqual(parse_ps_json_items('{"OwningProcess": 42}'), ([{"OwningProcess": 42}], True))
        self.assertEqual(parse_ps_json_items('[{"a":1},{"a":2}]'), ([{"a": 1}, {"a": 2}], True))
        self.assertEqual(parse_ps_json_items("{not valid json"), ([], False))

        # Integer and string TCP states
        self.assertEqual(normalize_tcp_state(5), "Established")
        self.assertEqual(normalize_tcp_state(2), "Listen")
        self.assertEqual(normalize_tcp_state("5"), "Established")
        self.assertEqual(normalize_tcp_state("Established"), "Established")
        self.assertEqual(normalize_tcp_state("Listen"), "Listen")

        # IPv6 zone stripping & classification
        self.assertEqual(strip_ipv6_zone("fe80::1%12"), "fe80::1")
        self.assertEqual(is_external_public_ip("fe80::1%12"), (False, "fe80::1"))

        # Corrupt JSON from PowerShell degrades cleanly to CollectionStatus.ERROR without raising
        hunter = NetworkProcessHunter(
            platform_name="win32",
            ps_runner=lambda cmd: CommandResult(status=CollectionStatus.COLLECTED, stdout="{broken"),
        )
        rep = hunter.hunt()
        self.assertEqual(rep.connections_status, CollectionStatus.ERROR)
        self.assertEqual(rep.processes_status, CollectionStatus.ERROR)
        self.assertEqual(rep.rows, ())

    # 3. Süreç Eşleme, Standart Kullanıcı Yetkisi & Non-Windows
    def test_process_join_restricted_paths_permission_denied_and_non_windows(self) -> None:
        # Non-Windows platform -> NOT_SUPPORTED
        non_win = NetworkProcessHunter(platform_name="linux").hunt()
        self.assertEqual(non_win.connections_status, CollectionStatus.NOT_SUPPORTED)
        self.assertEqual(non_win.processes_status, CollectionStatus.NOT_SUPPORTED)

        # Single-object ConvertTo-Json + missing ExecutablePath -> path_restricted=True (never fabricated)
        single_conn = json.dumps({
            "LocalAddress": "192.168.1.50",
            "LocalPort": 51234,
            "RemoteAddress": "93.184.216.34",
            "RemotePort": 443,
            "State": 5,
            "OwningProcess": 888,
        })
        single_proc = json.dumps({
            "ProcessId": 888,
            "Name": "svchost.exe",
            "ExecutablePath": None,
            "ParentProcessId": 4,
        })

        def fake_ps(cmd_id: str) -> CommandResult:
            if cmd_id == "active_tcp_connections":
                return CommandResult(status=CollectionStatus.COLLECTED, stdout=single_conn)
            return CommandResult(status=CollectionStatus.COLLECTED, stdout=single_proc)

        rep = NetworkProcessHunter(platform_name="win32", ps_runner=fake_ps).hunt()
        self.assertEqual(rep.connections_status, CollectionStatus.COLLECTED)
        self.assertEqual(rep.processes_status, CollectionStatus.COLLECTED)
        self.assertEqual(len(rep.rows), 1)
        row = rep.rows[0]
        self.assertEqual(row.process_name, "svchost.exe")
        self.assertEqual(row.state, "Established")
        self.assertEqual(row.executable_path, "")
        self.assertTrue(row.path_restricted)

        # Permission denied on process_paths still returns connections cleanly
        def denied_proc_ps(cmd_id: str) -> CommandResult:
            if cmd_id == "active_tcp_connections":
                return CommandResult(status=CollectionStatus.COLLECTED, stdout=single_conn)
            return CommandResult(
                status=CollectionStatus.PERMISSION_DENIED,
                message_tr="Yetki nedeniyle erişilemedi.",
            )

        rep_denied = NetworkProcessHunter(platform_name="win32", ps_runner=denied_proc_ps).hunt()
        self.assertEqual(rep_denied.connections_status, CollectionStatus.COLLECTED)
        self.assertEqual(rep_denied.processes_status, CollectionStatus.PERMISSION_DENIED)
        self.assertEqual(len(rep_denied.rows), 1)
        self.assertTrue(rep_denied.rows[0].path_restricted)

    # 4. Dış IP Filtresi & Yerel IOC / Feed Çapraz Kontrolü (Top-Sorting)
    def test_external_ip_filter_excludes_internal_ips_and_ranks_ioc_matches_first(self) -> None:
        for internal_ip in (
            "127.0.0.1",
            "192.168.1.20",
            "10.0.0.5",
            "0.0.0.0",
            "::1",
            "fe80::1%12",
            "::ffff:127.0.0.1",
            "100.64.0.1",
        ):
            ok, _canon = is_external_public_ip(internal_ip)
            self.assertFalse(ok, f"Should NOT be external public IP: {internal_ip}")

        db = DatabaseManager(self.tmp_dir / "hunt.sqlite3")
        MigrationRunner(db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
        ioc_repo = IocRepository(db)
        ti_repo = ThreatIntelRepository(db)

        # Seed RFC 5737 test IP 198.51.100.42 in local DB + offline malicious feed
        ind = ioc_repo.ensure_indicator(ioc_type=IocType.IP, value_norm="198.51.100.42")
        imp = ti_repo.create_feed_import(
            feed_name="test_c2.csv", feed_format="CSV", file_sha256="a" * 64, record_count=1
        )
        ti_repo.add_feed_entry(
            feed_import_id=int(imp["id"]),
            indicator_id=int(ind.id or 0),
            verdict="MALICIOUS",
            confidence=0.95,
            summary="Test C2 IP",
        )

        conns = [
            {"LocalAddress": "127.0.0.1", "LocalPort": 8080, "RemoteAddress": "127.0.0.1", "RemotePort": 54321, "State": "Established", "OwningProcess": 100},
            {"LocalAddress": "192.168.1.10", "LocalPort": 50001, "RemoteAddress": "192.168.1.20", "RemotePort": 445, "State": "Established", "OwningProcess": 101},
            {"LocalAddress": "192.168.1.10", "LocalPort": 50002, "RemoteAddress": "10.0.0.5", "RemotePort": 80, "State": "Established", "OwningProcess": 101},
            {"LocalAddress": "0.0.0.0", "LocalPort": 135, "RemoteAddress": "0.0.0.0", "RemotePort": 0, "State": 2, "OwningProcess": 4},
            {"LocalAddress": "::1", "LocalPort": 1234, "RemoteAddress": "::1", "RemotePort": 50003, "State": "Established", "OwningProcess": 102},
            {"LocalAddress": "fe80::2%12", "LocalPort": 50004, "RemoteAddress": "fe80::1%12", "RemotePort": 5355, "State": "Established", "OwningProcess": 102},
            {"LocalAddress": "::ffff:192.168.1.10", "LocalPort": 50005, "RemoteAddress": "::ffff:127.0.0.1", "RemotePort": 8000, "State": "Established", "OwningProcess": 102},
            {"LocalAddress": "192.168.1.10", "LocalPort": 50006, "RemoteAddress": "93.184.216.34", "RemotePort": 443, "State": "Established", "OwningProcess": 103},
            {"LocalAddress": "192.168.1.10", "LocalPort": 50007, "RemoteAddress": "198.51.100.42", "RemotePort": 8443, "State": "Established", "OwningProcess": 104},
        ]
        procs = [
            {"ProcessId": 103, "Name": "browser.exe", "ExecutablePath": "C:\\Program Files\\Browser\\browser.exe", "ParentProcessId": 10},
            {"ProcessId": 104, "Name": "beacon.exe", "ExecutablePath": "C:\\Temp\\beacon.exe", "ParentProcessId": 10},
        ]

        lookup_spy = MagicMock(wraps=ioc_repo.lookup_indicators)
        ioc_repo.lookup_indicators = lookup_spy  # type: ignore[method-assign]

        def fake_ps(cmd_id: str) -> CommandResult:
            payload = json.dumps(conns if cmd_id == "active_tcp_connections" else procs)
            return CommandResult(status=CollectionStatus.COLLECTED, stdout=payload)

        rep = NetworkProcessHunter(
            ioc_repo=ioc_repo,
            threat_intel_repo=ti_repo,
            platform_name="win32",
            ps_runner=fake_ps,
        ).hunt()

        # Verify ONLY external public IPs were passed to lookup_indicators!
        lookup_spy.assert_called_once()
        queried_ips = {val for _t, val in lookup_spy.call_args.args[0]}
        self.assertEqual(queried_ips, {"93.184.216.34", "198.51.100.42"})

        self.assertEqual(rep.total_connections, 9)
        self.assertEqual(rep.external_connections, 2)
        self.assertEqual(rep.matched_connections, 1)
        # Matched IOC connection MUST be sorted first!
        self.assertEqual(rep.rows[0].remote_address, "198.51.100.42")
        self.assertEqual(rep.rows[0].process_name, "beacon.exe")
        self.assertEqual(rep.rows[0].threat_level, "CRITICAL")
        self.assertIn("offline_feed", rep.rows[0].match_sources)
        db.close()

    # 5. Demo Modu rebind_services & UI Sanitization
    def test_demo_mode_rebind_and_ui_sanitization(self) -> None:
        win = KalkanWindow(config=AppConfig(data_dir=self.tmp_dir / "app"), auto_check_status=False, enable_tray=False)
        self.win = win
        live_ioc_repo = win.ioc_repo
        self.assertIs(win.endpoint_soc._ioc_repo, live_ioc_repo)

        # Enter Demo Mode -> EndpointSocController must rebind to demo repositories
        self.assertTrue(win.demo_controller.enter_demo())
        self.assertIs(win.endpoint_soc._ioc_repo, win.ioc_repo)
        self.assertIsNot(win.endpoint_soc._ioc_repo, live_ioc_repo)

        # Run async network hunt with malicious BiDi/control chars + Demo DB seeded IP 198.51.100.42
        conns_json = json.dumps([
            {
                "LocalAddress": "192.168.1.10",
                "LocalPort": 51000,
                "RemoteAddress": "198.51.100.42",
                "RemotePort": 443,
                "State": "Established",
                "OwningProcess": 777,
            }
        ])
        procs_json = json.dumps([
            {
                "ProcessId": 777,
                "Name": "evil\u202eproc\r\n.exe",
                "ExecutablePath": "C:\\Users\\test\\\u202e<script>x</script>\\run.exe",
                "ParentProcessId": 1,
            }
        ])

        def fake_ps(cmd_id: str) -> CommandResult:
            return CommandResult(
                status=CollectionStatus.COLLECTED,
                stdout=conns_json if cmd_id == "active_tcp_connections" else procs_json,
            )

        win.endpoint_soc._hunter_factory = lambda **kw: NetworkProcessHunter(
            platform_name="win32", ps_runner=fake_ps, **kw
        )

        results: list[NetworkHuntReport] = []
        win.endpoint_soc.hunt_completed.connect(results.append)
        self.assertTrue(win.endpoint_soc.run_network_hunt())
        self.assertTrue(self._wait_for(lambda: len(results) == 1))

        self.assertEqual(results[0].matched_connections, 1)
        self.assertEqual(win.endpoint_page.net_table.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
        self.assertEqual(win.endpoint_page.net_table.rowCount(), 1)
        proc_cell = win.endpoint_page.net_table.item(0, 0).text()
        path_cell = win.endpoint_page.net_table.item(0, 5).text()
        self.assertNotIn("\u202e", proc_cell)
        self.assertNotIn("\r", proc_cell)
        self.assertNotIn("\u202e", path_cell)

        # Exit Demo Mode -> rebinds back to Live SQLite repos
        self.assertTrue(win.demo_controller.exit_demo())
        self.assertIs(win.endpoint_soc._ioc_repo, live_ioc_repo)

    # 6. i18n Durum Koruması, '&' Kaçışı & Offscreen Temizlik
    def test_i18n_live_state_preservation_mnemonic_escape_and_parity(self) -> None:
        tr_data = json.loads(resource_path("kalkan_ai", "locales", "tr.json").read_text(encoding="utf-8"))
        en_data = json.loads(resource_path("kalkan_ai", "locales", "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tr_data.keys()), set(en_data.keys()))
        self.assertTrue(any(k.startswith("net_hunter.") for k in tr_data))

        page = EndpointPage()
        page.apply_theme(LIGHT_TOKENS)
        self.assertIn("&&", page.workspace_tabs.tabText(1))

        conns = [
            {"LocalAddress": "192.168.1.5", "LocalPort": 50000, "RemoteAddress": "93.184.216.34", "RemotePort": 443, "State": "Established", "OwningProcess": 4},
            {"LocalAddress": "127.0.0.1", "LocalPort": 8000, "RemoteAddress": "127.0.0.1", "RemotePort": 50001, "State": "Established", "OwningProcess": 999},
        ]
        procs = [
            {"ProcessId": 4, "Name": "System", "ExecutablePath": None, "ParentProcessId": 0},
            {"ProcessId": 999, "Name": "local.exe", "ExecutablePath": "C:\\app\\local.exe", "ParentProcessId": 1},
        ]
        rep = NetworkProcessHunter(
            platform_name="win32",
            ps_runner=lambda c: CommandResult(
                status=CollectionStatus.COLLECTED,
                stdout=json.dumps(conns if c == "active_tcp_connections" else procs),
            ),
        ).hunt()

        page.show_network_hunt_report(rep)
        self.assertEqual(page.net_table.rowCount(), 2)
        self.assertEqual(page.net_table.item(0, 5).text(), "Yetki Gerekli / Sistem Süreci")

        # Retranslate TR -> EN while results are displayed -> rows & restricted label preserved in EN
        page.retranslate_ui(I18nManager(language="en"))
        self.assertEqual(page.workspace_tabs.tabText(1), "Live Connection && Process Hunter")
        self.assertEqual(page.net_table.rowCount(), 2)
        self.assertEqual(page.net_table.item(0, 5).text(), "Elevation Required / System Process")
        self.assertEqual(page.net_total_badge.text(), "Total: 2")
        self.assertEqual(page.net_external_badge.text(), "External IP: 1")

        # Filter pills work cleanly
        page.set_net_filter("EXTERNAL")
        self.assertEqual(page.net_table.rowCount(), 1)
        page.set_net_filter("ALL")
        self.assertEqual(page.net_table.rowCount(), 2)

        # Dark theme + EN -> TR preserves everything cleanly
        page.apply_theme(DARK_TOKENS)
        page.retranslate_ui(I18nManager(language="tr"))
        self.assertEqual(page.workspace_tabs.tabText(1), "Canlı Bağlantı && Süreç Avcısı")
        self.assertEqual(page.net_table.item(0, 5).text(), "Yetki Gerekli / Sistem Süreci")
        self.assertEqual(page.net_table.rowCount(), 2)

        cleanup_qt_widgets(page)


if __name__ == "__main__":
    unittest.main()
