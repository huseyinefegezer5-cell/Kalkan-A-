"""PHASE 7 Read-Only Endpoint Security & System Inventory page with async scan and CVE match tables."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.endpoint.event_log_summarizer import EventLogLlmSummary, EventLogSummaryReport
from kalkan_ai.endpoint.exposure_persistence_hunter import ExposurePersistenceReport
from kalkan_ai.endpoint.network_process_hunter import NetworkHuntReport
from kalkan_ai.ui.desktop.helpers import (
    elide_text,
    escape_qt_mnemonic,
    format_timestamp_tr,
    plain_tooltip_text,
    risk_level_label_tr,
    sanitize_ui_text,
)
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard

_STATUS_TR: dict[str, str] = {
    "collected": "Toplandı",
    "permission_denied": "Yetki Gerekli",
    "not_supported": "Desteklenmiyor",
    "unavailable": "Mevcut Değil",
    "error": "Hata",
}

_STATUS_EN: dict[str, str] = {
    "collected": "Collected",
    "permission_denied": "Permission Required",
    "not_supported": "Not Supported",
    "unavailable": "Unavailable",
    "error": "Error",
}

_SECTION_LABELS: dict[str, str] = {
    "os_info": "Windows Sürümü ve Build",
    "computer_name": "Bilgisayar Adı",
    "cpu_info": "İşlemci",
    "memory_info": "RAM Kapasitesi",
    "disks": "Sabit Diskler",
    "network_adapters": "Ağ Adaptörleri",
    "running_processes": "Çalışan Süreçler",
    "installed_software": "Kurulu Yazılımlar (Registry)",
    "defender": "Windows Defender",
    "firewall": "Windows Güvenlik Duvarı",
    "windows_update": "Windows Güncelleme",
}

_SECTION_LABELS_EN: dict[str, str] = {
    "os_info": "Windows Version & Build",
    "computer_name": "Computer Name",
    "cpu_info": "Processor",
    "memory_info": "RAM Capacity",
    "disks": "Local Disks",
    "network_adapters": "Network Adapters",
    "running_processes": "Running Processes",
    "installed_software": "Installed Software (Registry)",
    "defender": "Windows Defender",
    "firewall": "Windows Firewall",
    "windows_update": "Windows Update",
}


class EndpointPage(QWidget):
    """Strictly read-only Windows system inventory, security posture, and offline CVE match screen."""

    scan_requested = Signal(bool)  # persist_inventory
    net_hunt_requested = Signal()
    event_log_scan_requested = Signal()
    event_log_llm_requested = Signal(object)  # EventLogSummaryReport
    exposure_hunt_requested = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n: I18nManager | None = None
        self._last_report: dict[str, Any] | None = None
        self._last_net_report: NetworkHuntReport | None = None
        self._last_evlog_report: EventLogSummaryReport | None = None
        self._last_evlog_llm: EventLogLlmSummary | None = None
        self._last_exposure_report: ExposurePersistenceReport | None = None
        self._net_filter: str = "ALL"  # "ALL" | "EXTERNAL" | "MATCHED"
        self._net_filter_buttons: dict[str, QPushButton] = {}
        self._exposure_filter: str = "ALL"  # "ALL" | "exposed_ai_port" | "infostealer" | "persistence"
        self._exposure_filter_buttons: dict[str, QPushButton] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.workspace_tabs = QTabWidget(self)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.workspace_tabs.addTab(self.scroll, escape_qt_mnemonic("Sistem Envanteri ve Güvenlik"))

        self.net_hunter_scroll = QScrollArea()
        self.net_hunter_scroll.setWidgetResizable(True)
        self._build_net_hunter_tab()
        self.workspace_tabs.addTab(self.net_hunter_scroll, escape_qt_mnemonic("Canlı Bağlantı & Süreç Avcısı"))

        self.evlog_tab_root = QWidget()
        self.evlog_scroll = QScrollArea()
        self.evlog_scroll.setWidgetResizable(True)
        self._build_event_log_tab()
        self.workspace_tabs.addTab(self.evlog_tab_root, escape_qt_mnemonic("Son 24 Saat Olay Günlüğü"))

        self.exposure_scroll = QScrollArea()
        self.exposure_scroll.setWidgetResizable(True)
        self._build_exposure_hunter_tab()
        self.workspace_tabs.addTab(self.exposure_scroll, escape_qt_mnemonic("Açık AI Portu & Kalıcılık"))
        outer.addWidget(self.workspace_tabs, 1)

        container = QWidget()
        self.scroll.setWidget(container)
        root = QVBoxLayout(container)
        root.setContentsMargins(28, 12, 28, 24)
        root.setSpacing(14)

        head = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        self.inv_title_label = QLabel("Sistem Envanteri ve Güvenlik Durumu")
        self.inv_title_label.setProperty("role", "page-title")
        col.addWidget(self.inv_title_label)
        self.inv_subtitle_label = QLabel(
            "Tamamen salt okunur Windows denetimi · Hiçbir ayar değiştirilmez, yama yüklenmez, servis durdurulmaz."
        )
        self.inv_subtitle_label.setProperty("role", "subtitle")
        self.inv_subtitle_label.setWordWrap(True)
        col.addWidget(self.inv_subtitle_label)
        head.addLayout(col, 1)

        self.mask_host_check = QCheckBox("Bilgisayar adını maskele")
        self.mask_host_check.setChecked(True)
        self.mask_host_check.toggled.connect(self._render_report)
        head.addWidget(self.mask_host_check)

        self.scan_button = QPushButton("Salt Okunur Taramayı Başlat")
        self.scan_button.setProperty("variant", "primary")
        self.scan_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_button.setIconSize(QSize(15, 15))
        self.scan_button.clicked.connect(lambda: self.scan_requested.emit(True))
        head.addWidget(self.scan_button)
        root.addLayout(head)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        root.addWidget(self.progress_bar)

        self.status_hint = QLabel("Tarama başlatıldığında envanter ve yerel CVE eşleştirmesi arka planda çalışır.")
        self.status_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.status_hint.setProperty("role", "caption")
        root.addWidget(self.status_hint)

        # Posture Findings Card
        self.posture_card = GlassCard(elevated=True)
        pc_l = QVBoxLayout(self.posture_card)
        pc_l.setContentsMargins(18, 14, 18, 14)
        pc_l.setSpacing(6)
        self.posture_title_label = QLabel("Güvenlik Durumu Özeti")
        self.posture_title_label.setProperty("role", "card-title")
        pc_l.addWidget(self.posture_title_label)
        self.posture_label = QLabel("Henüz salt okunur sistem taraması çalıştırılmadı.")
        self.posture_label.setTextFormat(Qt.TextFormat.PlainText)
        self.posture_label.setWordWrap(True)
        pc_l.addWidget(self.posture_label)
        root.addWidget(self.posture_card)

        # 11-Section Collection Table
        self.sections_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.sections_card)
        sc_l.setContentsMargins(16, 14, 16, 14)
        sc_l.setSpacing(8)
        self.sections_title_label = QLabel("Toplanan Sistem ve Güvenlik Alanları")
        self.sections_title_label.setProperty("role", "card-title")
        sc_l.addWidget(self.sections_title_label)

        self.sections_table = KalkanTableWidget(
            ["Alan", "Durum", "Özet Veri", "Kaynak"],
            badge_columns=(1,),
        )
        self.sections_table.setMinimumHeight(290)
        self.sections_table.setColumnWidth(0, 200)
        self.sections_table.setColumnWidth(1, 130)
        self.sections_table.setColumnWidth(2, 360)
        sc_l.addWidget(self.sections_table)
        root.addWidget(self.sections_card)

        # Offline CVE Matching Card (Exact vs Estimated)
        self.cve_card = GlassCard(elevated=True)
        cc_l = QVBoxLayout(self.cve_card)
        cc_l.setContentsMargins(16, 14, 16, 14)
        cc_l.setSpacing(8)

        cc_head = QHBoxLayout()
        self.cve_title_label = QLabel("Çevrimdışı Yazılım — CVE Eşleştirme Sonuçları")
        self.cve_title_label.setProperty("role", "card-title")
        cc_head.addWidget(self.cve_title_label)
        cc_head.addStretch(1)
        self.cve_meta_label = QLabel("Tarama bekleniyor")
        self.cve_meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cve_meta_label.setProperty("role", "caption")
        cc_head.addWidget(self.cve_meta_label)
        cc_l.addLayout(cc_head)

        self.cve_warning_label = QLabel(
            "CPE eşleştirmesi ve CISA KEV bilgisi ön önceliklendirme içindir; tek başına cihazda kesin zafiyet kanıtı değildir."
        )
        self.cve_warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cve_warning_label.setProperty("role", "caption")
        self.cve_warning_label.setWordWrap(True)
        cc_l.addWidget(self.cve_warning_label)

        self.cve_table = KalkanTableWidget(
            ["Yazılım", "Kurulu Sürüm", "CVE", "CVSS", "CISA KEV", "Güven Düzeyi"],
            badge_columns=(3, 4, 5),
        )
        self.cve_table.setMinimumHeight(180)
        self.cve_table.setColumnWidth(0, 190)
        self.cve_table.setColumnWidth(1, 105)
        self.cve_table.setColumnWidth(2, 135)
        self.cve_table.setColumnWidth(3, 85)
        self.cve_table.setColumnWidth(4, 110)
        cc_l.addWidget(self.cve_table)
        root.addWidget(self.cve_card)

    # ------------------------------------------------------------------
    # PAKET 3E: Live Network Connection & Process Hunter Tab (Read-Only)
    # ------------------------------------------------------------------
    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _build_net_hunter_tab(self) -> None:
        net_container = QWidget()
        self.net_hunter_scroll.setWidget(net_container)
        root = QVBoxLayout(net_container)
        root.setContentsMargins(24, 12, 24, 24)
        root.setSpacing(12)

        # Header (compact, word-wrapped for 1000-1100px narrow screens)
        self.net_title_label = QLabel("Canlı Bağlantı & Süreç Avcısı")
        self.net_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.net_title_label.setProperty("role", "page-title")
        root.addWidget(self.net_title_label)

        self.net_subtitle_label = QLabel(
            "Aktif dış bağlantıları ve süreç yollarını salt okunur inceleyin; dış IP'leri yerel IOC/feed veritabanıyla çapraz kontrol edin."
        )
        self.net_subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.net_subtitle_label.setProperty("role", "subtitle")
        self.net_subtitle_label.setWordWrap(True)
        root.addWidget(self.net_subtitle_label)

        # Top control card (2 balanced rows — zero horizontal overflow at ~1000px)
        self.net_controls_card = GlassCard(elevated=True)
        nc_l = QVBoxLayout(self.net_controls_card)
        nc_l.setContentsMargins(16, 12, 16, 12)
        nc_l.setSpacing(10)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.net_hunt_button = QPushButton(escape_qt_mnemonic("Canlı Bağlantıları Tara"))
        self.net_hunt_button.setProperty("variant", "primary")
        self.net_hunt_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.net_hunt_button.setIconSize(QSize(15, 15))
        self.net_hunt_button.clicked.connect(self.net_hunt_requested.emit)
        row1.addWidget(self.net_hunt_button)
        row1.addStretch(1)

        self.net_total_badge = QLabel("Toplam: 0")
        self.net_total_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.net_total_badge.setProperty("role", "caption")
        row1.addWidget(self.net_total_badge)

        self.net_external_badge = QLabel("Dış IP: 0")
        self.net_external_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.net_external_badge.setProperty("role", "caption")
        row1.addWidget(self.net_external_badge)

        self.net_matched_badge = QLabel("IOC Eşleşmesi: 0")
        self.net_matched_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.net_matched_badge.setProperty("role", "caption")
        row1.addWidget(self.net_matched_badge)
        nc_l.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(8)
        for code, default_lbl in (
            ("ALL", "Tümü"),
            ("EXTERNAL", "Yalnızca Dış IP"),
            ("MATCHED", "Yalnızca IOC Eşleşenler"),
        ):
            btn = QPushButton(escape_qt_mnemonic(default_lbl))
            btn.setProperty("variant", "pill")
            btn.setProperty("selected", "true" if code == self._net_filter else "false")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, c=code: self.set_net_filter(c))
            self._net_filter_buttons[code] = btn
            row2.addWidget(btn)
        row2.addStretch(1)
        nc_l.addLayout(row2)

        self.net_progress_bar = QProgressBar()
        self.net_progress_bar.setRange(0, 0)
        self.net_progress_bar.hide()
        nc_l.addWidget(self.net_progress_bar)

        self.net_status_label = QLabel(
            "Tamamen salt okunur Windows TCP/süreç taraması · Hiçbir süreç sonlandırılmaz, güvenlik duvarı değiştirilmez."
        )
        self.net_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.net_status_label.setProperty("role", "caption")
        self.net_status_label.setWordWrap(True)
        self.net_status_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        nc_l.addWidget(self.net_status_label)
        root.addWidget(self.net_controls_card)

        # Results table card
        self.net_table_card = GlassCard(elevated=True)
        nt_l = QVBoxLayout(self.net_table_card)
        nt_l.setContentsMargins(14, 12, 14, 12)
        self.net_table = KalkanTableWidget(
            [
                "Süreç Adı",
                "PID",
                "Durum",
                "Yerel Adres:Port",
                "Uzak Adres:Port",
                "Çalıştırılabilir Yol",
                "Yerel IOC / İstihbarat Eşleşmesi",
            ]
        )
        self.net_table.setMinimumHeight(280)
        self.net_table.setColumnWidth(0, 120)
        self.net_table.setColumnWidth(1, 60)
        self.net_table.setColumnWidth(2, 85)
        self.net_table.setColumnWidth(3, 130)
        self.net_table.setColumnWidth(4, 135)
        self.net_table.setColumnWidth(5, 175)
        nt_l.addWidget(self.net_table)
        root.addWidget(self.net_table_card, 1)

    def set_net_filter(self, filter_code: str) -> None:
        code = filter_code if filter_code in {"ALL", "EXTERNAL", "MATCHED"} else "ALL"
        self._net_filter = code
        for key, btn in self._net_filter_buttons.items():
            btn.setProperty("selected", "true" if key == code else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._render_net_hunt_report()

    def set_net_hunt_busy(self, busy: bool, message: str = "") -> None:
        self.net_hunt_button.setEnabled(not busy)
        if busy:
            self.net_progress_bar.show()
            self.net_status_label.setText(
                sanitize_ui_text(
                    message or self._tr("net_hunter.busy_running", "Aktif bağlantılar ve süreçler salt okunur taranıyor…"),
                    max_len=180,
                )
            )
        else:
            self.net_progress_bar.hide()

    def set_net_hunt_error(self, message: str) -> None:
        self.net_status_label.setText(sanitize_ui_text(message, max_len=220))

    def show_network_hunt_report(self, report: NetworkHuntReport) -> None:
        """Store and render a read-only NetworkHuntReport safely."""
        self._last_net_report = report
        self._render_net_hunt_report()

    def _render_net_hunt_report(self) -> None:
        report = self._last_net_report
        if report is None:
            self.net_total_badge.setText(self._tr("net_hunter.badge_total", "Toplam: {count}", count=0))
            self.net_external_badge.setText(self._tr("net_hunter.badge_external", "Dış IP: {count}", count=0))
            self.net_matched_badge.setText(self._tr("net_hunter.badge_matched", "IOC Eşleşmesi: {count}", count=0))
            return

        lang = self._i18n.language if self._i18n is not None else "tr"
        self.net_total_badge.setText(
            self._tr("net_hunter.badge_total", "Toplam: {count}", count=report.total_connections)
        )
        self.net_external_badge.setText(
            self._tr("net_hunter.badge_external", "Dış IP: {count}", count=report.external_connections)
        )
        self.net_matched_badge.setText(
            self._tr("net_hunter.badge_matched", "IOC Eşleşmesi: {count}", count=report.matched_connections)
        )

        status_text = self._tr(
            "net_hunter.status_done",
            "Son tarama: {time} · Toplam {total} bağlantı ({external} dış IP · {matched} IOC eşleşmesi)",
            time=format_timestamp_tr(report.collected_at),
            total=report.total_connections,
            external=report.external_connections,
            matched=report.matched_connections,
        )
        if report.warnings:
            warn_clean = sanitize_ui_text(" · ".join(report.warnings[:2]), max_len=160)
            status_text = f"{status_text} · {warn_clean}"
        self.net_status_label.setText(status_text)

        filtered = []
        for row_obj in report.rows:
            if self._net_filter == "EXTERNAL" and not row_obj.is_external_public:
                continue
            if self._net_filter == "MATCHED" and row_obj.matched_ioc_count <= 0:
                continue
            filtered.append(row_obj)

        restricted_lbl = self._tr("net_hunter.path_restricted", "Yetki Gerekli / Sistem Süreci")
        internal_lbl = self._tr("net_hunter.intel_internal", "Yerel/İç ağ (sorgulanmadı)")
        no_match_lbl = self._tr("net_hunter.intel_no_match", "Yerel IOC eşleşmesi yok")

        was_sorting = self.net_table.isSortingEnabled()
        self.net_table.blockSignals(True)
        self.net_table.setUpdatesEnabled(False)
        self.net_table.setSortingEnabled(False)
        try:
            self.net_table.setRowCount(len(filtered))
            for idx, r in enumerate(filtered):
                proc_safe = sanitize_ui_text(r.process_name, max_len=64) or "—"
                state_safe = sanitize_ui_text(r.state, max_len=24) or "—"
                local_ep = sanitize_ui_text(f"{r.local_address}:{r.local_port}", max_len=64)
                remote_ep = sanitize_ui_text(f"{r.remote_address}:{r.remote_port}", max_len=64)
                if r.path_restricted or not r.executable_path:
                    path_safe = restricted_lbl
                else:
                    path_safe = sanitize_ui_text(r.executable_path, max_len=160)

                if r.matched_ioc_count > 0:
                    lvl = risk_level_label_tr(r.threat_level, lang=lang)
                    summary_safe = sanitize_ui_text(r.match_summary, max_len=120)
                    intel_disp = f"[{lvl}] {summary_safe}"
                elif r.is_external_public:
                    intel_disp = no_match_lbl
                else:
                    intel_disp = internal_lbl

                proc_item = QTableWidgetItem(elide_text(proc_safe, 26))
                proc_item.setToolTip(plain_tooltip_text(proc_safe))
                self.net_table.setItem(idx, 0, proc_item)
                self.net_table.setItem(idx, 1, QTableWidgetItem(str(r.pid)))
                self.net_table.setItem(idx, 2, QTableWidgetItem(state_safe))
                self.net_table.setItem(idx, 3, QTableWidgetItem(local_ep))
                self.net_table.setItem(idx, 4, QTableWidgetItem(remote_ep))

                path_item = QTableWidgetItem(elide_text(path_safe, 42))
                path_item.setToolTip(plain_tooltip_text(path_safe))
                self.net_table.setItem(idx, 5, path_item)

                intel_item = QTableWidgetItem(elide_text(intel_disp, 56))
                intel_item.setToolTip(plain_tooltip_text(intel_disp))
                self.net_table.setItem(idx, 6, intel_item)
        finally:
            self.net_table.setSortingEnabled(was_sorting)
            self.net_table.setUpdatesEnabled(True)
            self.net_table.blockSignals(False)

    # ------------------------------------------------------------------
    # PAKET 3F: Windows Event Log "Last 24 Hours" Summarizer Tab
    # ------------------------------------------------------------------
    def _build_event_log_tab(self) -> None:
        tab_layout = QVBoxLayout(self.evlog_tab_root)
        tab_layout.setContentsMargins(0, 0, 0, 0)
        tab_layout.setSpacing(0)

        # Fixed top header + controls card (stays pinned above scroll area so buttons are never clipped)
        header_widget = QWidget()
        header_layout = QVBoxLayout(header_widget)
        header_layout.setContentsMargins(24, 12, 24, 8)
        header_layout.setSpacing(10)

        self.evlog_title_label = QLabel("Windows Olay Günlüğü — Son 24 Saat Özeti")
        self.evlog_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_title_label.setProperty("role", "page-title")
        header_layout.addWidget(self.evlog_title_label)

        self.evlog_subtitle_label = QLabel(
            "Son 24 saatteki kritik System (7045/7040/104), PowerShell (4104) ve Security (4625/4720/1102) olaylarını salt okunur özetleyin."
        )
        self.evlog_subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_subtitle_label.setProperty("role", "subtitle")
        self.evlog_subtitle_label.setWordWrap(True)
        header_layout.addWidget(self.evlog_subtitle_label)

        # Control card (2 balanced rows — fixed vertical size policy prevents vertical squeezing)
        self.evlog_controls_card = GlassCard(elevated=True)
        self.evlog_controls_card.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        ec_l = QVBoxLayout(self.evlog_controls_card)
        ec_l.setContentsMargins(16, 12, 16, 12)
        ec_l.setSpacing(10)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.evlog_scan_button = QPushButton(escape_qt_mnemonic("Son 24 Saati Tara"))
        self.evlog_scan_button.setProperty("variant", "primary")
        self.evlog_scan_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evlog_scan_button.setIconSize(QSize(15, 15))
        self.evlog_scan_button.setFixedHeight(40)
        self.evlog_scan_button.clicked.connect(self.event_log_scan_requested.emit)
        row1.addWidget(self.evlog_scan_button)

        self.evlog_llm_button = QPushButton(escape_qt_mnemonic("Yerel LLM ile Özetle"))
        self.evlog_llm_button.setProperty("variant", "secondary")
        self.evlog_llm_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.evlog_llm_button.setIconSize(QSize(15, 15))
        self.evlog_llm_button.setFixedHeight(40)
        self.evlog_llm_button.setEnabled(False)
        self.evlog_llm_button.clicked.connect(self._emit_event_log_llm_request)
        row1.addWidget(self.evlog_llm_button)
        row1.addStretch(1)
        ec_l.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        self.evlog_sys_badge = QLabel("System: 0")
        self.evlog_sys_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_sys_badge.setProperty("role", "caption")
        row2.addWidget(self.evlog_sys_badge)

        self.evlog_ps_badge = QLabel("PowerShell: 0")
        self.evlog_ps_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_ps_badge.setProperty("role", "caption")
        row2.addWidget(self.evlog_ps_badge)

        self.evlog_sec_badge = QLabel("Security: 0")
        self.evlog_sec_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_sec_badge.setProperty("role", "caption")
        row2.addWidget(self.evlog_sec_badge)

        self.evlog_high_badge = QLabel("Yüksek Risk: 0")
        self.evlog_high_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_high_badge.setProperty("role", "caption")
        row2.addWidget(self.evlog_high_badge)

        self.evlog_sysmon_badge = QLabel("Sysmon: 0")
        self.evlog_sysmon_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_sysmon_badge.setProperty("role", "caption")
        self.evlog_sysmon_badge.hide()
        row2.addWidget(self.evlog_sysmon_badge)

        self.evlog_obf_badge = QLabel("Gizlenmiş PS: 0")
        self.evlog_obf_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_obf_badge.setProperty("role", "caption")
        row2.addWidget(self.evlog_obf_badge)

        self.evlog_rules_badge = QLabel("Sigma-Lite: 0")
        self.evlog_rules_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_rules_badge.setProperty("role", "caption")
        self.evlog_rules_badge.hide()
        row2.addWidget(self.evlog_rules_badge)
        row2.addStretch(1)
        ec_l.addLayout(row2)

        self.evlog_progress_bar = QProgressBar()
        self.evlog_progress_bar.setRange(0, 0)
        self.evlog_progress_bar.hide()
        ec_l.addWidget(self.evlog_progress_bar)

        self.evlog_status_label = QLabel(
            "Tamamen salt okunur Windows Event Log denetimi · Günlükler asla temizlenmez, yönetici yetkisi (UAC) istenmez."
        )
        self.evlog_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_status_label.setProperty("role", "caption")
        self.evlog_status_label.setWordWrap(True)
        self.evlog_status_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        ec_l.addWidget(self.evlog_status_label)
        self.evlog_controls_card.setMinimumHeight(self.evlog_controls_card.sizeHint().height())
        header_layout.addWidget(self.evlog_controls_card)
        tab_layout.addWidget(header_widget, 0)

        ev_container = QWidget()
        self.evlog_scroll.setWidget(ev_container)
        self.evlog_scroll.setFrameShape(QFrame.Shape.NoFrame)
        tab_layout.addWidget(self.evlog_scroll, 1)

        root = QVBoxLayout(ev_container)
        root.setContentsMargins(24, 6, 24, 24)
        root.setSpacing(12)

        # Standard-user PERMISSION_DENIED graceful warning banner (hidden unless Security log denied)
        self.evlog_perm_banner = QFrame()
        self.evlog_perm_banner.setProperty("glass", "warning-strip")
        pb_l = QHBoxLayout(self.evlog_perm_banner)
        pb_l.setContentsMargins(14, 10, 14, 10)
        self.evlog_perm_label = QLabel(
            "Bilgi: Security günlüğü standart kullanıcı yetkisi nedeniyle okunamadı (UAC istenmedi). System ve PowerShell günlükleri özetlendi."
        )
        self.evlog_perm_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_perm_label.setWordWrap(True)
        pb_l.addWidget(self.evlog_perm_label, 1)
        self.evlog_perm_banner.hide()
        root.addWidget(self.evlog_perm_banner)

        # Deterministic Summary Card (100% offline)
        self.evlog_det_card = GlassCard(elevated=True)
        dc_l = QVBoxLayout(self.evlog_det_card)
        dc_l.setContentsMargins(16, 12, 16, 12)
        dc_l.setSpacing(6)
        self.evlog_det_title = QLabel("Deterministik Anomali ve Olay Özeti (Çevrimdışı)")
        self.evlog_det_title.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_det_title.setProperty("role", "card-title")
        dc_l.addWidget(self.evlog_det_title)
        self.evlog_det_label = QLabel(
            "Henüz olay günlüğü taraması yapılmadı. Başlatmak için 'Son 24 Saati Tara' düğmesine tıklayın."
        )
        self.evlog_det_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_det_label.setWordWrap(True)
        dc_l.addWidget(self.evlog_det_label)
        root.addWidget(self.evlog_det_card)

        # Optional Local LLM Summary Card
        self.evlog_llm_card = GlassCard(elevated=True)
        lc_l = QVBoxLayout(self.evlog_llm_card)
        lc_l.setContentsMargins(16, 12, 16, 12)
        lc_l.setSpacing(6)
        self.evlog_llm_title = QLabel("Yerel LLM SOC Özeti (İsteğe Bağlı · Sadece Yerel)")
        self.evlog_llm_title.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_llm_title.setProperty("role", "card-title")
        lc_l.addWidget(self.evlog_llm_title)
        self.evlog_llm_label = QLabel(
            "İsteğe bağlı: Tarama tamamlandıktan sonra yalnızca cihazdaki yerel LM Studio ile Türkçe/İngilizce özet üretebilirsiniz."
        )
        self.evlog_llm_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_llm_label.setWordWrap(True)
        lc_l.addWidget(self.evlog_llm_label)
        root.addWidget(self.evlog_llm_card)

        # Read-only Events Table Card
        self.evlog_table_card = GlassCard(elevated=True)
        tc_l = QVBoxLayout(self.evlog_table_card)
        tc_l.setContentsMargins(14, 12, 14, 12)
        tc_l.setSpacing(8)
        self.evlog_events_title = QLabel("Son 24 Saat Kritik Olay Kayıtları (Salt Okunur)")
        self.evlog_events_title.setTextFormat(Qt.TextFormat.PlainText)
        self.evlog_events_title.setProperty("role", "card-title")
        tc_l.addWidget(self.evlog_events_title)
        self.evlog_table = KalkanTableWidget(
            ["Zaman", "Kanal", "Event ID", "Önem", "Kaynak", "Özet"],
            badge_columns=(3,),
        )
        self.evlog_table.setMinimumHeight(240)
        self.evlog_table.setColumnWidth(0, 140)
        self.evlog_table.setColumnWidth(1, 115)
        self.evlog_table.setColumnWidth(2, 72)
        self.evlog_table.setColumnWidth(3, 85)
        self.evlog_table.setColumnWidth(4, 155)
        tc_l.addWidget(self.evlog_table)
        root.addWidget(self.evlog_table_card, 1)

    def _emit_event_log_llm_request(self) -> None:
        if self._last_evlog_report is not None:
            self.event_log_llm_requested.emit(self._last_evlog_report)

    def set_event_log_busy(self, busy: bool, message: str = "") -> None:
        self.evlog_scan_button.setEnabled(not busy)
        self.evlog_llm_button.setEnabled((not busy) and (self._last_evlog_report is not None))
        if busy:
            self.evlog_progress_bar.show()
            self.evlog_status_label.setText(
                sanitize_ui_text(
                    message or self._tr("event_log.busy_scan", "Son 24 saatlik Windows olay günlükleri salt okunur taranıyor…"),
                    max_len=180,
                )
            )
        else:
            self.evlog_progress_bar.hide()

    def _restore_event_log_status(self, *, llm_done: bool = False, llm_error: bool = False) -> None:
        report = self._last_evlog_report
        if report is None:
            self.evlog_status_label.setText(
                self._tr(
                    "event_log.status_ready",
                    "Tamamen salt okunur Windows Event Log denetimi · Günlükler asla temizlenmez, yönetici yetkisi (UAC) istenmez.",
                )
            )
            return
        ts = format_timestamp_tr(report.collected_at)
        if llm_done:
            key = "event_log.status_llm_done"
            default = "Son tarama: {time} · Toplam {total} olay · {high} yüksek riskli bulgu · Yerel LLM özeti hazır"
        elif llm_error:
            key = "event_log.status_llm_error"
            default = (
                "Son tarama: {time} · Toplam {total} olay · {high} yüksek riskli bulgu · "
                "Yerel LLM özeti alınamadı (deterministik özet aktif)"
            )
        else:
            key = "event_log.status_done"
            default = "Son tarama: {time} · Toplam {total} olay · {high} yüksek riskli bulgu"
        self.evlog_status_label.setText(
            self._tr(
                key,
                default,
                time=ts,
                total=report.total_events,
                high=report.high_risk_count,
            )
        )

    def set_event_log_llm_busy(self, busy: bool, message: str = "") -> None:
        self.evlog_llm_button.setEnabled((not busy) and (self._last_evlog_report is not None))
        if busy:
            self.evlog_progress_bar.show()
            self.evlog_status_label.setText(
                sanitize_ui_text(
                    message or self._tr("event_log.busy_llm", "Yerel LM Studio ile son 24 saat olay özeti üretiliyor…"),
                    max_len=180,
                )
            )
        else:
            self.evlog_progress_bar.hide()
            self._restore_event_log_status()

    def set_event_log_error(self, message: str) -> None:
        self.evlog_status_label.setText(sanitize_ui_text(message, max_len=220))

    def set_event_log_llm_error(self, message: str) -> None:
        fallback = self._tr(
            "event_log.llm_offline_fallback",
            "Yerel LM Studio çevrimdışı veya yanıt veremedi; yukarıdaki deterministik özet geçerlidir.",
        )
        safe = sanitize_ui_text(message, max_len=180)
        self.evlog_llm_label.setText(f"{fallback}\n({safe})" if safe else fallback)
        self._restore_event_log_status(llm_error=True)

    def show_event_log_report(self, report: EventLogSummaryReport) -> None:
        """Store and render a read-only EventLogSummaryReport safely."""
        self._last_evlog_report = report
        self._last_evlog_llm = None
        self.evlog_llm_button.setEnabled(True)
        self._render_event_log_report()
        self._render_event_log_llm()

    def show_event_log_llm_summary(self, summary: EventLogLlmSummary) -> None:
        """Store and render optional local LM Studio summary (or graceful offline fallback)."""
        self._last_evlog_llm = summary
        self._render_event_log_llm()
        is_ok = bool(summary.ok and not summary.offline_fallback)
        self._restore_event_log_status(llm_done=is_ok, llm_error=not is_ok)

    def _render_event_log_llm(self) -> None:
        summary = self._last_evlog_llm
        if summary is None:
            self.evlog_llm_label.setText(
                self._tr(
                    "event_log.llm_empty",
                    "İsteğe bağlı: Tarama tamamlandıktan sonra yalnızca cihazdaki yerel LM Studio ile Türkçe/İngilizce özet üretebilirsiniz.",
                )
            )
            return

        if not summary.ok or summary.offline_fallback:
            fallback = self._tr(
                "event_log.llm_offline_fallback",
                "Yerel LM Studio çevrimdışı veya yanıt veremedi; yukarıdaki deterministik özet geçerlidir.",
            )
            detail = sanitize_ui_text(summary.error_message, max_len=320)
            self.evlog_llm_label.setText(f"{fallback}\n({detail})" if detail else fallback)
            return

        lines: list[str] = []
        if summary.summary_text:
            lines.append(sanitize_ui_text(summary.summary_text, max_len=2400))
        if summary.recommended_steps:
            for step in summary.recommended_steps[:5]:
                lines.append(f"• {sanitize_ui_text(step, max_len=600)}")
        if summary.uncertainty_note:
            note_prefix = self._tr("event_log.llm_note_prefix", "Not")
            lines.append(f"{note_prefix}: {sanitize_ui_text(summary.uncertainty_note, max_len=800)}")
        self.evlog_llm_label.setText("\n".join(lines) or self._tr("common.none", "—"))

    def _render_event_log_report(self) -> None:
        report = self._last_evlog_report
        if report is None:
            self.evlog_sys_badge.setText(self._tr("event_log.badge_system", "System: {count}", count=0))
            self.evlog_ps_badge.setText(self._tr("event_log.badge_powershell", "PowerShell: {count}", count=0))
            self.evlog_sec_badge.setText(self._tr("event_log.badge_security", "Security: {count}", count=0))
            self.evlog_high_badge.setText(self._tr("event_log.badge_high_risk", "Yüksek Risk: {count}", count=0))
            self.evlog_sysmon_badge.setText(self._tr("event_log.badge_sysmon", "Sysmon: {count}", count=0))
            self.evlog_sysmon_badge.hide()
            self.evlog_obf_badge.setText(self._tr("event_log.badge_obfuscated_ps", "Gizlenmiş PS: {count}", count=0))
            self.evlog_rules_badge.setText(self._tr("event_log.badge_rules", "Sigma-Lite: {count}", count=0))
            self.evlog_rules_badge.hide()
            self.evlog_perm_banner.hide()
            return

        lang = self._i18n.language if self._i18n is not None else "tr"
        c_by_ch = report.counts_by_channel or {}
        self.evlog_sys_badge.setText(self._tr("event_log.badge_system", "System: {count}", count=c_by_ch.get("System", 0)))
        self.evlog_ps_badge.setText(
            self._tr("event_log.badge_powershell", "PowerShell: {count}", count=c_by_ch.get("PowerShell", 0))
        )
        self.evlog_sec_badge.setText(self._tr("event_log.badge_security", "Security: {count}", count=c_by_ch.get("Security", 0)))
        self.evlog_high_badge.setText(
            self._tr("event_log.badge_high_risk", "Yüksek Risk: {count}", count=report.high_risk_count)
        )
        self.evlog_sysmon_badge.setText(
            self._tr("event_log.badge_sysmon", "Sysmon: {count}", count=c_by_ch.get("Sysmon", 0))
        )
        self.evlog_sysmon_badge.setVisible(bool(getattr(report, "sysmon_available", False)))
        self.evlog_obf_badge.setText(
            self._tr(
                "event_log.badge_obfuscated_ps",
                "Gizlenmiş PS: {count}",
                count=int(getattr(report, "obfuscated_ps_count", 0) or 0),
            )
        )
        rules_cnt = int(getattr(report, "custom_rule_matches_count", 0) or 0)
        self.evlog_rules_badge.setText(self._tr("event_log.badge_rules", "Sigma-Lite: {count}", count=rules_cnt))
        self.evlog_rules_badge.setVisible(rules_cnt > 0)

        self.evlog_perm_label.setText(
            self._tr(
                "event_log.perm_denied_banner",
                "Bilgi: Security günlüğü standart kullanıcı yetkisi nedeniyle okunamadı (UAC istenmedi). System ve PowerShell günlükleri özetlendi.",
            )
        )
        self.evlog_perm_banner.setVisible(bool(report.security_permission_denied))

        status_text = self._tr(
            "event_log.status_done",
            "Son tarama: {time} · Toplam {total} olay · {high} yüksek riskli bulgu",
            time=format_timestamp_tr(report.collected_at),
            total=report.total_events,
            high=report.high_risk_count,
        )
        self.evlog_status_label.setText(status_text)

        det_lines = report.deterministic_summary_en if lang == "en" else report.deterministic_summary_tr
        clean_det = [f"• {sanitize_ui_text(line, max_len=260)}" for line in det_lines if line]
        self.evlog_det_label.setText("\n".join(clean_det) or self._tr("common.none", "—"))

        was_sorting = self.evlog_table.isSortingEnabled()
        self.evlog_table.blockSignals(True)
        self.evlog_table.setUpdatesEnabled(False)
        self.evlog_table.setSortingEnabled(False)
        try:
            self.evlog_table.setRowCount(len(report.events))
            for idx, ev in enumerate(report.events):
                ts_safe = sanitize_ui_text(format_timestamp_tr(ev.timestamp), max_len=40) or "—"
                ch_safe = sanitize_ui_text(ev.channel, max_len=24) or "—"
                sev_lbl = risk_level_label_tr(ev.severity, lang=lang)
                prov_safe = sanitize_ui_text(ev.provider, max_len=80) or "—"
                decoded_raw = str(getattr(ev, "decoded_preview", "") or "").strip()
                if decoded_raw:
                    decoded_prefix = self._tr("event_log.decoded_prefix", "Çözülen")
                    decoded_safe = sanitize_ui_text(decoded_raw, max_len=240)
                    base_part = sanitize_ui_text(ev.risk_reason or ev.message_preview, max_len=140)
                    summary_safe = f"{base_part} · [{decoded_prefix}] {decoded_safe}" if base_part else f"[{decoded_prefix}] {decoded_safe}"
                else:
                    summary_raw = f"{ev.risk_reason} · {ev.message_preview}" if ev.risk_reason else ev.message_preview
                    summary_safe = sanitize_ui_text(summary_raw, max_len=260) or "—"
                matched_rules = tuple(getattr(ev, "matched_rules", ()) or ())
                if matched_rules:
                    rule_prefix = self._tr("event_log.rule_prefix", "Kural")
                    r_tags = ", ".join(
                        f"{m.get('rule_id', '')} ({m.get('mitre_technique')})"
                        if m.get("mitre_technique")
                        else str(m.get("rule_id", ""))
                        for m in matched_rules[:3]
                        if isinstance(m, dict) and m.get("rule_id")
                    )
                    if r_tags and r_tags not in summary_safe:
                        summary_safe = f"[{rule_prefix}: {sanitize_ui_text(r_tags, max_len=100)}] {summary_safe}"

                self.evlog_table.setItem(idx, 0, QTableWidgetItem(ts_safe))
                self.evlog_table.setItem(idx, 1, QTableWidgetItem(ch_safe))
                self.evlog_table.setItem(idx, 2, QTableWidgetItem(str(ev.event_id)))
                self.evlog_table.setItem(idx, 3, QTableWidgetItem(sev_lbl))

                prov_item = QTableWidgetItem(elide_text(prov_safe, 28))
                prov_item.setToolTip(plain_tooltip_text(prov_safe))
                self.evlog_table.setItem(idx, 4, prov_item)

                sum_item = QTableWidgetItem(elide_text(summary_safe, 72))
                sum_item.setToolTip(plain_tooltip_text(summary_safe))
                self.evlog_table.setItem(idx, 5, sum_item)
        finally:
            self.evlog_table.setSortingEnabled(was_sorting)
            self.evlog_table.setUpdatesEnabled(True)
            self.evlog_table.blockSignals(False)

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate EndpointPage (Inventory, Network Hunter & Event Log) while preserving scan results."""
        self._i18n = i18n
        # Tab 0: System Inventory & Security Posture
        self.inv_title_label.setText(i18n.tr("endpoint.title"))
        self.inv_subtitle_label.setText(i18n.tr("endpoint.subtitle"))
        self.mask_host_check.setText(escape_qt_mnemonic(i18n.tr("endpoint.check_mask_host")))
        self.scan_button.setText(escape_qt_mnemonic(i18n.tr("endpoint.btn_scan")))
        self.posture_title_label.setText(i18n.tr("endpoint.posture_title"))
        self.sections_title_label.setText(i18n.tr("endpoint.sections_title"))
        self.cve_title_label.setText(i18n.tr("endpoint.cve_title"))
        self.sections_table.setHorizontalHeaderLabels([
            i18n.tr("endpoint.col_area"),
            i18n.tr("endpoint.col_status"),
            i18n.tr("endpoint.col_summary"),
            i18n.tr("endpoint.col_source"),
        ])
        self.cve_table.setHorizontalHeaderLabels([
            i18n.tr("endpoint.col_software"),
            i18n.tr("endpoint.col_version"),
            i18n.tr("endpoint.col_cve"),
            i18n.tr("endpoint.col_cvss"),
            i18n.tr("endpoint.col_kev"),
            i18n.tr("endpoint.col_confidence"),
        ])
        if self._last_report is None:
            self.status_hint.setText(i18n.tr("endpoint.status_ready"))
            self.posture_label.setText(i18n.tr("endpoint.posture_empty"))
            self.cve_meta_label.setText(i18n.tr("endpoint.cve_meta_waiting"))
            self.cve_warning_label.setText(i18n.tr("endpoint.cve_warning"))
        else:
            self._render_report()

        self.workspace_tabs.setTabText(0, escape_qt_mnemonic(i18n.tr("net_hunter.tab_inventory")))
        self.workspace_tabs.setTabText(1, escape_qt_mnemonic(i18n.tr("net_hunter.tab_net_hunter")))
        self.workspace_tabs.setTabText(2, escape_qt_mnemonic(i18n.tr("event_log.tab_title")))
        self.workspace_tabs.setTabText(3, escape_qt_mnemonic(i18n.tr("exposure_hunter.tab_title")))
        self._retranslate_exposure_tab(i18n)
        self.net_title_label.setText(i18n.tr("net_hunter.title"))
        self.net_subtitle_label.setText(i18n.tr("net_hunter.subtitle"))
        self.net_hunt_button.setText(escape_qt_mnemonic(i18n.tr("net_hunter.btn_scan")))
        self._net_filter_buttons["ALL"].setText(escape_qt_mnemonic(i18n.tr("net_hunter.filter_all")))
        self._net_filter_buttons["EXTERNAL"].setText(escape_qt_mnemonic(i18n.tr("net_hunter.filter_external")))
        self._net_filter_buttons["MATCHED"].setText(escape_qt_mnemonic(i18n.tr("net_hunter.filter_matched")))
        self.net_table.setHorizontalHeaderLabels([
            i18n.tr("net_hunter.col_process"),
            i18n.tr("net_hunter.col_pid"),
            i18n.tr("net_hunter.col_state"),
            i18n.tr("net_hunter.col_local"),
            i18n.tr("net_hunter.col_remote"),
            i18n.tr("net_hunter.col_path"),
            i18n.tr("net_hunter.col_intel"),
        ])
        if self._last_net_report is not None:
            self._render_net_hunt_report()
        else:
            self.net_status_label.setText(i18n.tr("net_hunter.status_ready"))
            self._render_net_hunt_report()

        # PAKET 3F Event Log tab retranslation (preserves loaded report, perm banner & LLM output)
        self.evlog_title_label.setText(i18n.tr("event_log.title"))
        self.evlog_subtitle_label.setText(i18n.tr("event_log.subtitle"))
        self.evlog_scan_button.setText(escape_qt_mnemonic(i18n.tr("event_log.btn_scan")))
        self.evlog_llm_button.setText(escape_qt_mnemonic(i18n.tr("event_log.btn_llm")))
        self.evlog_det_title.setText(i18n.tr("event_log.det_section"))
        self.evlog_llm_title.setText(i18n.tr("event_log.llm_section"))
        self.evlog_events_title.setText(i18n.tr("event_log.events_section"))
        self.evlog_perm_label.setText(i18n.tr("event_log.perm_denied_banner"))
        self.evlog_table.setHorizontalHeaderLabels([
            i18n.tr("event_log.col_time"),
            i18n.tr("event_log.col_channel"),
            i18n.tr("event_log.col_event_id"),
            i18n.tr("event_log.col_severity"),
            i18n.tr("event_log.col_provider"),
            i18n.tr("event_log.col_summary"),
        ])
        if self._last_evlog_report is not None:
            self._render_event_log_report()
            if self._last_evlog_llm is not None:
                is_ok = bool(self._last_evlog_llm.ok and not self._last_evlog_llm.offline_fallback)
                self._restore_event_log_status(llm_done=is_ok, llm_error=not is_ok)
        else:
            self.evlog_status_label.setText(i18n.tr("event_log.status_ready"))
            self.evlog_det_label.setText(i18n.tr("event_log.det_empty"))
            self._render_event_log_report()
        self._render_event_log_llm()

    def set_busy(self, busy: bool, message: str = "") -> None:
        self.scan_button.setEnabled(not busy)
        if busy:
            self.progress_bar.show()
            self.status_hint.setText(message or "Salt okunur Windows envanteri ve güvenlik durumu arka planda toplanıyor…")
        else:
            self.progress_bar.hide()

    def show_report(self, report_raw: Any) -> None:
        """Accept an EndpointHealthReport (or dict) and display all sections and CVE matches."""
        self._last_report = {
            "masked": report_raw.to_dict(mask_sensitive=True) if hasattr(report_raw, "to_dict") else dict(report_raw),
            "unmasked": report_raw.to_dict(mask_sensitive=False) if hasattr(report_raw, "to_dict") else dict(report_raw),
        }
        self._render_report()

    def _summarize_section_data(self, key: str, sec: dict[str, Any]) -> str:
        if sec.get("status") != "collected":
            return str(sec.get("message_tr") or "Veri toplanamadı")
        data = sec.get("data")
        if key == "os_info" and isinstance(data, dict):
            return f"{data.get('product_name','')} {data.get('display_version','')} (Build {data.get('full_build','')})"
        if key == "computer_name":
            return str(data or "—")
        if key == "cpu_info" and isinstance(data, dict):
            return f"{data.get('model','')} · {data.get('logical_cores','?')} mantıksal çekirdek"
        if key == "memory_info" and isinstance(data, dict):
            return (
                f"Toplam {data.get('total_gb','?')} GB · Kullanılan %{data.get('used_percent','?')} · "
                f"Boş {data.get('available_gb','?')} GB"
            )
        if key == "disks" and isinstance(data, list):
            return ", ".join(f"{d.get('drive')} {d.get('free_gb')}/{d.get('total_gb')} GB boş" for d in data[:4])
        if key == "network_adapters" and isinstance(data, list):
            parts = []
            for a in data[:3]:
                name = elide_text(str(a.get("name", "")), 26)
                ips = a.get("ip_addresses") or a.get("ips") or []
                if isinstance(ips, list) and ips:
                    ip_str = elide_text(str(ips[0]), 24)
                    parts.append(f"{name} [{ip_str}]")
                else:
                    parts.append(name)
            return elide_text(f"{len(data)} adaptör (" + ", ".join(parts) + ")", 96)
        if key == "running_processes" and isinstance(data, list):
            return f"{len(data)} süreç örneklendi" + (" (sınırlandı)" if sec.get("truncated") else "")
        if key == "installed_software" and isinstance(data, dict):
            return f"{data.get('count', 0)} kurulu yazılım (salt okunur kayıt defteri)"
        if key == "defender" and isinstance(data, dict):
            rt = "Aktif" if data.get("realtime_protection_enabled") else "Kapalı/Bilinmiyor"
            return f"Gerçek zamanlı koruma: {rt} · İmza yaşı: {data.get('signature_age_days', '?')} gün"
        if key == "firewall" and isinstance(data, dict):
            profs = data.get("profiles") or []
            return ", ".join(f"{p.get('name')}: {'Açık' if p.get('enabled') else 'Kapalı'}" for p in profs)
        if key == "windows_update" and isinstance(data, dict):
            last_install = format_timestamp_tr(str(data.get("last_install_success_time") or ""))
            return f"Son kurulum: {last_install} · Örneklenen HotFix: {data.get('hotfix_count_sampled', 0)}"
        return str(data)[:120]

    def _render_report(self) -> None:
        if not self._last_report:
            return
        lang = self._i18n.language if self._i18n is not None else "tr"
        is_en = str(lang).lower().startswith("en")
        status_map = _STATUS_EN if is_en else _STATUS_TR
        section_map = _SECTION_LABELS_EN if is_en else _SECTION_LABELS

        rep = self._last_report["masked"] if self.mask_host_check.isChecked() else self._last_report["unmasked"]
        comp_key = str(rep.get("completeness_status", ""))
        comp_label = {
            "complete": self._tr("endpoint.comp_complete", "Tam (11/11)"),
            "partial": self._tr("endpoint.comp_partial", "Kısmi"),
            "insufficient_data": self._tr("endpoint.comp_insufficient", "Yetersiz Veri"),
        }.get(comp_key, comp_key)
        self.status_hint.setText(
            self._tr(
                "endpoint.status_done",
                "Son tarama: {time} · Tamlık: {completeness}",
                time=format_timestamp_tr(str(rep.get("generated_at") or "")),
                completeness=comp_label,
            )
        )

        findings = rep.get("posture_findings_tr") or []
        disclaimer = str(rep.get("disclaimer_tr") or "").strip()
        lines = [f"• {f}" for f in findings] or [
            f"• {self._tr('endpoint.posture_clean', 'Salt okunur denetim tamamlandı; belirgin yapılandırma uyarısı görülmedi.')}"
        ]
        if disclaimer:
            warn_prefix = self._tr("endpoint.warning_prefix", "Uyarı")
            lines.append(f"{warn_prefix}: {disclaimer}")
        self.posture_label.setText("\n".join(lines))

        inv = rep.get("inventory") or {}
        sec = rep.get("windows_security") or {}
        ordered_keys = (
            "os_info", "computer_name", "cpu_info", "memory_info", "disks",
            "network_adapters", "running_processes", "installed_software",
            "defender", "firewall", "windows_update",
        )
        self.sections_table.setRowCount(0)
        for key in ordered_keys:
            section = inv.get(key) if key in inv else sec.get(key)
            if not isinstance(section, dict):
                continue
            row = self.sections_table.rowCount()
            self.sections_table.insertRow(row)
            st_label = status_map.get(str(section.get("status", "")), str(section.get("status", "")))
            self.sections_table.setItem(row, 0, QTableWidgetItem(section_map.get(key, key)))
            self.sections_table.setItem(row, 1, QTableWidgetItem(st_label))
            summary_text = self._summarize_section_data(key, section)
            summary_item = QTableWidgetItem(elide_text(summary_text, 110))
            if len(summary_text) > 110:
                summary_item.setToolTip(plain_tooltip_text(summary_text))
            self.sections_table.setItem(row, 2, summary_item)
            self.sections_table.setItem(row, 3, QTableWidgetItem(str(section.get("source") or "—")))

        cve_m = rep.get("cve_matching") or {}
        exact = cve_m.get("exact_version_matches") or []
        est = cve_m.get("estimated_matches") or []
        self.cve_meta_label.setText(
            self._tr(
                "endpoint.cve_meta_counts",
                "Kesin: {exact} · Tahmini: {estimated} · Önbellek: {cached} CVE",
                exact=len(exact),
                estimated=len(est),
                cached=cve_m.get("cached_cve_count", 0),
            )
        )
        if cve_m.get("warning_tr") and not is_en:
            self.cve_warning_label.setText(str(cve_m["warning_tr"]))
        else:
            self.cve_warning_label.setText(
                self._tr(
                    "endpoint.cve_warning",
                    "CPE eşleştirmesi ve CISA KEV bilgisi ön önceliklendirme içindir; tek başına cihazda kesin zafiyet kanıtı değildir.",
                )
            )

        exact_lbl = self._tr("endpoint.conf_exact", "Kesin Sürüm")
        est_lbl = self._tr("endpoint.conf_estimated", "Tahmini")
        kev_active_lbl = self._tr("endpoint.kev_active", "Aktif Sömürü")
        kev_none_lbl = self._tr("endpoint.kev_none", "Yok")
        ver_unknown_lbl = self._tr("endpoint.version_unknown", "Belirsiz")

        self.cve_table.setRowCount(0)
        for item, conf_label in [(m, exact_lbl) for m in exact] + [(m, est_lbl) for m in est]:
            row = self.cve_table.rowCount()
            self.cve_table.insertRow(row)
            cvss_str = str(item.get("cvss_score")) if item.get("cvss_score") is not None else "N/A"
            kev_str = kev_active_lbl if item.get("kev_listed") else kev_none_lbl
            self.cve_table.setItem(row, 0, QTableWidgetItem(str(item.get("software_name", ""))))
            self.cve_table.setItem(row, 1, QTableWidgetItem(str(item.get("installed_version") or ver_unknown_lbl)))
            self.cve_table.setItem(row, 2, QTableWidgetItem(str(item.get("cve_id", ""))))
            self.cve_table.setItem(row, 3, QTableWidgetItem(cvss_str))
            self.cve_table.setItem(row, 4, QTableWidgetItem(kev_str))
            self.cve_table.setItem(row, 5, QTableWidgetItem(conf_label))

    # ------------------------------------------------------------------
    # PAKET 8B: Exposed AI Port, Infostealer & Persistence Hunter Tab
    # ------------------------------------------------------------------
    def _build_exposure_hunter_tab(self) -> None:
        exp_container = QWidget()
        self.exposure_scroll.setWidget(exp_container)
        root = QVBoxLayout(exp_container)
        root.setContentsMargins(24, 12, 24, 24)
        root.setSpacing(12)

        self.exposure_controls_card = GlassCard(elevated=True)
        ctl = QVBoxLayout(self.exposure_controls_card)
        ctl.setContentsMargins(18, 14, 18, 14)
        ctl.setSpacing(10)

        head = QHBoxLayout()
        head.setSpacing(10)
        hcol = QVBoxLayout()
        hcol.setSpacing(2)
        self.exposure_title_label = QLabel("Açık AI Portu, Infostealer ve Kalıcılık Avcısı")
        self.exposure_title_label.setProperty("role", "page-title")
        hcol.addWidget(self.exposure_title_label)
        self.exposure_subtitle_label = QLabel(
            "Tamamen salt okunur denetim · 0.0.0.0 üzerinde açık Ollama/LM Studio/llama-server portlarını, "
            "infostealer komut kalıplarını ve şüpheli zamanlanmış görev / Run-RunOnce kayıtlarını tarar."
        )
        self.exposure_subtitle_label.setProperty("role", "subtitle")
        self.exposure_subtitle_label.setWordWrap(True)
        hcol.addWidget(self.exposure_subtitle_label)
        head.addLayout(hcol, 1)

        self.exposure_hunt_button = QPushButton("Salt Okunur Avı Başlat")
        self.exposure_hunt_button.setProperty("variant", "primary")
        self.exposure_hunt_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.exposure_hunt_button.setIconSize(QSize(15, 15))
        self.exposure_hunt_button.clicked.connect(self.exposure_hunt_requested.emit)
        head.addWidget(self.exposure_hunt_button)
        ctl.addLayout(head)

        pills = QHBoxLayout()
        pills.setSpacing(6)
        for fkey, flabel in (
            ("ALL", "Tümü"),
            ("exposed_ai_port", "Açık AI Portu"),
            ("infostealer", "Infostealer"),
            ("persistence", "Kalıcılık"),
        ):
            btn = QPushButton(escape_qt_mnemonic(flabel))
            btn.setProperty("variant", "pill")
            btn.setProperty("selected", "true" if fkey == "ALL" else "false")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=fkey: self._set_exposure_filter(k))
            self._exposure_filter_buttons[fkey] = btn
            pills.addWidget(btn)
        pills.addStretch(1)
        ctl.addLayout(pills)

        self.exposure_status_label = QLabel(
            "Hazır · Salt okunur av başlatıldığında açık AI portları, infostealer belirtileri ve kalıcılık kayıtları arka planda incelenir."
        )
        self.exposure_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.exposure_status_label.setProperty("role", "caption")
        self.exposure_status_label.setWordWrap(True)
        ctl.addWidget(self.exposure_status_label)
        root.addWidget(self.exposure_controls_card)

        self.exposure_table_card = GlassCard(elevated=True)
        tc = QVBoxLayout(self.exposure_table_card)
        tc.setContentsMargins(16, 14, 16, 14)
        tc.setSpacing(8)
        self.exposure_table = KalkanTableWidget(
            ["Önem", "Kategori", "Hedef", "MITRE", "Bulgu ve Önerilen Aksiyon"],
            badge_columns=(0,),
        )
        self.exposure_table.setMinimumHeight(280)
        self.exposure_table.setColumnWidth(0, 100)
        self.exposure_table.setColumnWidth(1, 145)
        self.exposure_table.setColumnWidth(2, 210)
        self.exposure_table.setColumnWidth(3, 95)
        tc.addWidget(self.exposure_table)
        root.addWidget(self.exposure_table_card, 1)

    def _set_exposure_filter(self, filter_key: str) -> None:
        self._exposure_filter = filter_key
        for k, btn in self._exposure_filter_buttons.items():
            btn.setProperty("selected", "true" if k == filter_key else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._render_exposure_hunt_report()

    def show_exposure_hunt_report(self, report: ExposurePersistenceReport) -> None:
        self._last_exposure_report = report
        self._render_exposure_hunt_report()

    def set_exposure_hunt_error(self, message: str) -> None:
        self.exposure_status_label.setText(sanitize_ui_text(message, max_len=240))

    def _exposure_category_label(self, category: str) -> str:
        mapping = {
            "exposed_ai_port": ("exposure_hunter.cat_ai", "Açık AI Portu"),
            "infostealer": ("exposure_hunter.cat_stealer", "Infostealer"),
            "persistence_task": ("exposure_hunter.cat_task", "Zamanlanmış Görev"),
            "persistence_registry": ("exposure_hunter.cat_registry", "Kayıt Defteri (Run)"),
        }
        k, d = mapping.get(category, ("", category))
        return self._tr(k, d) if k else category

    def _render_exposure_hunt_report(self) -> None:
        rep = self._last_exposure_report
        if rep is None:
            self.exposure_table.setRowCount(0)
            return
        lang = self._i18n.language if self._i18n is not None else "tr"
        is_en = str(lang).lower().startswith("en")
        ts = format_timestamp_tr(rep.collected_at)
        if rep.findings:
            self.exposure_status_label.setText(
                self._tr(
                    "exposure_hunter.status_summary",
                    "Son tarama: {time} · Açık AI Portu: {ai_exposed} (Güvenli localhost: {ai_safe}) · Infostealer: {stealer} · Kalıcılık: {persist}",
                    time=ts,
                    ai_exposed=rep.exposed_ai_count,
                    ai_safe=rep.loopback_ai_count,
                    stealer=rep.infostealer_count,
                    persist=rep.persistence_count,
                )
            )
        else:
            self.exposure_status_label.setText(
                self._tr(
                    "exposure_hunter.status_clean",
                    "Son tarama: {time} · Belirgin açık AI portu, infostealer veya kalıcılık bulgusu tespit edilmedi (Güvenli localhost AI portu: {ai_safe}).",
                    time=ts,
                    ai_safe=rep.loopback_ai_count,
                )
            )

        filtered = []
        for f in rep.findings:
            if self._exposure_filter == "ALL":
                filtered.append(f)
            elif self._exposure_filter == "persistence" and f.category.startswith("persistence_"):
                filtered.append(f)
            elif f.category == self._exposure_filter:
                filtered.append(f)

        was_sorting = self.exposure_table.isSortingEnabled()
        self.exposure_table.blockSignals(True)
        self.exposure_table.setUpdatesEnabled(False)
        self.exposure_table.setSortingEnabled(False)
        try:
            self.exposure_table.setRowCount(len(filtered))
            for idx, item in enumerate(filtered):
                sev_lbl = risk_level_label_tr(item.severity, lang=lang)
                cat_lbl = self._exposure_category_label(item.category)
                target_safe = sanitize_ui_text(item.target, max_len=90) or "—"
                mitre_safe = sanitize_ui_text(item.mitre_technique, max_len=24) or "—"
                title = item.title_en if is_en else item.title_tr
                detail = item.detail_en if is_en else item.detail_tr
                rec = item.recommendation_en if is_en else item.recommendation_tr
                full_summary = f"{title} — {detail} | {rec}"
                if item.evidence_preview:
                    full_summary = f"{full_summary} [{item.evidence_preview}]"
                sum_safe = sanitize_ui_text(full_summary, max_len=360)

                self.exposure_table.setItem(idx, 0, QTableWidgetItem(sev_lbl))
                self.exposure_table.setItem(idx, 1, QTableWidgetItem(cat_lbl))
                t_item = QTableWidgetItem(elide_text(target_safe, 38))
                t_item.setToolTip(plain_tooltip_text(target_safe))
                self.exposure_table.setItem(idx, 2, t_item)
                self.exposure_table.setItem(idx, 3, QTableWidgetItem(mitre_safe))
                s_item = QTableWidgetItem(elide_text(sum_safe, 110))
                s_item.setToolTip(plain_tooltip_text(sum_safe))
                self.exposure_table.setItem(idx, 4, s_item)
        finally:
            self.exposure_table.setSortingEnabled(was_sorting)
            self.exposure_table.setUpdatesEnabled(True)
            self.exposure_table.blockSignals(False)

    def _retranslate_exposure_tab(self, i18n: I18nManager) -> None:
        self.exposure_title_label.setText(i18n.tr("exposure_hunter.title"))
        self.exposure_subtitle_label.setText(i18n.tr("exposure_hunter.subtitle"))
        self.exposure_hunt_button.setText(escape_qt_mnemonic(i18n.tr("exposure_hunter.btn_scan")))
        self._exposure_filter_buttons["ALL"].setText(escape_qt_mnemonic(i18n.tr("exposure_hunter.filter_all")))
        self._exposure_filter_buttons["exposed_ai_port"].setText(escape_qt_mnemonic(i18n.tr("exposure_hunter.filter_ai")))
        self._exposure_filter_buttons["infostealer"].setText(escape_qt_mnemonic(i18n.tr("exposure_hunter.filter_stealer")))
        self._exposure_filter_buttons["persistence"].setText(escape_qt_mnemonic(i18n.tr("exposure_hunter.filter_persist")))
        self.exposure_table.setHorizontalHeaderLabels([
            i18n.tr("exposure_hunter.col_severity"),
            i18n.tr("exposure_hunter.col_category"),
            i18n.tr("exposure_hunter.col_target"),
            i18n.tr("exposure_hunter.col_mitre"),
            i18n.tr("exposure_hunter.col_detail"),
        ])
        if self._last_exposure_report is None:
            self.exposure_status_label.setText(i18n.tr("exposure_hunter.status_ready"))
        else:
            self._render_exposure_hunt_report()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.posture_card.apply_theme(tokens)
        self.sections_card.apply_theme(tokens)
        self.cve_card.apply_theme(tokens)
        self.sections_table.apply_theme(tokens)
        self.cve_table.apply_theme(tokens)
        self.net_controls_card.apply_theme(tokens)
        self.net_table_card.apply_theme(tokens)
        self.net_table.apply_theme(tokens)
        self.evlog_controls_card.apply_theme(tokens)
        self.evlog_det_card.apply_theme(tokens)
        self.evlog_llm_card.apply_theme(tokens)
        self.evlog_table_card.apply_theme(tokens)
        self.evlog_table.apply_theme(tokens)
        self.exposure_controls_card.apply_theme(tokens)
        self.exposure_table_card.apply_theme(tokens)
        self.exposure_table.apply_theme(tokens)
        self.scan_button.setIcon(IconRegistry.get("cpu", color="#FFFFFF", size=15))
        self.net_hunt_button.setIcon(IconRegistry.get("radar", color="#FFFFFF", size=15))
        self.evlog_scan_button.setIcon(IconRegistry.get("scroll", color="#FFFFFF", size=15))
        self.evlog_llm_button.setIcon(IconRegistry.get("sparkles", color=tokens.text_primary, size=15))
        self.exposure_hunt_button.setIcon(IconRegistry.get("shield", color="#FFFFFF", size=15))


__all__ = ["EndpointPage"]
