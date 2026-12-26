"""Threat Intelligence workspace (CVE/NVD/KEV + Offline Feeds + Threat Source Management + IOC Search)."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.helpers import (
    defang_text,
    elide_text,
    escape_qt_mnemonic,
    format_cpe_label,
    format_date_tr,
    format_timestamp_tr,
    incident_status_label_tr,
    plain_tooltip_text,
    risk_level_label_tr,
    safe_confidence_pct,
    safe_int,
    safe_tags_text,
    sanitize_ui_text,
    threat_source_description_tr,
    threat_source_type_label_tr,
    threat_verdict_label_tr,
)
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard, SafeTextView
from kalkan_ai.ui.desktop.widgets.risk_card import format_cve_html_themed

_IOC_TYPE_CHOICES: tuple[tuple[str, str], ...] = (
    ("", "Tüm Türler"),
    ("ip", "IP Adresi"),
    ("domain", "Alan Adı"),
    ("url", "URL"),
    ("sha256", "SHA-256"),
)


class CveIntelPage(QWidget):
    """Threat Intelligence workspace: NVD/KEV CVEs, Offline Feeds (CSV/STIX 2.1), and Threat Sources."""

    search_requested = Signal(str, bool, bool)  # (keyword, latest_30d, offline_only)
    refresh_requested = Signal(str, bool)  # (keyword, latest_30d) -> user-controlled force_refresh
    summarize_requested = Signal(int)

    # PAKET 2A / 2B signals (Offline Feed & Threat Source Management)
    feed_validate_requested = Signal(str)  # file_path
    feed_import_requested = Signal(str)  # file_path
    feed_import_selected = Signal(int)  # feed_import_id
    toggle_source_requested = Signal(str, bool)  # (source_key, enabled)
    manage_api_key_requested = Signal(str)  # source_key

    # PAKET 2C-2 signals (IOC Intelligence Search & Navigation)
    ioc_search_requested = Signal(str, str, int)  # (query, ioc_type, list_generation)
    ioc_result_selected = Signal(int, int)  # (indicator_id, detail_generation)
    ioc_external_enrichment_requested = Signal(int, str)  # (indicator_id, source_key)
    ioc_incident_navigation_requested = Signal(str)  # incident_id

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n = None
        self._cves: list[dict[str, Any]] = []
        self._selected_index: int = -1
        self._selected_summary: dict[str, Any] | None = None
        self._queried_cve_id: str = ""
        self._exact_match_found: bool | None = None
        self._source_mode: str = ""
        self._busy: bool = False

        # Offline feed & source management state
        self._feed_busy: bool = False
        self._validated_feed_path: str = ""
        self._feed_imports: list[dict[str, Any]] = []
        self._selected_feed_import_id: int | None = None
        self._threat_sources: list[dict[str, Any]] = []
        self._selected_source_row: int = -1

        # PAKET 2C-2: IOC Search tab state with dual-generation stale-response protection
        self._ioc_search_list_generation: int = 0
        self._ioc_search_detail_generation: int = 0
        self._ioc_search_results: list[dict[str, Any]] = []
        self._selected_ioc_indicator_id: int | None = None
        self._selected_ioc_type: str = ""
        self._ioc_search_busy: bool = False
        self._ioc_detail_busy: bool = False
        self._ioc_enrichment_busy: bool = False
        self._cache_count: int | None = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 12, 28, 22)
        root.setSpacing(12)

        head = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        self.page_title_label = QLabel("Tehdit İstihbaratı")
        self.page_title_label.setProperty("role", "page-title")
        self.page_title_label.setWordWrap(True)
        col.addWidget(self.page_title_label)
        self.page_subtitle_label = QLabel(
            "NVD/CISA KEV zafiyetleri, çevrimdışı CSV/STIX 2.1 feed içe aktarımı ve yerel istihbarat kaynak yönetimi."
        )
        self.page_subtitle_label.setProperty("role", "subtitle")
        self.page_subtitle_label.setWordWrap(True)
        col.addWidget(self.page_subtitle_label)
        head.addLayout(col, 1)

        self.cache_status_label = QLabel("Yerel önbellek: 0 kayıt")
        self.cache_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cache_status_label.setProperty("role", "caption")
        head.addWidget(self.cache_status_label)
        root.addLayout(head)

        self.intel_tabs = QTabWidget()
        self.intel_tabs.addTab(self._build_cve_tab(), escape_qt_mnemonic("CVE & NVD / KEV"))
        self.intel_tabs.addTab(self._build_offline_feed_tab(), "Çevrimdışı Feed'ler")
        self.intel_tabs.addTab(self._build_sources_tab(), "İstihbarat Kaynakları")
        self.intel_tabs.addTab(self._build_ioc_search_tab(), "IOC İstihbarat Arama")
        root.addWidget(self.intel_tabs, 1)

    # ------------------------------------------------------------------
    # Tab 0: CVE & NVD / KEV (existing API preserved 100%)
    # ------------------------------------------------------------------
    def _build_cve_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        self.search_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.search_card)
        sc_l.setContentsMargins(16, 12, 16, 12)
        sc_l.setSpacing(8)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.keyword_input = QLineEdit()
        self.keyword_input.setPlaceholderText("Ürün, üretici veya CVE ara: VMware, Windows 11, OpenSSL, CVE-2024-3094…")
        self.keyword_input.returnPressed.connect(lambda: self._emit_search(offline_only=False))
        row.addWidget(self.keyword_input, 1)

        self.search_button = QPushButton("CVE Ara")
        self.search_button.setProperty("variant", "primary")
        self.search_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.search_button.setIconSize(QSize(15, 15))
        self.search_button.clicked.connect(lambda: self._emit_search(offline_only=False))
        row.addWidget(self.search_button)
        sc_l.addLayout(row)

        # Secondary search options row prevents button clipping at compact desktop widths (1000-1100px)
        opts_row = QHBoxLayout()
        opts_row.setSpacing(10)
        self.latest_check = QCheckBox("Son 30 gün")
        opts_row.addWidget(self.latest_check)

        self.offline_button = QPushButton("Yerel Önbellekte Ara")
        self.offline_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.offline_button.clicked.connect(lambda: self._emit_search(offline_only=True))
        opts_row.addWidget(self.offline_button)

        self.refresh_button = QPushButton("NVD'den Yenile")
        self.refresh_button.setToolTip("Önbelleği atlayıp NVD API 2.0 üzerinden güncel veriyi çeker")
        self.refresh_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_button.clicked.connect(self._emit_refresh)
        opts_row.addWidget(self.refresh_button)
        opts_row.addStretch(1)
        sc_l.addLayout(opts_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        sc_l.addWidget(self.progress_bar)

        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        self.exact_match_label = QLabel("")
        self.exact_match_label.setTextFormat(Qt.TextFormat.PlainText)
        self.exact_match_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.exact_match_label.setFixedHeight(26)
        self.exact_match_label.hide()
        status_row.addWidget(self.exact_match_label)

        self.warning_banner = QFrame()
        self.warning_banner.setProperty("glass", "warning-strip")
        wb_l = QHBoxLayout(self.warning_banner)
        wb_l.setContentsMargins(12, 6, 12, 6)
        self.warning_label = QLabel("")
        self.warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.warning_label.setWordWrap(True)
        wb_l.addWidget(self.warning_label)
        self.warning_banner.hide()
        status_row.addWidget(self.warning_banner, 1)
        sc_l.addLayout(status_row)
        layout.addWidget(self.search_card)

        self.splitter = QSplitter(Qt.Orientation.Vertical)
        self.splitter.setChildrenCollapsible(False)

        self.table_card = GlassCard(elevated=True)
        tc_l = QVBoxLayout(self.table_card)
        tc_l.setContentsMargins(14, 12, 14, 12)
        self.table = KalkanTableWidget(
            ["CVE", "CVSS", "CISA KEV", "Etkilenen Ürün Sürümü", "Yayın Tarihi"],
            badge_columns=(1, 2),
        )
        self.table.setColumnWidth(0, 155)
        self.table.setColumnWidth(1, 125)
        self.table.setColumnWidth(2, 118)
        self.table.setColumnWidth(3, 340)
        self.table.cellClicked.connect(self._on_row_clicked)
        tc_l.addWidget(self.table)
        self.splitter.addWidget(self.table_card)

        self.detail_card = GlassCard(elevated=True)
        dc_l = QVBoxLayout(self.detail_card)
        dc_l.setContentsMargins(18, 14, 18, 14)
        dc_l.setSpacing(10)

        self.detail_browser = SafeTextView()
        self.detail_browser.setPlaceholderText("Detayları ve etkilenen ürünleri görmek için listeden bir CVE seçin.")
        dc_l.addWidget(self.detail_browser, 1)

        act_row = QHBoxLayout()
        self.summarize_button = QPushButton("Seçili CVE için Türkçe Risk Özeti")
        self.summarize_button.setProperty("variant", "primary")
        self.summarize_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.summarize_button.clicked.connect(self._emit_summarize)
        self.summarize_button.setEnabled(False)
        act_row.addWidget(self.summarize_button)
        act_row.addStretch(1)
        dc_l.addLayout(act_row)

        self.splitter.addWidget(self.detail_card)
        self.splitter.setStretchFactor(0, 5)
        self.splitter.setStretchFactor(1, 5)
        layout.addWidget(self.splitter, 1)

        self.cve_disclaimer_label = QLabel(
            "Ürün/sürüm araması NVD kayıtlarındaki CPE aralıklarını listeler; tek başına cihazda kesin zafiyet bulunduğunu kanıtlamaz."
        )
        self.cve_disclaimer_label.setProperty("role", "caption")
        self.cve_disclaimer_label.setWordWrap(True)
        layout.addWidget(self.cve_disclaimer_label)
        return tab

    # ------------------------------------------------------------------
    # Tab 1: Offline Threat Feeds (CSV / STIX 2.1)
    # ------------------------------------------------------------------
    def _build_offline_feed_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        self.feed_import_card = GlassCard(elevated=True)
        fic_l = QVBoxLayout(self.feed_import_card)
        fic_l.setContentsMargins(16, 12, 16, 12)
        fic_l.setSpacing(8)

        picker_row = QHBoxLayout()
        picker_row.setSpacing(8)
        self.feed_path_input = QLineEdit()
        self.feed_path_input.setReadOnly(True)
        self.feed_path_input.setPlaceholderText("Yerel CSV veya STIX 2.1 (.json) feed dosyası seçin…")
        picker_row.addWidget(self.feed_path_input, 1)

        self.feed_browse_button = QPushButton("Dosya Seç (CSV / STIX)")
        self.feed_browse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.feed_browse_button.clicked.connect(self._browse_feed_file)
        picker_row.addWidget(self.feed_browse_button)

        self.feed_import_button = QPushButton("Feed'i İçe Aktar")
        self.feed_import_button.setProperty("variant", "primary")
        self.feed_import_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.feed_import_button.setEnabled(False)
        self.feed_import_button.clicked.connect(self._emit_feed_import)
        picker_row.addWidget(self.feed_import_button)
        fic_l.addLayout(picker_row)

        self.feed_progress_bar = QProgressBar()
        self.feed_progress_bar.setRange(0, 0)
        self.feed_progress_bar.hide()
        fic_l.addWidget(self.feed_progress_bar)

        self.feed_validation_label = QLabel(
            "İçe aktarmak için yerel CSV (ioc_type, value) veya STIX 2.1 (.json) dosyası seçin. "
            "Maksimum sınırlar: 10 MB, 5.000 kayıt, JSON derinliği 12."
        )
        self.feed_validation_label.setTextFormat(Qt.TextFormat.PlainText)
        self.feed_validation_label.setProperty("role", "caption")
        self.feed_validation_label.setWordWrap(True)
        fic_l.addWidget(self.feed_validation_label)
        layout.addWidget(self.feed_import_card)

        self.feed_splitter = QSplitter(Qt.Orientation.Vertical)
        self.feed_splitter.setChildrenCollapsible(False)

        self.feed_history_card = GlassCard(elevated=True)
        fh_l = QVBoxLayout(self.feed_history_card)
        fh_l.setContentsMargins(14, 12, 14, 12)
        fh_l.setSpacing(6)
        self.feed_history_title_label = QLabel("İçe Aktarılan Feed Geçmişi")
        self.feed_history_title_label.setProperty("role", "section-title")
        fh_l.addWidget(self.feed_history_title_label)

        self.feed_imports_table = KalkanTableWidget(
            ["Feed Adı", "Format", "Kayıt", "Atlanan", "İçe Aktarma Tarihi", "Aktaran"]
        )
        self.feed_imports_table.setColumnWidth(0, 240)
        self.feed_imports_table.setColumnWidth(1, 95)
        self.feed_imports_table.setColumnWidth(2, 80)
        self.feed_imports_table.setColumnWidth(3, 85)
        self.feed_imports_table.setColumnWidth(4, 155)
        self.feed_imports_table.cellClicked.connect(self._on_feed_import_row_clicked)
        fh_l.addWidget(self.feed_imports_table)
        self.feed_splitter.addWidget(self.feed_history_card)

        self.feed_entries_card = GlassCard(elevated=True)
        fe_l = QVBoxLayout(self.feed_entries_card)
        fe_l.setContentsMargins(14, 12, 14, 12)
        fe_l.setSpacing(6)
        self.feed_entries_header = QLabel("Seçili Feed IOC Kayıtları (incelemek için yukarıdan bir feed seçin)")
        self.feed_entries_header.setTextFormat(Qt.TextFormat.PlainText)
        self.feed_entries_header.setProperty("role", "section-title")
        fe_l.addWidget(self.feed_entries_header)

        self.feed_entries_table = KalkanTableWidget(
            ["IOC Türü", "Değer", "Karar", "Güven", "Özet", "Etiketler"]
        )
        self.feed_entries_table.setColumnWidth(0, 85)
        self.feed_entries_table.setColumnWidth(1, 240)
        self.feed_entries_table.setColumnWidth(2, 95)
        self.feed_entries_table.setColumnWidth(3, 75)
        self.feed_entries_table.setColumnWidth(4, 220)
        fe_l.addWidget(self.feed_entries_table)
        self.feed_splitter.addWidget(self.feed_entries_card)

        self.feed_splitter.setStretchFactor(0, 4)
        self.feed_splitter.setStretchFactor(1, 6)
        layout.addWidget(self.feed_splitter, 1)
        return tab

    # ------------------------------------------------------------------
    # Tab 2: Threat Source Management
    # ------------------------------------------------------------------
    def _build_sources_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        self.sources_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.sources_card)
        sc_l.setContentsMargins(14, 12, 14, 12)
        sc_l.setSpacing(10)

        self.sources_table = KalkanTableWidget(
            ["Kaynak", "Tür", "Durum", "API Anahtarı", "Son Başarılı İşlem", "Son Hata", "Açıklama"]
        )
        self.sources_table.setColumnWidth(0, 150)
        self.sources_table.setColumnWidth(1, 150)
        self.sources_table.setColumnWidth(2, 85)
        self.sources_table.setColumnWidth(3, 130)
        self.sources_table.setColumnWidth(4, 135)
        self.sources_table.setColumnWidth(5, 150)
        self.sources_table.cellClicked.connect(self._on_source_row_clicked)
        sc_l.addWidget(self.sources_table, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        self.toggle_source_button = QPushButton("Seçili Kaynağı Etkinleştir / Devre Dışı Bırak")
        self.toggle_source_button.setProperty("variant", "primary")
        self.toggle_source_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_source_button.setEnabled(False)
        self.toggle_source_button.clicked.connect(self._emit_toggle_source)
        btn_row.addWidget(self.toggle_source_button)

        self.manage_api_key_button = QPushButton("API Anahtarı Yönet")
        self.manage_api_key_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.manage_api_key_button.setEnabled(False)
        self.manage_api_key_button.clicked.connect(self._emit_manage_api_key)
        btn_row.addWidget(self.manage_api_key_button)

        self.sources_note_label = QLabel(
            "Harici itibar kaynakları varsayılan olarak kapalıdır. Kaynağı devre dışı bırakmak geçmiş kayıtları veya önbelleği silmez."
        )
        self.sources_note_label.setTextFormat(Qt.TextFormat.PlainText)
        self.sources_note_label.setProperty("role", "caption")
        self.sources_note_label.setWordWrap(True)
        btn_row.addWidget(self.sources_note_label, 1)
        sc_l.addLayout(btn_row)

        layout.addWidget(self.sources_card, 1)
        return tab

    # ------------------------------------------------------------------
    # Tab 3: IOC Intelligence Search (PAKET 2C-2)
    # ------------------------------------------------------------------
    def _build_ioc_search_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.setSpacing(10)

        self.ioc_search_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.ioc_search_card)
        sc_l.setContentsMargins(16, 12, 16, 12)
        sc_l.setSpacing(8)

        search_row = QHBoxLayout()
        search_row.setSpacing(8)
        self.ioc_search_input = QLineEdit()
        self.ioc_search_input.setPlaceholderText(
            "Yerel IOC ara (IP, alan adı, URL veya SHA-256)…"
        )
        self.ioc_search_input.returnPressed.connect(self._emit_ioc_search)
        search_row.addWidget(self.ioc_search_input, 1)

        self.ioc_type_combo = QComboBox()
        for value, label in _IOC_TYPE_CHOICES:
            self.ioc_type_combo.addItem(label, value)
        self.ioc_type_combo.setMinimumWidth(130)
        search_row.addWidget(self.ioc_type_combo)

        self.ioc_search_button = QPushButton("IOC Ara")
        self.ioc_search_button.setProperty("variant", "primary")
        self.ioc_search_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ioc_search_button.setIconSize(QSize(15, 15))
        self.ioc_search_button.clicked.connect(self._emit_ioc_search)
        search_row.addWidget(self.ioc_search_button)
        sc_l.addLayout(search_row)

        self.ioc_search_progress_bar = QProgressBar()
        self.ioc_search_progress_bar.setRange(0, 0)
        self.ioc_search_progress_bar.hide()
        sc_l.addWidget(self.ioc_search_progress_bar)

        self.ioc_search_status_label = QLabel(
            "Yerel IOC veritabanında aramak için bir değer girin veya tür seçip 'IOC Ara' düğmesine tıklayın."
        )
        self.ioc_search_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_search_status_label.setProperty("role", "caption")
        self.ioc_search_status_label.setWordWrap(True)
        sc_l.addWidget(self.ioc_search_status_label)
        layout.addWidget(self.ioc_search_card)

        self.ioc_search_splitter = QSplitter(Qt.Orientation.Vertical)
        self.ioc_search_splitter.setChildrenCollapsible(False)

        self.ioc_results_card = GlassCard(elevated=True)
        rc_l = QVBoxLayout(self.ioc_results_card)
        rc_l.setContentsMargins(14, 12, 14, 12)
        rc_l.setSpacing(6)
        self.ioc_results_title_label = QLabel("IOC Arama Sonuçları")
        self.ioc_results_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_results_title_label.setProperty("role", "section-title")
        rc_l.addWidget(self.ioc_results_title_label)

        self.ioc_search_table = KalkanTableWidget(
            ["Tür", "Değer", "Görülme", "Maks. Risk", "Son Görülme"],
            badge_columns=(3,),
        )
        self.ioc_search_table.setMinimumHeight(130)
        self.ioc_search_table.setColumnWidth(0, 90)
        self.ioc_search_table.setColumnWidth(1, 340)
        self.ioc_search_table.setColumnWidth(2, 85)
        self.ioc_search_table.setColumnWidth(3, 110)
        self.ioc_search_table.itemSelectionChanged.connect(self._on_ioc_search_selection_changed)
        rc_l.addWidget(self.ioc_search_table, 1)
        self.ioc_search_splitter.addWidget(self.ioc_results_card)

        # Bottom detail area inside a QScrollArea so all 3 tables stay readable on laptop screens
        self.ioc_detail_scroll = QScrollArea()
        self.ioc_detail_scroll.setWidgetResizable(True)
        self.ioc_detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.ioc_detail_scroll.viewport().setAutoFillBackground(False)

        detail_container = QWidget()
        detail_container.setAutoFillBackground(False)
        dc_wrap = QVBoxLayout(detail_container)
        dc_wrap.setContentsMargins(0, 0, 0, 0)
        dc_wrap.setSpacing(10)

        self.ioc_detail_card = GlassCard(elevated=True)
        dc_l = QVBoxLayout(self.ioc_detail_card)
        dc_l.setContentsMargins(14, 12, 14, 12)
        dc_l.setSpacing(8)

        det_head = QHBoxLayout()
        det_head.setSpacing(8)
        self.ioc_detail_header = QLabel(
            "Seçili IOC Detayı (incelemek için arama sonuçlarından bir IOC seçin)"
        )
        self.ioc_detail_header.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_detail_header.setProperty("role", "section-title")
        self.ioc_detail_header.setWordWrap(True)
        det_head.addWidget(self.ioc_detail_header, 1)

        self.ioc_enrich_vt_button = QPushButton("VirusTotal'da Sorgula")
        self.ioc_enrich_vt_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ioc_enrich_vt_button.setEnabled(False)
        self.ioc_enrich_vt_button.clicked.connect(lambda: self._emit_ioc_external_enrichment("virustotal"))
        det_head.addWidget(self.ioc_enrich_vt_button)

        self.ioc_enrich_abuseipdb_button = QPushButton("AbuseIPDB'de Sorgula")
        self.ioc_enrich_abuseipdb_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ioc_enrich_abuseipdb_button.setEnabled(False)
        self.ioc_enrich_abuseipdb_button.clicked.connect(lambda: self._emit_ioc_external_enrichment("abuseipdb"))
        det_head.addWidget(self.ioc_enrich_abuseipdb_button)
        dc_l.addLayout(det_head)

        self.ioc_detail_progress_bar = QProgressBar()
        self.ioc_detail_progress_bar.setRange(0, 0)
        self.ioc_detail_progress_bar.hide()
        dc_l.addWidget(self.ioc_detail_progress_bar)

        self.ioc_feed_section_label = QLabel("Çevrimdışı Feed Bulguları")
        self.ioc_feed_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_feed_section_label.setProperty("role", "subtitle")
        dc_l.addWidget(self.ioc_feed_section_label)

        self.ioc_search_feed_table = KalkanTableWidget(
            ["Feed Adı", "Karar", "Güven", "Özet", "Etiketler"]
        )
        self.ioc_search_feed_table.setMinimumHeight(105)
        self.ioc_search_feed_table.setColumnWidth(0, 170)
        self.ioc_search_feed_table.setColumnWidth(1, 90)
        self.ioc_search_feed_table.setColumnWidth(2, 70)
        self.ioc_search_feed_table.setColumnWidth(3, 250)
        dc_l.addWidget(self.ioc_search_feed_table)

        self.ioc_ext_section_label = QLabel("Harici İtibar Önbelleği")
        self.ioc_ext_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_ext_section_label.setProperty("role", "subtitle")
        dc_l.addWidget(self.ioc_ext_section_label)

        self.ioc_search_external_table = KalkanTableWidget(
            ["Sağlayıcı", "Karar", "Güven", "Önbellek", "Sorgu", "Özet"]
        )
        self.ioc_search_external_table.setMinimumHeight(105)
        self.ioc_search_external_table.setColumnWidth(0, 130)
        self.ioc_search_external_table.setColumnWidth(1, 90)
        self.ioc_search_external_table.setColumnWidth(2, 70)
        self.ioc_search_external_table.setColumnWidth(3, 100)
        self.ioc_search_external_table.setColumnWidth(4, 130)
        dc_l.addWidget(self.ioc_search_external_table)

        inc_head = QHBoxLayout()
        inc_head.setSpacing(8)
        self.ioc_inc_section_label = QLabel("İlişkili Olaylar")
        self.ioc_inc_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_inc_section_label.setProperty("role", "subtitle")
        inc_head.addWidget(self.ioc_inc_section_label, 1)

        self.ioc_open_incident_button = QPushButton("Seçili Olaya Git")
        self.ioc_open_incident_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ioc_open_incident_button.setEnabled(False)
        self.ioc_open_incident_button.clicked.connect(self._emit_open_selected_incident)
        inc_head.addWidget(self.ioc_open_incident_button)
        dc_l.addLayout(inc_head)

        self.ioc_search_incidents_table = KalkanTableWidget(
            ["Olay ID", "Önem", "Durum", "Kaynak", "Özet", "Tarih"],
            badge_columns=(1, 2),
        )
        self.ioc_search_incidents_table.setMinimumHeight(110)
        self.ioc_search_incidents_table.setColumnWidth(0, 145)
        self.ioc_search_incidents_table.setColumnWidth(1, 95)
        self.ioc_search_incidents_table.setColumnWidth(2, 105)
        self.ioc_search_incidents_table.setColumnWidth(3, 130)
        self.ioc_search_incidents_table.setColumnWidth(4, 240)
        self.ioc_search_incidents_table.itemSelectionChanged.connect(self._on_ioc_incident_selection_changed)
        self.ioc_search_incidents_table.cellDoubleClicked.connect(self._on_ioc_incident_double_clicked)
        dc_l.addWidget(self.ioc_search_incidents_table)

        dc_wrap.addWidget(self.ioc_detail_card)
        self.ioc_detail_scroll.setWidget(detail_container)
        self.ioc_search_splitter.addWidget(self.ioc_detail_scroll)

        self.ioc_search_splitter.setStretchFactor(0, 4)
        self.ioc_search_splitter.setStretchFactor(1, 6)
        layout.addWidget(self.ioc_search_splitter, 1)
        return tab

    # ------------------------------------------------------------------
    # CVE Tab Public API (unchanged)
    # ------------------------------------------------------------------
    @property
    def queried_cve_id(self) -> str:
        return self._queried_cve_id

    @property
    def selected_cve_id(self) -> str:
        if 0 <= self._selected_index < len(self._cves):
            return str(self._cves[self._selected_index].get("id") or "").upper()
        return ""

    def _emit_search(self, *, offline_only: bool) -> None:
        self.search_requested.emit(self.keyword_input.text().strip(), self.latest_check.isChecked(), offline_only)

    def _emit_refresh(self) -> None:
        self.refresh_requested.emit(self.keyword_input.text().strip(), self.latest_check.isChecked())

    def _emit_summarize(self) -> None:
        if self._selected_index < 0 or self._selected_index >= len(self._cves):
            return
        if self._queried_cve_id and self.selected_cve_id != self._queried_cve_id:
            return
        self.summarize_requested.emit(self._selected_index)

    def _update_summarize_button(self) -> None:
        has_valid_selection = 0 <= self._selected_index < len(self._cves)
        if has_valid_selection and self._queried_cve_id:
            has_valid_selection = self.selected_cve_id == self._queried_cve_id
        self.summarize_button.setEnabled((not self._busy) and has_valid_selection)

    def _style_exact_badge(self) -> None:
        t = self._tokens
        if not self._queried_cve_id or self._exact_match_found is None:
            self.exact_match_label.hide()
            return
        if self._exact_match_found:
            self.exact_match_label.setText(f"Tam eşleşme bulundu: {self._queried_cve_id}")
            self.exact_match_label.setStyleSheet(
                f"background-color: {t.success_bg}; color: {t.success_fg}; border: 1px solid {t.success_border}; "
                f"border-radius: 12px; font-size: 12px; font-weight: 700; padding: 0 11px;"
            )
        else:
            self.exact_match_label.setText(f"Tam eşleşme bulunamadı: {self._queried_cve_id}")
            self.exact_match_label.setStyleSheet(
                f"background-color: {t.warning_bg}; color: {t.warning_fg}; border: 1px solid {t.warning_border}; "
                f"border-radius: 12px; font-size: 12px; font-weight: 700; padding: 0 11px;"
            )
        self.exact_match_label.show()

    def set_cache_summary(self, text: str) -> None:
        import re as _re

        m = _re.search(r"(\d+)", str(text or ""))
        if m and ("önbellek" in str(text).lower() or "cache" in str(text).lower()):
            self._cache_count = int(m.group(1))
            if self._i18n is not None:
                self.cache_status_label.setText(self._i18n.tr("cve.cache_status", count=self._cache_count))
                return
        else:
            self._cache_count = None
        self.cache_status_label.setText(text)

    def set_cves(
        self,
        records: list[dict[str, Any]],
        *,
        warning: str = "",
        queried_cve_id: str = "",
        exact_match_found: bool | None = None,
        source_mode: str = "",
    ) -> None:
        self._cves = list(records)
        self._selected_index = -1
        self._selected_summary = None
        self._queried_cve_id = (queried_cve_id or "").strip().upper()
        self._source_mode = source_mode
        if self._queried_cve_id:
            if exact_match_found is None:
                self._exact_match_found = any(
                    str(c.get("id", "")).upper() == self._queried_cve_id for c in self._cves
                )
            else:
                self._exact_match_found = bool(exact_match_found)
        else:
            self._exact_match_found = None

        self._style_exact_badge()

        if warning:
            self.warning_label.setText(warning)
            self.warning_banner.show()
        else:
            self.warning_label.setText("")
            self.warning_banner.hide()

        self.table.clearSelection()
        self.table.setRowCount(len(self._cves))
        for row, cve in enumerate(self._cves):
            cvss = cve.get("cvss") or {}
            score_val = cvss.get("score")
            ver_val = str(cvss.get("version") or "").strip()
            rec_status = str(cve.get("record_status") or "ACTIVE").upper()
            if rec_status == "REJECTED":
                score_str = "REDDEDİLDİ"
            elif score_val is not None and ver_val:
                score_str = f"{score_val} (v{ver_val})"
            elif score_val is not None:
                score_str = f"{score_val}"
            else:
                score_str = "N/A"
            kev_label = "Aktif Sömürü" if (cve.get("kev") or cve.get("kev_listed")) else "Yok"
            products = cve.get("affected_products") or []
            pretty_prods = [format_cpe_label(p) for p in products[:2] if format_cpe_label(p)]
            raw_prods = [str(p.get("criteria", "")) for p in products[:2] if isinstance(p, dict) and p.get("criteria")]
            prod_label = elide_text("; ".join(pretty_prods), 62) if pretty_prods else "NVD kaydında belirtilmemiş"
            pub = format_date_tr(str(cve.get("published") or ""))
            for col, val in enumerate((str(cve.get("id", "")), score_str, kev_label, prod_label, pub)):
                item = QTableWidgetItem(val)
                if col == 3 and raw_prods:
                    item.setToolTip(plain_tooltip_text("\n".join(raw_prods)))
                self.table.setItem(row, col, item)

        if self._queried_cve_id:
            exact_idx = next(
                (i for i, c in enumerate(self._cves) if str(c.get("id", "")).upper() == self._queried_cve_id),
                -1,
            )
            if exact_idx >= 0:
                self.table.selectRow(exact_idx)
                self._on_row_clicked(exact_idx, 0)
            else:
                self.detail_browser.clear()
                self.detail_browser.setPlaceholderText(
                    f"{self._queried_cve_id} için tam eşleşme bulunamadı. "
                    "Yanlış kayıt üzerinden özet üretilmesini önlemek için otomatik seçim yapılmadı."
                )
        elif self._cves:
            self.table.selectRow(0)
            self._on_row_clicked(0, 0)
        else:
            self.detail_browser.clear()
            self.detail_browser.setPlaceholderText(
                "Arama kriterine uyan CVE kaydı bulunamadı. Farklı bir anahtar kelime deneyebilir veya 'NVD'den Yenile' ile canlı sorgu yapabilirsiniz."
            )
        self._update_summarize_button()

    def _on_row_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._cves):
            self._selected_index = row
            self._selected_summary = self._cves[row].get("turkish_summary")
            self._render_detail()
            self._update_summarize_button()

    def show_summary_for_row(self, row: int, summary: dict[str, Any]) -> None:
        if 0 <= row < len(self._cves):
            self._cves[row]["turkish_summary"] = summary
            self._selected_index = row
            self._selected_summary = summary
            self._render_detail()

    def _render_detail(self) -> None:
        if 0 <= self._selected_index < len(self._cves):
            html_str = format_cve_html_themed(
                self._cves[self._selected_index],
                self._tokens,
                self._selected_summary,
            )
            self.detail_browser.setHtml(html_str)

    def set_busy(self, busy: bool) -> None:
        self._busy = bool(busy)
        self.search_button.setEnabled(not self._busy)
        self.offline_button.setEnabled(not self._busy)
        self.refresh_button.setEnabled(not self._busy)
        self._update_summarize_button()
        if self._busy:
            self.progress_bar.show()
        else:
            self.progress_bar.hide()

    # ------------------------------------------------------------------
    # Offline Feed Tab API (PAKET 2A)
    # ------------------------------------------------------------------
    def _browse_feed_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Çevrimdışı Tehdit Feed Dosyası Seç",
            "",
            "Tehdit Feed Dosyaları (*.csv *.json);;CSV (*.csv);;STIX 2.1 JSON (*.json)",
        )
        if not path:
            return
        self.select_feed_file(path)

    def select_feed_file(self, path: str) -> None:
        clean_path = (path or "").strip()
        if not clean_path:
            return
        self.feed_path_input.setText(clean_path)
        self._validated_feed_path = ""
        self.feed_import_button.setEnabled(False)
        self.feed_validation_label.setText("Feed dosyası doğrulanıyor…")
        self.feed_validate_requested.emit(clean_path)

    def _emit_feed_import(self) -> None:
        if self._validated_feed_path and not self._feed_busy:
            self.feed_import_requested.emit(self._validated_feed_path)

    def set_feed_validation_result(
        self,
        summary: dict[str, Any] | None,
        *,
        file_path: str = "",
        error: str = "",
    ) -> None:
        if error or not summary:
            self._validated_feed_path = ""
            self.feed_import_button.setEnabled(False)
            self.feed_validation_label.setText(
                f"Doğrulama başarısız: {defang_text(error or 'Geçersiz dosya.')}"
            )
            return

        valid_count = int(summary.get("valid_count") or 0)
        skipped_count = int(summary.get("skipped_count") or 0)
        dup_count = int(summary.get("duplicate_count") or 0)
        unsup_count = int(summary.get("unsupported_pattern_count") or 0)
        fmt = str(summary.get("feed_format") or "")
        file_name = defang_text(str(summary.get("file_name") or ""))

        parts = [
            f"Doğrulama tamamlandı ({fmt}): {file_name}",
            f"Geçerli IOC: {valid_count}",
            f"Atlanan: {skipped_count}",
        ]
        if dup_count > 0:
            parts.append(f"Tekilleştirilen: {dup_count}")
        if unsup_count > 0:
            parts.append(f"Desteklenmeyen pattern: {unsup_count}")
        warnings = summary.get("warnings") or []
        text = " · ".join(parts)
        if warnings:
            text += "\n" + " ".join(defang_text(str(w)) for w in warnings)

        self.feed_validation_label.setText(text)
        if valid_count > 0 and file_path:
            self._validated_feed_path = file_path
            self.feed_import_button.setEnabled(not self._feed_busy)
        else:
            self._validated_feed_path = ""
            self.feed_import_button.setEnabled(False)

    def set_feed_busy(self, busy: bool) -> None:
        self._feed_busy = bool(busy)
        self.feed_browse_button.setEnabled(not self._feed_busy)
        self.feed_import_button.setEnabled((not self._feed_busy) and bool(self._validated_feed_path))
        if self._feed_busy:
            self.feed_progress_bar.show()
        else:
            self.feed_progress_bar.hide()

    def set_feed_imports(self, imports: list[dict[str, Any]]) -> None:
        self._feed_imports = [imp for imp in (imports or ()) if isinstance(imp, dict)]
        was_sorting = self.feed_imports_table.isSortingEnabled()
        self.feed_imports_table.blockSignals(True)
        self.feed_imports_table.setUpdatesEnabled(False)
        self.feed_imports_table.setSortingEnabled(False)
        try:
            self.feed_imports_table.setRowCount(len(self._feed_imports))
            for row, imp in enumerate(self._feed_imports):
                name_safe = sanitize_ui_text(imp.get("feed_name") or "")
                fmt = sanitize_ui_text(imp.get("feed_format") or "", max_len=24)
                rec_cnt = str(safe_int(imp.get("record_count"), 0))
                skip_cnt = str(safe_int(imp.get("skipped_count"), 0))
                ts = format_timestamp_tr(str(imp.get("imported_at") or ""))
                actor = sanitize_ui_text(imp.get("imported_by") or "", max_len=40)
                for col, val in enumerate((elide_text(name_safe, 44), fmt, rec_cnt, skip_cnt, ts, actor)):
                    item = QTableWidgetItem(val)
                    if col == 0 and name_safe:
                        item.setToolTip(plain_tooltip_text(elide_text(name_safe, 320)))
                    self.feed_imports_table.setItem(row, col, item)
        finally:
            self.feed_imports_table.setSortingEnabled(was_sorting)
            self.feed_imports_table.setUpdatesEnabled(True)
            self.feed_imports_table.blockSignals(False)

        valid_ids = {safe_int(imp.get("id"), -1) for imp in self._feed_imports}
        if self._selected_feed_import_id not in valid_ids:
            self._selected_feed_import_id = None
            self.feed_entries_table.setRowCount(0)
            self.feed_entries_header.setText(
                "Seçili Feed IOC Kayıtları (incelemek için yukarıdan bir feed seçin)"
            )

    def _on_feed_import_row_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._feed_imports):
            feed_id = safe_int(self._feed_imports[row].get("id"), 0)
            if feed_id <= 0 or feed_id == self._selected_feed_import_id:
                return
            self._selected_feed_import_id = feed_id
            feed_name = sanitize_ui_text(self._feed_imports[row].get("feed_name") or "", max_len=64)
            self.feed_entries_header.setText(f"Seçili Feed IOC Kayıtları — {feed_name}")
            self.feed_import_selected.emit(feed_id)

    def set_feed_entries(self, feed_import_id: int, entries: list[dict[str, Any]]) -> None:
        if self._selected_feed_import_id is not None and int(feed_import_id) != int(self._selected_feed_import_id):
            return
        self._selected_feed_import_id = int(feed_import_id)
        safe_entries = [e for e in (entries or ()) if isinstance(e, dict)]
        was_sorting = self.feed_entries_table.isSortingEnabled()
        self.feed_entries_table.blockSignals(True)
        self.feed_entries_table.setUpdatesEnabled(False)
        self.feed_entries_table.setSortingEnabled(False)
        try:
            self.feed_entries_table.setRowCount(len(safe_entries))
            for row, entry in enumerate(safe_entries):
                ioc_type_lower = str(entry.get("ioc_type") or "").strip().lower()
                ioc_type = ioc_type_lower.upper()
                val_defanged = sanitize_ui_text(
                    entry.get("value_norm") or "",
                    defang_all_dots=(ioc_type_lower in {"domain", "url"}),
                )
                verdict_tr = threat_verdict_label_tr(str(entry.get("verdict") or ""))
                conf = safe_confidence_pct(entry.get("confidence"))
                summary_defanged = sanitize_ui_text(entry.get("summary") or "—")
                tags_str = safe_tags_text(entry.get("tags"))
                vals = (
                    ioc_type,
                    elide_text(val_defanged, 52),
                    verdict_tr,
                    conf,
                    elide_text(summary_defanged, 48),
                    elide_text(tags_str, 36),
                )
                tooltips = (
                    "",
                    val_defanged,
                    "",
                    "",
                    summary_defanged,
                    tags_str,
                )
                for col, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if tooltips[col] and tooltips[col] != "—":
                        item.setToolTip(plain_tooltip_text(elide_text(tooltips[col], 320)))
                    self.feed_entries_table.setItem(row, col, item)
        finally:
            self.feed_entries_table.setSortingEnabled(was_sorting)
            self.feed_entries_table.setUpdatesEnabled(True)
            self.feed_entries_table.blockSignals(False)

    # ------------------------------------------------------------------
    # Threat Sources Tab API (PAKET 2A)
    # ------------------------------------------------------------------
    def set_threat_sources(self, sources: list[dict[str, Any]]) -> None:
        self._threat_sources = [s for s in (sources or ()) if isinstance(s, dict)]
        self._selected_source_row = -1
        self.toggle_source_button.setEnabled(False)
        self.manage_api_key_button.setEnabled(False)
        was_sorting = self.sources_table.isSortingEnabled()
        self.sources_table.blockSignals(True)
        self.sources_table.setUpdatesEnabled(False)
        self.sources_table.setSortingEnabled(False)
        try:
            self.sources_table.setRowCount(len(self._threat_sources))
            for row, src in enumerate(self._threat_sources):
                name = sanitize_ui_text(src.get("display_name") or src.get("source_key") or "", max_len=48)
                stype = threat_source_type_label_tr(str(src.get("source_type") or ""))
                enabled = bool(src.get("enabled", False))
                status_str = "Etkin" if enabled else "Devre Dışı"
                requires_key = bool(src.get("requires_api_key", False))
                key_status = (
                    sanitize_ui_text(src.get("api_key_status") or "Ayarlanmamış", max_len=36)
                    if requires_key
                    else "Gerekmez"
                )
                last_ok = format_timestamp_tr(str(src.get("last_success_at") or ""))
                err_raw = sanitize_ui_text(src.get("last_error_summary") or "")
                err_disp = elide_text(err_raw, 36) if err_raw else "—"
                desc = threat_source_description_tr(
                    str(src.get("source_key") or ""),
                    str(src.get("source_type") or ""),
                )
                vals = (name, stype, status_str, key_status, last_ok, err_disp, elide_text(desc, 64))
                for col, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if col == 5 and err_raw:
                        item.setToolTip(plain_tooltip_text(elide_text(err_raw, 320)))
                    elif col == 6:
                        item.setToolTip(plain_tooltip_text(desc))
                    self.sources_table.setItem(row, col, item)
        finally:
            self.sources_table.setSortingEnabled(was_sorting)
            self.sources_table.setUpdatesEnabled(True)
            self.sources_table.blockSignals(False)

    def _on_source_row_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._threat_sources):
            self._selected_source_row = row
            src = self._threat_sources[row]
            enabled = bool(src.get("enabled", False))
            self.toggle_source_button.setText(
                "Seçili Kaynağı Devre Dışı Bırak" if enabled else "Seçili Kaynağı Etkinleştir"
            )
            self.toggle_source_button.setEnabled(True)
            self.manage_api_key_button.setEnabled(bool(src.get("requires_api_key", False)))

    def _emit_toggle_source(self) -> None:
        if 0 <= self._selected_source_row < len(self._threat_sources):
            src = self._threat_sources[self._selected_source_row]
            source_key = str(src.get("source_key") or "")
            new_enabled = not bool(src.get("enabled", False))
            if source_key:
                self.toggle_source_requested.emit(source_key, new_enabled)

    def _emit_manage_api_key(self) -> None:
        if 0 <= self._selected_source_row < len(self._threat_sources):
            src = self._threat_sources[self._selected_source_row]
            source_key = str(src.get("source_key") or "")
            if source_key and bool(src.get("requires_api_key", False)):
                self.manage_api_key_requested.emit(source_key)

    # ------------------------------------------------------------------
    # IOC Intelligence Search Tab API (PAKET 2C-2)
    # ------------------------------------------------------------------
    @property
    def current_ioc_search_list_generation(self) -> int:
        return self._ioc_search_list_generation

    @property
    def current_ioc_search_detail_generation(self) -> int:
        return self._ioc_search_detail_generation

    @property
    def selected_ioc_indicator_id(self) -> int | None:
        return self._selected_ioc_indicator_id

    def _update_ioc_enrichment_buttons(self) -> None:
        has_ind = self._selected_ioc_indicator_id is not None and self._selected_ioc_indicator_id > 0
        self.ioc_enrich_vt_button.setEnabled((not self._ioc_enrichment_busy) and has_ind)
        is_ip = self._selected_ioc_type == "ip"
        self.ioc_enrich_abuseipdb_button.setEnabled((not self._ioc_enrichment_busy) and has_ind and is_ip)
        if has_ind and not is_ip:
            self.ioc_enrich_abuseipdb_button.setToolTip(
                plain_tooltip_text("AbuseIPDB yalnızca IP adreslerini destekler.")
            )
        else:
            self.ioc_enrich_abuseipdb_button.setToolTip("")

    def _clear_ioc_search_detail(self) -> None:
        self._selected_ioc_indicator_id = None
        self._selected_ioc_type = ""
        self._ioc_search_detail_generation += 1
        self._update_ioc_enrichment_buttons()
        self.ioc_open_incident_button.setEnabled(False)
        self.ioc_detail_header.setText(
            "Seçili IOC Detayı (incelemek için arama sonuçlarından bir IOC seçin)"
        )
        for tbl in (
            self.ioc_search_feed_table,
            self.ioc_search_external_table,
            self.ioc_search_incidents_table,
        ):
            tbl.blockSignals(True)
            try:
                tbl.setRowCount(0)
            finally:
                tbl.blockSignals(False)

    def reset_ioc_search(self) -> None:
        """Reset Tab 3 IOC search results and detail panel cleanly (e.g. Demo Mode switch)."""
        self._ioc_search_list_generation += 1
        self._ioc_search_results = []
        self._clear_ioc_search_detail()
        self.ioc_search_table.blockSignals(True)
        try:
            self.ioc_search_table.clearSelection()
            self.ioc_search_table.setRowCount(0)
        finally:
            self.ioc_search_table.blockSignals(False)
        self.ioc_search_status_label.setText(
            "Aramak için bir IOC değeri girin veya tüm yerel IOC'leri listelemek için Ara'ya tıklayın."
        )

    def _emit_ioc_search(self) -> None:
        query = self.ioc_search_input.text().strip()
        ioc_type = str(self.ioc_type_combo.currentData() or "").strip().lower()
        self._ioc_search_list_generation += 1
        self._clear_ioc_search_detail()
        self.ioc_search_status_label.setText("Yerel IOC kayıtları aranıyor…")
        self.ioc_search_requested.emit(query, ioc_type, self._ioc_search_list_generation)

    def set_ioc_search_busy(self, busy: bool) -> None:
        self._ioc_search_busy = bool(busy)
        if self._ioc_search_busy:
            self.ioc_search_progress_bar.show()
        else:
            self.ioc_search_progress_bar.hide()

    def set_ioc_detail_busy(self, busy: bool) -> None:
        self._ioc_detail_busy = bool(busy)
        if self._ioc_detail_busy:
            self.ioc_detail_progress_bar.show()
        else:
            self.ioc_detail_progress_bar.hide()

    def set_ioc_enrichment_busy(self, busy: bool) -> None:
        self._ioc_enrichment_busy = bool(busy)
        self._update_ioc_enrichment_buttons()

    def set_ioc_search_error(
        self,
        message: str,
        *,
        request_generation: int | None = None,
    ) -> None:
        """Update Tab 3 status label on async search failure if generation still matches."""
        if (
            request_generation is not None
            and int(request_generation) != int(self._ioc_search_list_generation)
        ):
            return
        safe_msg = sanitize_ui_text(message, max_len=140) or "Beklenmeyen hata."
        self.ioc_search_status_label.setText(f"Arama başarısız: {safe_msg}")

    def set_ioc_detail_error(
        self,
        indicator_id: int,
        message: str,
        *,
        request_generation: int | None = None,
    ) -> None:
        """Update Tab 3 detail header on async detail failure if indicator and generation still match."""
        if self._selected_ioc_indicator_id is None:
            return
        if int(indicator_id) != int(self._selected_ioc_indicator_id):
            return
        if (
            request_generation is not None
            and int(request_generation) != int(self._ioc_search_detail_generation)
        ):
            return
        safe_msg = sanitize_ui_text(message, max_len=140) or "Detay yüklenemedi."
        self.ioc_detail_header.setText(f"IOC detayı yüklenemedi: {safe_msg}")

    def set_ioc_search_results(
        self,
        results: list[dict[str, Any]],
        *,
        request_generation: int | None = None,
        query: str = "",
    ) -> None:
        """Populate IOC search results table while rejecting stale generation responses."""
        if (
            request_generation is not None
            and int(request_generation) != int(self._ioc_search_list_generation)
        ):
            return

        self._ioc_search_results = [r for r in (results or ()) if isinstance(r, dict)]
        self._clear_ioc_search_detail()

        was_sorting = self.ioc_search_table.isSortingEnabled()
        self.ioc_search_table.blockSignals(True)
        self.ioc_search_table.setUpdatesEnabled(False)
        self.ioc_search_table.setSortingEnabled(False)
        try:
            self.ioc_search_table.clearSelection()
            self.ioc_search_table.setRowCount(len(self._ioc_search_results))
            for row, rec in enumerate(self._ioc_search_results):
                ind_id = safe_int(rec.get("id"), 0)
                ioc_type_lower = str(rec.get("ioc_type") or "").strip().lower()
                ioc_type = ioc_type_lower.upper()
                val_safe = sanitize_ui_text(
                    rec.get("value_norm") or "",
                    defang_all_dots=(ioc_type_lower in {"domain", "url"}),
                )
                val_cell = elide_text(val_safe, 64)
                seen_str = str(safe_int(rec.get("seen_count"), 0))
                risk_tr = risk_level_label_tr(str(rec.get("max_risk_level") or "SAFE"))
                last_seen = format_timestamp_tr(str(rec.get("last_seen") or ""))

                type_item = QTableWidgetItem(ioc_type)
                type_item.setData(Qt.ItemDataRole.UserRole, ind_id)
                self.ioc_search_table.setItem(row, 0, type_item)

                val_item = QTableWidgetItem(val_cell)
                if val_safe:
                    val_item.setToolTip(plain_tooltip_text(elide_text(val_safe, 320)))
                self.ioc_search_table.setItem(row, 1, val_item)
                self.ioc_search_table.setItem(row, 2, QTableWidgetItem(seen_str))
                self.ioc_search_table.setItem(row, 3, QTableWidgetItem(risk_tr))
                self.ioc_search_table.setItem(row, 4, QTableWidgetItem(last_seen))
        finally:
            self.ioc_search_table.setSortingEnabled(was_sorting)
            self.ioc_search_table.setUpdatesEnabled(True)
            self.ioc_search_table.blockSignals(False)

        safe_q = sanitize_ui_text(query, max_len=64)
        if self._ioc_search_results:
            suffix = f" (sorgu: '{safe_q}')" if safe_q else ""
            self.ioc_search_status_label.setText(
                f"{len(self._ioc_search_results)} IOC kaydı bulundu{suffix}. Detay için bir satır seçin."
            )
        else:
            suffix = f" ('{safe_q}')" if safe_q else ""
            self.ioc_search_status_label.setText(f"Arama kriterine uyan yerel IOC kaydı bulunamadı{suffix}.")

    def _on_ioc_search_selection_changed(self) -> None:
        row = self.ioc_search_table.currentRow()
        if row < 0 or row >= len(self._ioc_search_results):
            if self._selected_ioc_indicator_id is not None:
                self._clear_ioc_search_detail()
            return
        item = self.ioc_search_table.item(row, 0)
        if item is None or item.data(Qt.ItemDataRole.UserRole) is None:
            return
        ind_id = safe_int(item.data(Qt.ItemDataRole.UserRole), 0)
        if ind_id <= 0 or ind_id == self._selected_ioc_indicator_id:
            return

        rec = next((r for r in self._ioc_search_results if safe_int(r.get("id"), 0) == ind_id), None)
        ioc_type = str((rec or {}).get("ioc_type") or "").strip().lower()
        val_disp = sanitize_ui_text(
            (rec or {}).get("value_norm") or "",
            max_len=84,
            defang_all_dots=(ioc_type in {"domain", "url"}),
        )

        self._clear_ioc_search_detail()
        self._selected_ioc_indicator_id = ind_id
        self._selected_ioc_type = ioc_type
        self.ioc_detail_header.setText(f"Seçili IOC Detayı: {val_disp} ({ioc_type.upper()})")
        self._update_ioc_enrichment_buttons()
        self.ioc_result_selected.emit(ind_id, self._ioc_search_detail_generation)

    def set_ioc_search_detail(
        self,
        indicator_id: int,
        *,
        offline_feed_entries: list[dict[str, Any]],
        external_enrichments: list[dict[str, Any]],
        linked_incidents: list[dict[str, Any]],
        request_generation: int | None = None,
    ) -> None:
        """Render separated offline feeds, external cache, and linked incidents for the selected IOC."""
        if self._selected_ioc_indicator_id is None:
            return
        if int(indicator_id) != int(self._selected_ioc_indicator_id):
            return
        if (
            request_generation is not None
            and int(request_generation) != int(self._ioc_search_detail_generation)
        ):
            return

        feed_rows = [e for e in (offline_feed_entries or ()) if isinstance(e, dict)]
        ext_rows = [e for e in (external_enrichments or ()) if isinstance(e, dict)]
        inc_rows = [i for i in (linked_incidents or ()) if isinstance(i, dict)]

        # 1. Offline feed entries
        was_sort = self.ioc_search_feed_table.isSortingEnabled()
        self.ioc_search_feed_table.blockSignals(True)
        self.ioc_search_feed_table.setUpdatesEnabled(False)
        self.ioc_search_feed_table.setSortingEnabled(False)
        try:
            self.ioc_search_feed_table.setRowCount(len(feed_rows))
            for row, entry in enumerate(feed_rows):
                fname = sanitize_ui_text(entry.get("feed_name") or "")
                verdict = threat_verdict_label_tr(str(entry.get("verdict") or ""))
                conf = safe_confidence_pct(entry.get("confidence"))
                summ = sanitize_ui_text(entry.get("summary") or "—")
                tags_safe = safe_tags_text(entry.get("tags"))
                vals = (elide_text(fname, 36), verdict, conf, elide_text(summ, 56), elide_text(tags_safe, 36))
                tips = (fname, "", "", summ, tags_safe)
                for col, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if tips[col] and tips[col] != "—":
                        item.setToolTip(plain_tooltip_text(elide_text(tips[col], 320)))
                    self.ioc_search_feed_table.setItem(row, col, item)
        finally:
            self.ioc_search_feed_table.setSortingEnabled(was_sort)
            self.ioc_search_feed_table.setUpdatesEnabled(True)
            self.ioc_search_feed_table.blockSignals(False)

        # 2. External reputation cache
        was_sort = self.ioc_search_external_table.isSortingEnabled()
        self.ioc_search_external_table.blockSignals(True)
        self.ioc_search_external_table.setUpdatesEnabled(False)
        self.ioc_search_external_table.setSortingEnabled(False)
        try:
            self.ioc_search_external_table.setRowCount(len(ext_rows))
            for row, enr in enumerate(ext_rows):
                pname = sanitize_ui_text(enr.get("display_name") or enr.get("source_key") or "")
                verdict = threat_verdict_label_tr(str(enr.get("verdict") or ""))
                conf = safe_confidence_pct(enr.get("confidence"))
                cache_lbl = "Eski Önbellek" if bool(enr.get("is_stale", False)) else "Güncel"
                ts = format_timestamp_tr(str(enr.get("updated_at") or enr.get("queried_at") or ""))
                summ = sanitize_ui_text(enr.get("summary") or "—")
                vals = (elide_text(pname, 28), verdict, conf, cache_lbl, ts, elide_text(summ, 56))
                for col, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if col == 5 and summ and summ != "—":
                        item.setToolTip(plain_tooltip_text(elide_text(summ, 320)))
                    self.ioc_search_external_table.setItem(row, col, item)
        finally:
            self.ioc_search_external_table.setSortingEnabled(was_sort)
            self.ioc_search_external_table.setUpdatesEnabled(True)
            self.ioc_search_external_table.blockSignals(False)

        # 3. Linked incidents (real DB incident_id stored in UserRole on col 0)
        was_sort = self.ioc_search_incidents_table.isSortingEnabled()
        self.ioc_search_incidents_table.blockSignals(True)
        self.ioc_search_incidents_table.setUpdatesEnabled(False)
        self.ioc_search_incidents_table.setSortingEnabled(False)
        try:
            self.ioc_search_incidents_table.clearSelection()
            self.ioc_search_incidents_table.setRowCount(len(inc_rows))
            for row, inc in enumerate(inc_rows):
                inc_id = str(inc.get("id") or "").strip()
                risk_tr = risk_level_label_tr(str(inc.get("risk_level") or ""))
                status_tr = incident_status_label_tr(str(inc.get("status_code") or inc.get("status") or ""))
                source_safe = sanitize_ui_text(inc.get("source") or "")
                summ_safe = sanitize_ui_text(inc.get("summary") or "—")
                ts = format_timestamp_tr(str(inc.get("created_at") or ""))

                id_item = QTableWidgetItem(sanitize_ui_text(inc_id, max_len=48))
                id_item.setData(Qt.ItemDataRole.UserRole, inc_id)
                self.ioc_search_incidents_table.setItem(row, 0, id_item)
                self.ioc_search_incidents_table.setItem(row, 1, QTableWidgetItem(risk_tr))
                self.ioc_search_incidents_table.setItem(row, 2, QTableWidgetItem(status_tr))

                src_item = QTableWidgetItem(elide_text(source_safe, 28))
                if source_safe:
                    src_item.setToolTip(plain_tooltip_text(elide_text(source_safe, 200)))
                self.ioc_search_incidents_table.setItem(row, 3, src_item)

                sum_item = QTableWidgetItem(elide_text(summ_safe, 56))
                if summ_safe and summ_safe != "—":
                    sum_item.setToolTip(plain_tooltip_text(elide_text(summ_safe, 320)))
                self.ioc_search_incidents_table.setItem(row, 4, sum_item)
                self.ioc_search_incidents_table.setItem(row, 5, QTableWidgetItem(ts))
        finally:
            self.ioc_search_incidents_table.setSortingEnabled(was_sort)
            self.ioc_search_incidents_table.setUpdatesEnabled(True)
            self.ioc_search_incidents_table.blockSignals(False)

        self.ioc_open_incident_button.setEnabled(False)

    def _selected_linked_incident_id(self) -> str:
        row = self.ioc_search_incidents_table.currentRow()
        if row < 0 or row >= self.ioc_search_incidents_table.rowCount():
            return ""
        item = self.ioc_search_incidents_table.item(row, 0)
        return str(item.data(Qt.ItemDataRole.UserRole) or "").strip() if item is not None else ""

    def _on_ioc_incident_selection_changed(self) -> None:
        self.ioc_open_incident_button.setEnabled(bool(self._selected_linked_incident_id()))

    def _on_ioc_incident_double_clicked(self, row: int, _col: int) -> None:
        item = self.ioc_search_incidents_table.item(row, 0)
        inc_id = str(item.data(Qt.ItemDataRole.UserRole) or "").strip() if item is not None else ""
        if inc_id:
            self.ioc_incident_navigation_requested.emit(inc_id)

    def _emit_open_selected_incident(self) -> None:
        inc_id = self._selected_linked_incident_id()
        if inc_id:
            self.ioc_incident_navigation_requested.emit(inc_id)

    def _emit_ioc_external_enrichment(self, source_key: str) -> None:
        if self._selected_ioc_indicator_id and not self._ioc_enrichment_busy:
            self.ioc_external_enrichment_requested.emit(int(self._selected_ioc_indicator_id), source_key)

    def retranslate_ui(self, i18n) -> None:
        """Retranslate all 4 Threat Intelligence tabs while preserving loaded CVEs, feeds, sources & IOC results."""
        self._i18n = i18n
        self.page_title_label.setText(i18n.tr("cve.title"))
        self.page_subtitle_label.setText(i18n.tr("cve.subtitle"))
        if self._cache_count is not None:
            self.cache_status_label.setText(i18n.tr("cve.cache_status", count=self._cache_count))
        self.intel_tabs.setTabText(0, escape_qt_mnemonic(i18n.tr("cve.tab_cve")))
        self.intel_tabs.setTabText(1, escape_qt_mnemonic(i18n.tr("cve.tab_feeds")))
        self.intel_tabs.setTabText(2, escape_qt_mnemonic(i18n.tr("cve.tab_sources")))
        self.intel_tabs.setTabText(3, escape_qt_mnemonic(i18n.tr("cve.tab_ioc")))

        # Tab 0: CVE & NVD / KEV
        self.keyword_input.setPlaceholderText(i18n.tr("cve.keyword_placeholder"))
        self.latest_check.setText(escape_qt_mnemonic(i18n.tr("cve.check_latest")))
        self.offline_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_offline")))
        self.refresh_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_refresh")))
        self.search_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_search")))
        self.table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_cve"),
            i18n.tr("cve.col_cvss"),
            i18n.tr("cve.col_kev"),
            i18n.tr("cve.col_affected"),
            i18n.tr("cve.col_published"),
        ])
        self.detail_browser.setPlaceholderText(i18n.tr("cve.detail_placeholder"))
        self.summarize_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_summarize")))
        self.cve_disclaimer_label.setText(i18n.tr("cve.disclaimer"))

        # Tab 1: Offline Feeds
        self.feed_path_input.setPlaceholderText(i18n.tr("cve.feed_path_placeholder"))
        self.feed_browse_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_browse_feed")))
        self.feed_import_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_import_feed")))
        if not self._validated_feed_path:
            self.feed_validation_label.setText(i18n.tr("cve.feed_validation_hint"))
        self.feed_history_title_label.setText(i18n.tr("cve.feed_history_title"))
        self.feed_imports_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_feed_name"),
            i18n.tr("cve.col_format"),
            i18n.tr("cve.col_records"),
            i18n.tr("cve.col_skipped"),
            i18n.tr("cve.col_imported_at"),
            i18n.tr("cve.col_imported_by"),
        ])
        if self._selected_feed_import_id is None:
            self.feed_entries_header.setText(i18n.tr("cve.feed_entries_header"))
        self.feed_entries_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_ioc_type"),
            i18n.tr("cve.col_value"),
            i18n.tr("alerts.col_verdict"),
            i18n.tr("cve.col_confidence"),
            i18n.tr("cve.col_summary"),
            i18n.tr("cve.col_tags"),
        ])

        # Tab 2: Threat Sources
        self.sources_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_source"),
            i18n.tr("cve.col_type"),
            i18n.tr("cve.col_status"),
            i18n.tr("cve.col_api_key"),
            i18n.tr("cve.col_last_ok"),
            i18n.tr("cve.col_last_err"),
            i18n.tr("cve.col_desc"),
        ])
        self.toggle_source_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_toggle_source")))
        self.manage_api_key_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_manage_key")))
        self.sources_note_label.setText(i18n.tr("cve.sources_note"))

        # Tab 3: IOC Intelligence Search
        self.ioc_search_input.setPlaceholderText(i18n.tr("cve.ioc_placeholder"))
        self.ioc_search_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_ioc_search")))
        type_key_map = {
            "": "cve.ioc_type_all",
            "ip": "cve.ioc_type_ip",
            "domain": "cve.ioc_type_domain",
            "url": "cve.ioc_type_url",
            "sha256": "cve.ioc_type_sha256",
        }
        self.ioc_type_combo.blockSignals(True)
        try:
            for idx in range(self.ioc_type_combo.count()):
                val = str(self.ioc_type_combo.itemData(idx) or "")
                k = type_key_map.get(val)
                if k:
                    self.ioc_type_combo.setItemText(idx, i18n.tr(k))
        finally:
            self.ioc_type_combo.blockSignals(False)

        if not self._ioc_search_results:
            self.ioc_search_status_label.setText(i18n.tr("cve.ioc_status_empty"))
        self.ioc_results_title_label.setText(i18n.tr("cve.ioc_results_title"))
        self.ioc_search_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_type"),
            i18n.tr("cve.col_value"),
            i18n.tr("cve.col_seen"),
            i18n.tr("cve.col_max_risk"),
            i18n.tr("cve.col_last_seen"),
        ])
        if self._selected_ioc_indicator_id is None:
            self.ioc_detail_header.setText(i18n.tr("cve.ioc_detail_header"))
        self.ioc_enrich_vt_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_ioc_vt")))
        self.ioc_enrich_abuseipdb_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_ioc_abuse")))
        self.ioc_feed_section_label.setText(i18n.tr("cve.ioc_feed_section"))
        self.ioc_search_feed_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_feed_name"),
            i18n.tr("alerts.col_verdict"),
            i18n.tr("cve.col_confidence"),
            i18n.tr("cve.col_summary"),
            i18n.tr("cve.col_tags"),
        ])
        self.ioc_ext_section_label.setText(i18n.tr("cve.ioc_ext_section"))
        self.ioc_search_external_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_provider"),
            i18n.tr("alerts.col_verdict"),
            i18n.tr("cve.col_confidence"),
            i18n.tr("cve.col_cache"),
            i18n.tr("cve.col_queried"),
            i18n.tr("cve.col_summary"),
        ])
        self.ioc_inc_section_label.setText(i18n.tr("cve.ioc_inc_section"))
        self.ioc_open_incident_button.setText(escape_qt_mnemonic(i18n.tr("cve.btn_ioc_open_inc")))
        self.ioc_search_incidents_table.setHorizontalHeaderLabels([
            i18n.tr("cve.col_inc_id"),
            i18n.tr("cve.col_severity"),
            i18n.tr("cve.col_status"),
            i18n.tr("cve.col_source"),
            i18n.tr("cve.col_summary"),
            i18n.tr("cve.col_date"),
        ])

    # ------------------------------------------------------------------
    # Theme
    # ------------------------------------------------------------------
    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.search_card.apply_theme(tokens)
        self.table_card.apply_theme(tokens)
        self.detail_card.apply_theme(tokens)
        self.table.apply_theme(tokens)
        self.feed_import_card.apply_theme(tokens)
        self.feed_history_card.apply_theme(tokens)
        self.feed_entries_card.apply_theme(tokens)
        self.feed_imports_table.apply_theme(tokens)
        self.feed_entries_table.apply_theme(tokens)
        self.sources_card.apply_theme(tokens)
        self.sources_table.apply_theme(tokens)
        self.ioc_search_card.apply_theme(tokens)
        self.ioc_results_card.apply_theme(tokens)
        self.ioc_detail_card.apply_theme(tokens)
        self.ioc_search_table.apply_theme(tokens)
        self.ioc_search_feed_table.apply_theme(tokens)
        self.ioc_search_external_table.apply_theme(tokens)
        self.ioc_search_incidents_table.apply_theme(tokens)
        self.warning_label.setStyleSheet(f"color: {tokens.warning_fg}; font-size: 12.5px; background: transparent;")
        self._style_exact_badge()
        self.search_button.setIcon(IconRegistry.get("search", color="#FFFFFF", size=15))
        self.ioc_search_button.setIcon(IconRegistry.get("search", color="#FFFFFF", size=15))
        self.refresh_button.setIcon(IconRegistry.get("refresh", color=tokens.text_secondary, size=14))
        self._render_detail()


__all__ = ["CveIntelPage"]
