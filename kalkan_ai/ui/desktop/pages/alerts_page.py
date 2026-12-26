"""Alert & Incident Center page with status filter pills, QSplitter master-detail, and allowlist actions."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.services.timeline_correlator import CorrelatedTimeline, TimelineCorrelator
from kalkan_ai.engines.incident_graph import GraphData, IncidentGraphBuilder
from kalkan_ai.engines.mitre_mapper import MitrePlaybookMapper
from kalkan_ai.reporting.case_bundle_exporter import (
    CaseBundleExporter,
    sanitize_archive_filename,
    verify_case_bundle_zip,
)
from kalkan_ai.reporting.incident_report_exporter import IncidentReportData, IncidentReportExporter
from kalkan_ai.reporting.stix_exporter import Stix21Exporter
from kalkan_ai.ui.desktop.helpers import (
    association_origin_label_tr,
    association_relation_label_tr,
    association_status_label_tr,
    audit_action_label_tr,
    case_priority_label_tr,
    case_status_label_tr,
    defang_text,
    elide_text,
    escape_qt_mnemonic,
    format_timestamp_tr,
    incident_status_label_tr,
    localize_incident_source,
    matches_search_query,
    plain_tooltip_text,
    risk_level_label_tr,
    risk_search_aliases,
    safe_confidence_pct,
    sanitize_ui_text,
    threat_verdict_label_tr,
)
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard
from kalkan_ai.ui.desktop.widgets.incident_graph_view import IncidentGraphView
from kalkan_ai.ui.desktop.widgets.mitre_playbook_panel import MitrePlaybookPanel
from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard

_FILTER_STATES: tuple[tuple[str, str], ...] = (
    ("ALL", "Tümü"),
    ("NEW", "Yeni"),
    ("INVESTIGATING", "İnceleniyor"),
    ("RESOLVED", "Çözüldü"),
    ("FALSE_POSITIVE", "Yanlış Alarm"),
)

_CASE_STATUS_OPTIONS: tuple[tuple[str, str], ...] = (
    ("open", "case.status_open"),
    ("investigating", "case.status_investigating"),
    ("contained", "case.status_contained"),
    ("closed", "case.status_closed"),
    ("false_positive", "case.status_false_positive"),
)

_CASE_PRIORITY_OPTIONS: tuple[tuple[str, str], ...] = (
    ("low", "case.priority_low"),
    ("medium", "case.priority_medium"),
    ("high", "case.priority_high"),
    ("critical", "case.priority_critical"),
)


class AlertsPage(QWidget):
    """Master-detail SOC Incident & Alert Center connected to IncidentManager & Allowlist."""

    acknowledge_requested = Signal(str)
    resolve_requested = Signal(str)
    acknowledge_all_requested = Signal()
    mark_safe_requested = Signal(str)
    manage_allowlist_requested = Signal()
    incident_selected = Signal(str)
    review_evidence_requested = Signal(str, int, bool)
    confirm_cve_impact_requested = Signal(str, str)
    add_note_requested = Signal(str, str)
    delete_note_requested = Signal(str, int)
    case_update_requested = Signal(str, str, str, str)  # incident_id, case_status, case_priority, case_tags_csv
    add_tag_requested = Signal(str, str)
    remove_tag_requested = Signal(str, str)
    add_task_requested = Signal(str, str)
    toggle_task_requested = Signal(int, bool)
    ioc_intel_requested = Signal(int)
    external_enrichment_requested = Signal(int, str)
    playbook_step_toggled = Signal(str, str, str, bool)  # incident_id, technique_id, step_id, completed
    export_feedback = Signal(str, str)  # message, level

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._selected_indicator_id: int | None = None
        self._selected_indicator_type: str = ""
        self._intel_generation: int = 0
        self._enrichment_busy: bool = False
        self._tokens = LIGHT_TOKENS
        self._i18n: I18nManager | None = None
        self._mitre_mapper = MitrePlaybookMapper()
        self._graph_builder = IncidentGraphBuilder()
        self._report_exporter = IncidentReportExporter()
        self._stix_exporter = Stix21Exporter()
        self._case_bundle_exporter = CaseBundleExporter(
            stix_exporter=self._stix_exporter,
            report_exporter=self._report_exporter,
        )
        self._demo_mode: bool = False
        self._last_ioc_links: list[dict[str, Any]] = []
        self._last_cve_links: list[dict[str, Any]] = []
        self._last_audit_logs: list[dict[str, Any]] = []
        self._last_tags: list[dict[str, Any]] = []
        self._last_tasks: list[dict[str, Any]] = []
        self._last_case_audit_log: list[dict[str, Any]] = []
        self._last_mitre_matches: list[Any] = []
        self._last_graph_data: GraphData | None = None
        self._last_timeline: CorrelatedTimeline | None = None
        self._last_notes: list[dict[str, Any]] = []
        self._records: list[dict[str, Any]] = []
        self._active_filter = "ALL"
        self._active_case_status_filter = ""
        self._active_case_priority_filter = ""
        self._selected_record_id: str = ""
        self._selected_evidence: tuple[str, int] | None = None
        self._selected_evidence_other_ids: list[str] = []
        self._selected_evidence_cve_id: str = ""
        self._filter_buttons: dict[str, QPushButton] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 8, 24, 14)
        root.setSpacing(8)

        # Two-row responsive header prevents subtitle clipping by buttons at ~1000-1100px
        head_top = QHBoxLayout()
        head_top.setSpacing(10)
        self.title_label = QLabel("Uyarı Merkezi ve Olay Yönetimi")
        self.title_label.setProperty("role", "page-title")
        self.title_label.setWordWrap(True)
        head_top.addWidget(self.title_label, 1)

        self.manage_allowlist_btn = QPushButton("Beyaz Listeyi Yönet")
        self.manage_allowlist_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.manage_allowlist_btn.clicked.connect(self.manage_allowlist_requested.emit)
        head_top.addWidget(self.manage_allowlist_btn)

        self.ack_all_btn = QPushButton("Tümünü İnceleniyor İşaretle")
        self.ack_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ack_all_btn.clicked.connect(self.acknowledge_all_requested.emit)
        head_top.addWidget(self.ack_all_btn)
        root.addLayout(head_top)

        self.subtitle_label = QLabel(
            "Şüpheli ve yüksek riskli tespitler gerekçeleri, korelasyon bağlantıları ve durum geçişleriyle burada izlenir."
        )
        self.subtitle_label.setProperty("role", "subtitle")
        self.subtitle_label.setWordWrap(True)
        root.addWidget(self.subtitle_label)

        # Search + Case Filters (row 1) & Status Filter Pills (row 2) for clean layout at 980x660
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        self._search_debounce_timer = QTimer(self)
        self._search_debounce_timer.setSingleShot(True)
        self._search_debounce_timer.setInterval(200)
        self._search_debounce_timer.timeout.connect(self._render_table)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Uyarılarda ara (ID, kaynak, özet, risk)…")
        self.search_input.textChanged.connect(self._schedule_search_render)
        self.search_input.returnPressed.connect(self._flush_search_render)
        filter_row.addWidget(self.search_input, 1)

        self.case_status_filter_combo = QComboBox()
        self.case_status_filter_combo.setMinimumWidth(115)
        self.case_status_filter_combo.addItem("Vaka: Tümü", "")
        for code, _key in _CASE_STATUS_OPTIONS:
            self.case_status_filter_combo.addItem(case_status_label_tr(code, lang="tr"), code)
        self.case_status_filter_combo.currentIndexChanged.connect(self._on_case_filters_changed)
        filter_row.addWidget(self.case_status_filter_combo)

        self.case_priority_filter_combo = QComboBox()
        self.case_priority_filter_combo.setMinimumWidth(115)
        self.case_priority_filter_combo.addItem("Öncelik: Tümü", "")
        for code, _key in _CASE_PRIORITY_OPTIONS:
            self.case_priority_filter_combo.addItem(case_priority_label_tr(code, lang="tr"), code)
        self.case_priority_filter_combo.currentIndexChanged.connect(self._on_case_filters_changed)
        filter_row.addWidget(self.case_priority_filter_combo)
        root.addLayout(filter_row)

        pills_row = QHBoxLayout()
        pills_row.setSpacing(6)
        for key, label in _FILTER_STATES:
            btn = QPushButton(label)
            btn.setProperty("variant", "pill")
            btn.setProperty("selected", "true" if key == "ALL" else "false")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=key: self._set_filter(k))
            self._filter_buttons[key] = btn
            pills_row.addWidget(btn)
        pills_row.addStretch(1)
        root.addLayout(pills_row)

        # Responsive Master-Detail Splitter (user-draggable vertical handle)
        self.splitter = QSplitter(Qt.Orientation.Vertical)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(6)

        self.table_card = GlassCard(elevated=True)
        self.table_card.setMinimumHeight(200)
        tc_l = QVBoxLayout(self.table_card)
        tc_l.setContentsMargins(14, 12, 14, 12)
        self.table = KalkanTableWidget(
            ["Zaman", "Önem", "Kaynak", "Özet", "Durum", "Öncelik"],
            badge_columns=(1, 4, 5),
        )
        self.table.setMinimumHeight(170)
        hdr = self.table.horizontalHeader()
        hdr.setStretchLastSection(False)
        hdr.setMinimumSectionSize(76)
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setColumnWidth(2, 138)
        self.table.cellClicked.connect(self._on_row_clicked)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        tc_l.addWidget(self.table)
        self.splitter.addWidget(self.table_card)

        detail_wrap = QWidget()
        dw_l = QVBoxLayout(detail_wrap)
        dw_l.setContentsMargins(0, 4, 0, 0)
        dw_l.setSpacing(6)

        self.detail_tabs = QTabWidget()
        self.detail_tabs.setUsesScrollButtons(False)

        self.detail_card = RiskResultCard(
            empty_badge="OLAY SEÇİLMEDİ",
            empty_title="Detayları ve durum geçişlerini yönetmek için listeden bir olay seçin.",
            empty_placeholder="Bir olay seçildiğinde teknik analiz, korelasyon bağlantıları ve analist notları burada görünür.",
        )
        self.detail_tabs.addTab(self.detail_card, escape_qt_mnemonic("Özet"))

        # Tab 2: IOC & CVE Evidence Associations + Explicit Analyst Review (scrollable container prevents vertical crushing)
        self.evidence_scroll = QScrollArea()
        self.evidence_scroll.setWidgetResizable(True)
        self.evidence_scroll.setFrameShape(QFrame.Shape.NoFrame)
        evidence_tab = QWidget()
        ev_l = QVBoxLayout(evidence_tab)
        ev_l.setContentsMargins(6, 6, 6, 6)
        ev_l.setSpacing(8)

        self.ioc_section_label = QLabel("İlişkili IOC Kanıtları")
        self.ioc_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_section_label.setProperty("role", "subtitle")
        ev_l.addWidget(self.ioc_section_label)

        self.ioc_evidence_table = KalkanTableWidget(
            ["IOC", "İlişki", "Köken", "Güven", "Durum", "Çoklu Olay", "Kanıt Özeti"],
            badge_columns=(4,),
        )
        self.ioc_evidence_table.setMinimumHeight(135)
        self.ioc_evidence_table.setColumnWidth(0, 175)
        self.ioc_evidence_table.setColumnWidth(1, 125)
        self.ioc_evidence_table.setColumnWidth(2, 145)
        self.ioc_evidence_table.setColumnWidth(3, 88)
        self.ioc_evidence_table.setColumnWidth(4, 115)
        self.ioc_evidence_table.setColumnWidth(5, 115)
        self.ioc_evidence_table.setColumnWidth(6, 220)
        self.ioc_evidence_table.itemSelectionChanged.connect(self._on_ioc_evidence_selected)
        ev_l.addWidget(self.ioc_evidence_table, 1)

        # PAKET 2B: Selected IOC Threat Intelligence (Offline Feed vs External Reputation strictly separated)
        intel_head = QHBoxLayout()
        intel_head.setSpacing(8)
        self.ioc_intel_header = QLabel(
            "Seçili IOC İstihbaratı (Yerel Çevrimdışı Feed ve Harici İtibar ayrı gösterilir)"
        )
        self.ioc_intel_header.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_intel_header.setProperty("role", "subtitle")
        intel_head.addWidget(self.ioc_intel_header, 1)

        self.enrich_vt_btn = QPushButton("VirusTotal'da Sorgula")
        self.enrich_vt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.enrich_vt_btn.setEnabled(False)
        self.enrich_vt_btn.clicked.connect(lambda: self._emit_external_enrichment("virustotal"))
        intel_head.addWidget(self.enrich_vt_btn)

        self.enrich_abuseipdb_btn = QPushButton("AbuseIPDB'de Sorgula")
        self.enrich_abuseipdb_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.enrich_abuseipdb_btn.setEnabled(False)
        self.enrich_abuseipdb_btn.clicked.connect(lambda: self._emit_external_enrichment("abuseipdb"))
        intel_head.addWidget(self.enrich_abuseipdb_btn)
        ev_l.addLayout(intel_head)

        intel_row = QHBoxLayout()
        intel_row.setSpacing(8)
        self.ioc_local_feed_table = KalkanTableWidget(
            ["Çevrimdışı Feed", "Karar", "Güven", "Özet"]
        )
        self.ioc_local_feed_table.setMinimumHeight(125)
        self.ioc_local_feed_table.setMaximumHeight(165)
        self.ioc_local_feed_table.setColumnWidth(0, 125)
        self.ioc_local_feed_table.setColumnWidth(1, 80)
        self.ioc_local_feed_table.setColumnWidth(2, 82)
        intel_row.addWidget(self.ioc_local_feed_table, 1)

        self.ioc_external_enrich_table = KalkanTableWidget(
            ["Harici Sağlayıcı", "Karar", "Güven", "Önbellek", "Sorgu", "Özet"]
        )
        self.ioc_external_enrich_table.setMinimumHeight(125)
        self.ioc_external_enrich_table.setMaximumHeight(165)
        self.ioc_external_enrich_table.setColumnWidth(0, 115)
        self.ioc_external_enrich_table.setColumnWidth(1, 80)
        self.ioc_external_enrich_table.setColumnWidth(2, 82)
        self.ioc_external_enrich_table.setColumnWidth(3, 88)
        self.ioc_external_enrich_table.setColumnWidth(4, 105)
        intel_row.addWidget(self.ioc_external_enrich_table, 2)
        ev_l.addLayout(intel_row)

        self.cve_section_label = QLabel("İlişkili Yerel CVE Kanıtları")
        self.cve_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cve_section_label.setProperty("role", "subtitle")
        ev_l.addWidget(self.cve_section_label)

        self.cve_evidence_table = KalkanTableWidget(
            ["CVE ID", "CVSS / KEV", "İlişki", "Köken", "Güven", "Durum", "Sistem Etkisi", "Çoklu Olay"],
            badge_columns=(5,),
        )
        self.cve_evidence_table.setMinimumHeight(135)
        self.cve_evidence_table.setColumnWidth(0, 125)
        self.cve_evidence_table.setColumnWidth(1, 95)
        self.cve_evidence_table.setColumnWidth(2, 125)
        self.cve_evidence_table.setColumnWidth(3, 145)
        self.cve_evidence_table.setColumnWidth(4, 88)
        self.cve_evidence_table.setColumnWidth(5, 115)
        self.cve_evidence_table.setColumnWidth(6, 135)
        self.cve_evidence_table.itemSelectionChanged.connect(self._on_cve_evidence_selected)
        ev_l.addWidget(self.cve_evidence_table, 1)

        self.evidence_notice_label = QLabel(
            "Not: Metinde CVE geçmesi (CVE_TEXT_MENTION) sistemin etkilendiğini tek başına kanıtlamaz."
        )
        self.evidence_notice_label.setTextFormat(Qt.TextFormat.PlainText)
        self.evidence_notice_label.setProperty("role", "subtitle")
        self.evidence_notice_label.setWordWrap(True)
        ev_l.addWidget(self.evidence_notice_label)

        ev_foot = QHBoxLayout()
        ev_foot.setSpacing(6)
        self.approve_evidence_btn = QPushButton("Seçili Kanıtı Onayla")
        self.approve_evidence_btn.setProperty("variant", "primary")
        self.approve_evidence_btn.setStyleSheet("padding: 6px 10px;")
        self.approve_evidence_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.approve_evidence_btn.clicked.connect(lambda: self._emit_evidence_review(True))
        self.approve_evidence_btn.setEnabled(False)
        ev_foot.addWidget(self.approve_evidence_btn)

        self.reject_evidence_btn = QPushButton("Seçili Kanıtı Reddet")
        self.reject_evidence_btn.setStyleSheet("padding: 6px 10px;")
        self.reject_evidence_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reject_evidence_btn.clicked.connect(lambda: self._emit_evidence_review(False))
        self.reject_evidence_btn.setEnabled(False)
        ev_foot.addWidget(self.reject_evidence_btn)

        self.confirm_impact_btn = QPushButton("Sistem Etkisi Doğrula (CVE)")
        self.confirm_impact_btn.setStyleSheet("padding: 6px 10px;")
        self.confirm_impact_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.confirm_impact_btn.clicked.connect(self._emit_confirm_cve_impact)
        self.confirm_impact_btn.setEnabled(False)
        ev_foot.addWidget(self.confirm_impact_btn)

        self.jump_related_btn = QPushButton("İlişkili Olaya Git")
        self.jump_related_btn.setStyleSheet("padding: 6px 10px;")
        self.jump_related_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.jump_related_btn.clicked.connect(self._jump_to_related_incident)
        self.jump_related_btn.setEnabled(False)
        ev_foot.addWidget(self.jump_related_btn)
        ev_foot.addStretch(1)
        ev_l.addLayout(ev_foot)

        self.evidence_scroll.setWidget(evidence_tab)
        self.detail_tabs.addTab(self.evidence_scroll, escape_qt_mnemonic("IOC & CVE"))

        # Tab 3: Incident Audit Trail
        audit_tab = QWidget()
        au_l = QVBoxLayout(audit_tab)
        au_l.setContentsMargins(6, 6, 6, 6)
        au_l.setSpacing(6)
        self.audit_table = KalkanTableWidget(
            ["Zaman", "Aktör", "İşlem", "Ayrıntı"],
        )
        self.audit_table.setColumnWidth(0, 135)
        self.audit_table.setColumnWidth(1, 110)
        self.audit_table.setColumnWidth(2, 165)
        au_l.addWidget(self.audit_table, 1)
        self.detail_tabs.addTab(audit_tab, "Denetim Geçmişi")

        # Tab 4: PAKET 4F Case Management + Workflow (scrollable container prevents clipping at 980x660)
        self.workflow_scroll = QScrollArea()
        self.workflow_scroll.setWidgetResizable(True)
        self.workflow_scroll.setFrameShape(QFrame.Shape.NoFrame)
        workflow_tab = QWidget()
        wf_l = QVBoxLayout(workflow_tab)
        wf_l.setContentsMargins(6, 6, 6, 6)
        wf_l.setSpacing(6)

        # Case Management bar (Status, Priority, Save — clean single row)
        case_row = QHBoxLayout()
        case_row.setSpacing(6)
        self.case_status_label = QLabel("Vaka Durumu:")
        self.case_status_label.setTextFormat(Qt.TextFormat.PlainText)
        case_row.addWidget(self.case_status_label)

        self.case_status_combo = QComboBox()
        for code, _key in _CASE_STATUS_OPTIONS:
            self.case_status_combo.addItem(case_status_label_tr(code, lang="tr"), code)
        self.case_status_combo.setEnabled(False)
        case_row.addWidget(self.case_status_combo)

        self.case_priority_label = QLabel("Öncelik:")
        self.case_priority_label.setTextFormat(Qt.TextFormat.PlainText)
        case_row.addWidget(self.case_priority_label)

        self.case_priority_combo = QComboBox()
        for code, _key in _CASE_PRIORITY_OPTIONS:
            self.case_priority_combo.addItem(case_priority_label_tr(code, lang="tr"), code)
        self.case_priority_combo.setEnabled(False)
        case_row.addWidget(self.case_priority_combo)

        self.save_case_btn = QPushButton("Vaka Kaydet")
        self.save_case_btn.setProperty("variant", "primary")
        self.save_case_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.save_case_btn.clicked.connect(self._emit_case_update)
        self.save_case_btn.setEnabled(False)
        case_row.addWidget(self.save_case_btn)
        case_row.addStretch(1)
        wf_l.addLayout(case_row)

        # Structured Timestamped Analyst Notes (PAKET 4F — surfaced at top, visible without scrolling)
        self.notes_section_label = QLabel("Analist Notları")
        self.notes_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.notes_section_label.setProperty("role", "subtitle")
        wf_l.addWidget(self.notes_section_label)

        note_row = QHBoxLayout()
        note_row.setSpacing(6)
        self.note_input = QLineEdit()
        self.note_input.setPlaceholderText("Analist notu ekle…")
        note_row.addWidget(self.note_input, 1)
        self.add_note_btn = QPushButton("Not Ekle")
        self.add_note_btn.setProperty("variant", "primary")
        self.add_note_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_note_btn.clicked.connect(self._emit_add_note)
        self.add_note_btn.setEnabled(False)
        note_row.addWidget(self.add_note_btn)
        self.delete_note_btn = QPushButton("Seçili Notu Sil")
        self.delete_note_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.delete_note_btn.clicked.connect(self._emit_delete_note)
        self.delete_note_btn.setEnabled(False)
        note_row.addWidget(self.delete_note_btn)
        wf_l.addLayout(note_row)

        self.notes_table = KalkanTableWidget(["Zaman", "Analist", "Not"])
        self.notes_table.setColumnWidth(0, 130)
        self.notes_table.setColumnWidth(1, 110)
        self.notes_table.setMinimumHeight(96)
        self.notes_table.itemSelectionChanged.connect(
            lambda: self.delete_note_btn.setEnabled(bool(self._selected_record_id) and self.notes_table.currentRow() >= 0)
        )
        wf_l.addWidget(self.notes_table, 1)

        # Unified Tags section (compact case_tags CSV + structured workflow tags)
        tags_bar = QHBoxLayout()
        tags_bar.setSpacing(6)
        self.case_tags_label = QLabel("Vaka Etiketleri:")
        self.case_tags_label.setTextFormat(Qt.TextFormat.PlainText)
        tags_bar.addWidget(self.case_tags_label)

        self.case_tags_input = QLineEdit()
        self.case_tags_input.setPlaceholderText("Virgülle ayrılmış etiketler (ör. phishing, c2)…")
        self.case_tags_input.setEnabled(False)
        tags_bar.addWidget(self.case_tags_input, 1)

        self.tag_input = QLineEdit()
        self.tag_input.setPlaceholderText("Etiket ekle (ör. phishing, kritik-inceleme)…")
        tags_bar.addWidget(self.tag_input, 1)
        self.add_tag_btn = QPushButton("Etiket Ekle")
        self.add_tag_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_tag_btn.clicked.connect(self._emit_add_tag)
        self.add_tag_btn.setEnabled(False)
        tags_bar.addWidget(self.add_tag_btn)
        self.remove_tag_btn = QPushButton("Seçili Etiketi Sil")
        self.remove_tag_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_tag_btn.clicked.connect(self._emit_remove_tag)
        self.remove_tag_btn.setEnabled(False)
        tags_bar.addWidget(self.remove_tag_btn)
        wf_l.addLayout(tags_bar)

        self.tags_table = KalkanTableWidget(["Etiket", "Ekleyen", "Zaman"])
        self.tags_table.setColumnWidth(0, 160)
        self.tags_table.setColumnWidth(1, 110)
        self.tags_table.setMinimumHeight(82)
        self.tags_table.setMaximumHeight(110)
        self.tags_table.itemSelectionChanged.connect(
            lambda: self.remove_tag_btn.setEnabled(bool(self._selected_record_id) and self.tags_table.currentRow() >= 0)
        )
        wf_l.addWidget(self.tags_table)

        task_row = QHBoxLayout()
        task_row.setSpacing(6)
        self.task_input = QLineEdit()
        self.task_input.setPlaceholderText("Triyaj görevi ekle (ör. Kullanıcı oturumlarını kontrol et)…")
        task_row.addWidget(self.task_input, 1)
        self.add_task_btn = QPushButton("Görev Ekle")
        self.add_task_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.add_task_btn.clicked.connect(self._emit_add_task)
        self.add_task_btn.setEnabled(False)
        task_row.addWidget(self.add_task_btn)
        self.toggle_task_btn = QPushButton("Durumu Değiştir")
        self.toggle_task_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_task_btn.clicked.connect(self._emit_toggle_task)
        self.toggle_task_btn.setEnabled(False)
        task_row.addWidget(self.toggle_task_btn)
        wf_l.addLayout(task_row)

        self.tasks_table = KalkanTableWidget(["Durum", "Görev", "Güncelleyen", "Zaman"], badge_columns=(0,))
        self.tasks_table.setColumnWidth(0, 100)
        self.tasks_table.setColumnWidth(1, 280)
        self.tasks_table.setColumnWidth(2, 110)
        self.tasks_table.setMinimumHeight(86)
        self.tasks_table.setMaximumHeight(120)
        self.tasks_table.itemSelectionChanged.connect(
            lambda: self.toggle_task_btn.setEnabled(bool(self._selected_record_id) and self.tasks_table.currentRow() >= 0)
        )
        wf_l.addWidget(self.tasks_table)

        self.workflow_scroll.setWidget(workflow_tab)
        self.detail_tabs.addTab(self.workflow_scroll, escape_qt_mnemonic("İş Akışı & Notlar"))

        # Tab 5: PAKET 3H — MITRE ATT&CK Mapping & Interactive SOC Playbook Checklist
        self.mitre_panel = MitrePlaybookPanel(tokens=self._tokens, parent=self)
        self.mitre_panel.playbook_step_toggled.connect(self.playbook_step_toggled.emit)
        self.detail_tabs.addTab(self.mitre_panel, escape_qt_mnemonic("MITRE & Playbook"))

        # Tab 6: PAKET 3I (Relationship Graph) + PAKET 4D (Cross-Module Correlated Timeline) via full-height switcher
        graph_timeline_tab = QWidget()
        gt_l = QVBoxLayout(graph_timeline_tab)
        gt_l.setContentsMargins(6, 4, 6, 4)
        gt_l.setSpacing(4)

        gt_bar = QHBoxLayout()
        gt_bar.setSpacing(6)
        self.graph_mode_btn = QPushButton(escape_qt_mnemonic("İlişki Grafiği"))
        self.graph_mode_btn.setProperty("variant", "pill")
        self.graph_mode_btn.setProperty("selected", "true")
        self.graph_mode_btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.graph_mode_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.graph_mode_btn.clicked.connect(lambda: self.set_graph_timeline_mode(0))
        gt_bar.addWidget(self.graph_mode_btn, 0, Qt.AlignmentFlag.AlignLeft)

        self.timeline_mode_btn = QPushButton(escape_qt_mnemonic("Zaman Çizelgesi"))
        self.timeline_mode_btn.setProperty("variant", "pill")
        self.timeline_mode_btn.setProperty("selected", "false")
        self.timeline_mode_btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.timeline_mode_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.timeline_mode_btn.clicked.connect(lambda: self.set_graph_timeline_mode(1))
        gt_bar.addWidget(self.timeline_mode_btn, 0, Qt.AlignmentFlag.AlignLeft)
        gt_bar.addSpacing(8)
        self.timeline_title_label = QLabel("Zaman Çizelgesi")
        self.timeline_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.timeline_title_label.setProperty("role", "caption")
        self.timeline_title_label.hide()
        gt_bar.addWidget(self.timeline_title_label)
        self.timeline_status_label = QLabel(
            "Seçili olay için ortak gösterge üzerinden çapraz modül zaman çizelgesi kaydı bulunamadı."
        )
        self.timeline_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.timeline_status_label.setProperty("role", "caption")
        self.timeline_status_label.setWordWrap(False)
        self.timeline_status_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.timeline_status_label.hide()
        gt_bar.addWidget(self.timeline_status_label, 0)
        gt_bar.addStretch(1)
        gt_l.addLayout(gt_bar)

        self.graph_timeline_stack = QStackedWidget()
        self.graph_view = IncidentGraphView(tokens=self._tokens, parent=self)
        self.graph_view.setMinimumHeight(130)
        self.graph_timeline_stack.addWidget(self.graph_view)

        timeline_panel = QWidget()
        tl_l = QVBoxLayout(timeline_panel)
        tl_l.setContentsMargins(2, 2, 2, 2)
        tl_l.setSpacing(4)

        self.timeline_table = KalkanTableWidget(
            ["Zaman", "Kaynak Modül", "Önem", "Ortak Gösterge", "Özet"],
            badge_columns=(2,),
        )
        self.timeline_table.setMinimumHeight(90)
        self.timeline_table.setColumnWidth(0, 130)
        self.timeline_table.setColumnWidth(1, 130)
        self.timeline_table.setColumnWidth(2, 85)
        self.timeline_table.setColumnWidth(3, 170)
        tl_l.addWidget(self.timeline_table, 1)
        self.graph_timeline_stack.addWidget(timeline_panel)
        self.graph_timeline_stack.setCurrentIndex(0)
        gt_l.addWidget(self.graph_timeline_stack, 1)
        self.detail_tabs.addTab(graph_timeline_tab, escape_qt_mnemonic("İlişki Grafiği"))
        self.detail_tabs.currentChanged.connect(self._on_detail_tab_changed)

        dw_l.addWidget(self.detail_tabs, 1)
        detail_wrap.setMinimumHeight(270)

        # Single slim bottom action strip: 2 compact QMenu dropdown buttons (preserves backward-compatible action attrs)
        bottom_bar = QHBoxLayout()
        bottom_bar.setSpacing(10)

        self.status_actions_btn = QPushButton(escape_qt_mnemonic("Durum İşlemleri"))
        self.status_actions_btn.setProperty("variant", "primary")
        self.status_actions_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.status_actions_menu = QMenu(self.status_actions_btn)
        self.ack_btn = QAction(escape_qt_mnemonic("İnceleniyor İşaretle"), self.status_actions_menu)
        self.ack_btn.triggered.connect(lambda: self._emit_for_selected(self.acknowledge_requested))
        self.status_actions_menu.addAction(self.ack_btn)

        self.resolve_btn = QAction(escape_qt_mnemonic("Çözüldü Olarak Kapat"), self.status_actions_menu)
        self.resolve_btn.triggered.connect(lambda: self._emit_for_selected(self.resolve_requested))
        self.status_actions_menu.addAction(self.resolve_btn)

        self.mark_safe_btn = QAction(escape_qt_mnemonic("Yanlış Alarm / Beyaz Listeye Ekle"), self.status_actions_menu)
        self.mark_safe_btn.triggered.connect(lambda: self._emit_for_selected(self.mark_safe_requested))
        self.status_actions_menu.addAction(self.mark_safe_btn)

        self.status_actions_btn.setMenu(self.status_actions_menu)
        bottom_bar.addWidget(self.status_actions_btn)

        self.export_menu_btn = QPushButton(escape_qt_mnemonic("Dışa Aktar"))
        self.export_menu_btn.setProperty("variant", "secondary")
        self.export_menu_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_menu_btn.setEnabled(False)
        self.export_menu = QMenu(self.export_menu_btn)

        self.export_html_btn = QAction(escape_qt_mnemonic("HTML Rapor Dışa Aktar"), self.export_menu)
        self.export_html_btn.setEnabled(False)
        self.export_html_btn.triggered.connect(lambda: self.export_selected_report("html"))
        self.export_menu.addAction(self.export_html_btn)

        self.export_pdf_btn = QAction(escape_qt_mnemonic("PDF Rapor Dışa Aktar"), self.export_menu)
        self.export_pdf_btn.setEnabled(False)
        self.export_pdf_btn.triggered.connect(lambda: self.export_selected_report("pdf"))
        self.export_menu.addAction(self.export_pdf_btn)

        self.export_menu.addSeparator()

        self.export_stix_btn = QAction(escape_qt_mnemonic("STIX 2.1 JSON Dışa Aktar"), self.export_menu)
        self.export_stix_btn.setEnabled(False)
        self.export_stix_btn.triggered.connect(lambda: self.export_selected_stix())
        self.export_menu.addAction(self.export_stix_btn)

        self.export_bundle_btn = QAction(escape_qt_mnemonic("Vaka Paketi (.zip) Dışa Aktar"), self.export_menu)
        self.export_bundle_btn.setEnabled(False)
        self.export_bundle_btn.setToolTip(
            "STIX 2.1, korelasyon zaman çizelgesi, BOD 26-04 5 adımlı triyaj, birleşik şema ve MANIFEST_SHA256.json içeren çevrimdışı kanıt paketi"
        )
        self.export_bundle_btn.triggered.connect(lambda: self.export_selected_case_bundle())
        self.export_menu.addAction(self.export_bundle_btn)

        self.verify_bundle_btn = QAction(escape_qt_mnemonic("Kanıt Paketini (.zip) Doğrula"), self.export_menu)
        self.verify_bundle_btn.setEnabled(True)
        self.verify_bundle_btn.triggered.connect(lambda: self.verify_case_bundle_file())
        self.export_menu.addAction(self.verify_bundle_btn)

        self.export_menu_btn.setMenu(self.export_menu)
        bottom_bar.addWidget(self.export_menu_btn)
        bottom_bar.addStretch(1)
        dw_l.addLayout(bottom_bar)

        self.splitter.setHandleWidth(6)
        self.splitter.addWidget(detail_wrap)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setStretchFactor(1, 3)
        self.splitter.setSizes([215, 455])
        root.addWidget(self.splitter, 1)

        self.ack_all_btn.setEnabled(False)
        self._update_action_buttons(None)

    def _schedule_search_render(self) -> None:
        self._search_debounce_timer.start()

    def _flush_search_render(self) -> None:
        self._search_debounce_timer.stop()
        preserved_timeline = self._last_timeline
        self._render_table()
        if self._last_timeline is None and preserved_timeline is not None:
            self._last_timeline = preserved_timeline

    def stop_timers(self) -> None:
        """Stop pending debounce timers safely prior to close/deleteLater."""
        self._search_debounce_timer.stop()
        self.graph_view._fit_timer.stop()

    def closeEvent(self, event) -> None:  # noqa: N802
        self.stop_timers()
        super().closeEvent(event)

    def _on_case_filters_changed(self) -> None:
        self._active_case_status_filter = str(self.case_status_filter_combo.currentData() or "").strip().lower()
        self._active_case_priority_filter = str(self.case_priority_filter_combo.currentData() or "").strip().lower()
        preserved_timeline = self._last_timeline
        self._render_table()
        if self._last_timeline is None and preserved_timeline is not None:
            self._last_timeline = preserved_timeline

    def _set_filter(self, key: str) -> None:
        self._search_debounce_timer.stop()
        self._active_filter = key
        for k, btn in self._filter_buttons.items():
            btn.setProperty("selected", "true" if k == key else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        preserved_timeline = self._last_timeline
        self._render_table()
        if self._last_timeline is None and preserved_timeline is not None:
            self._last_timeline = preserved_timeline

    def set_records(self, records: list[dict[str, Any]]) -> None:
        self._search_debounce_timer.stop()
        self._records = list(records)
        counts = {"ALL": len(records), "NEW": 0, "INVESTIGATING": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0}
        for rec in records:
            st = str(rec.get("status_code", "NEW")).upper()
            if st in counts:
                counts[st] += 1
        for key, label in _FILTER_STATES:
            cnt = counts.get(key, 0)
            disp_lbl = self._tr(f"alerts.filter_{key}", label)
            self._filter_buttons[key].setText(escape_qt_mnemonic(f"{disp_lbl} ({cnt})" if cnt else disp_lbl))
        self.ack_all_btn.setEnabled(counts.get("NEW", 0) > 0)
        preserved_timeline = self._last_timeline
        self._render_table()
        if self._last_timeline is None and preserved_timeline is not None:
            self._last_timeline = preserved_timeline

    @staticmethod
    def _derive_record_case_status(rec: dict[str, Any]) -> str:
        raw = str(rec.get("case_status") or "").strip().lower()
        if raw in {"open", "investigating", "contained", "closed", "false_positive"}:
            return raw
        st = str(rec.get("status_code", "NEW")).upper()
        return {
            "NEW": "open",
            "INVESTIGATING": "investigating",
            "RESOLVED": "closed",
            "FALSE_POSITIVE": "false_positive",
        }.get(st, "open")

    @staticmethod
    def _derive_record_case_priority(rec: dict[str, Any]) -> str:
        raw = str(rec.get("case_priority") or "").strip().lower()
        if raw in {"low", "medium", "high", "critical"}:
            return raw
        lvl = str(rec.get("risk_level", "MEDIUM")).upper()
        return {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "SAFE": "low",
        }.get(lvl, "medium")

    def _render_table(self) -> None:
        query = self.search_input.text().strip()
        lang = self._i18n.language if self._i18n is not None else "tr"
        prev_selected_id = self._selected_record_id
        matched_selected_row = -1
        self.table.blockSignals(True)
        try:
            self.table.setRowCount(0)
            for rec in self._records:
                st_code = str(rec.get("status_code", "NEW")).upper()
                if self._active_filter != "ALL" and st_code != self._active_filter:
                    continue
                c_status = self._derive_record_case_status(rec)
                c_priority = self._derive_record_case_priority(rec)
                if self._active_case_status_filter and c_status != self._active_case_status_filter:
                    continue
                if self._active_case_priority_filter and c_priority != self._active_case_priority_filter:
                    continue
                risk_lvl = str(rec.get("risk_level", ""))
                risk_tr = risk_level_label_tr(risk_lvl, lang=lang)
                st_tr = case_status_label_tr(c_status, lang=lang)
                prio_tr = case_priority_label_tr(c_priority, lang=lang)
                c_tags = " ".join(str(t) for t in (rec.get("case_tags") or []))
                if query:
                    if not matches_search_query(
                        query,
                        rec.get("id", ""),
                        risk_lvl,
                        risk_tr,
                        risk_search_aliases(risk_lvl),
                        rec.get("source", ""),
                        rec.get("summary", ""),
                        st_code,
                        c_status,
                        st_tr,
                        c_priority,
                        prio_tr,
                        c_tags,
                    ):
                        continue
                row = self.table.rowCount()
                self.table.insertRow(row)
                rec_id = str(rec.get("id", ""))
                id_item = QTableWidgetItem(format_timestamp_tr(str(rec.get("created_at", ""))))
                id_item.setData(Qt.ItemDataRole.UserRole, rec_id)
                self.table.setItem(row, 0, id_item)
                self.table.setItem(row, 1, QTableWidgetItem(risk_tr))
                src_display = localize_incident_source(str(rec.get("source", "")), i18n=self._i18n, lang=lang)
                self.table.setItem(row, 2, QTableWidgetItem(src_display))
                self.table.setItem(row, 3, QTableWidgetItem(str(rec.get("summary", ""))))
                self.table.setItem(row, 4, QTableWidgetItem(st_tr))
                self.table.setItem(row, 5, QTableWidgetItem(prio_tr))
                if prev_selected_id and rec_id == prev_selected_id:
                    matched_selected_row = row

            # BUG-15 & P3-STALE-SEL: Refresh selected incident details on status update, or clear stale card.
            if matched_selected_row >= 0:
                self._selected_record_id = prev_selected_id
                self.table.selectRow(matched_selected_row)
            else:
                self._selected_record_id = ""
        finally:
            self.table.blockSignals(False)

        if matched_selected_row >= 0:
            self._render_detail_for_id(self._selected_record_id)
        else:
            self.detail_card.clear()
            self.clear_incident_evidence()
            self._update_action_buttons(None)

    def _update_action_buttons(self, status_code: str | None) -> None:
        """Enable only actions that are valid for the selected incident's current lifecycle status."""
        if not status_code:
            self.ack_btn.setEnabled(False)
            self.resolve_btn.setEnabled(False)
            self.mark_safe_btn.setEnabled(False)
            self.status_actions_btn.setEnabled(False)
            self.export_menu_btn.setEnabled(False)
            return
        st = status_code.upper()
        if st == "NEW":
            self.ack_btn.setEnabled(True)
            self.resolve_btn.setEnabled(True)
            self.mark_safe_btn.setEnabled(True)
        elif st == "INVESTIGATING":
            self.ack_btn.setEnabled(False)
            self.resolve_btn.setEnabled(True)
            self.mark_safe_btn.setEnabled(True)
        elif st in {"RESOLVED", "FALSE_POSITIVE"}:
            # Per ALLOWED_INCIDENT_TRANSITIONS, closed incidents can only reopen to INVESTIGATING first.
            self.ack_btn.setEnabled(True)
            self.resolve_btn.setEnabled(False)
            self.mark_safe_btn.setEnabled(False)
        else:
            self.ack_btn.setEnabled(False)
            self.resolve_btn.setEnabled(False)
            self.mark_safe_btn.setEnabled(False)
        self.status_actions_btn.setEnabled(
            self.ack_btn.isEnabled() or self.resolve_btn.isEnabled() or self.mark_safe_btn.isEnabled()
        )
        self.export_menu_btn.setEnabled(True)

    def _on_selection_changed(self) -> None:
        rec_id = self.selected_record_id()
        if not rec_id:
            self._selected_record_id = ""
            self.detail_card.clear()
            self.clear_incident_evidence()
            self._update_action_buttons(None)
            return
        if rec_id != self._selected_record_id:
            self._selected_record_id = rec_id
            self._render_detail_for_id(rec_id)

    def selected_record_id(self) -> str:
        row = self.table.currentRow()
        if row < 0 or row >= self.table.rowCount():
            return ""
        item = self.table.item(row, 0)
        return str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""

    def _emit_for_selected(self, sig: Signal) -> None:
        rec_id = self.selected_record_id()
        sig.emit(rec_id)

    def _render_detail_for_id(self, rec_id: str) -> None:
        rec = next((r for r in self._records if str(r.get("id", "")) == rec_id), None)
        if rec is None:
            self.detail_card.clear()
            self.clear_incident_evidence()
            self._update_action_buttons(None)
            return
        # Always clear previous incident's evidence/audit/workflow before requesting on-demand load
        self.clear_incident_evidence()
        self._update_action_buttons(str(rec.get("status_code") or "NEW"))
        self.confirm_impact_btn.setEnabled(True)
        self.add_tag_btn.setEnabled(True)
        self.add_task_btn.setEnabled(True)
        self.add_note_btn.setEnabled(True)
        self.case_status_combo.setEnabled(True)
        self.case_priority_combo.setEnabled(True)
        self.case_tags_input.setEnabled(True)
        self.save_case_btn.setEnabled(True)

        c_status = self._derive_record_case_status(rec)
        c_priority = self._derive_record_case_priority(rec)
        c_tags = list(rec.get("case_tags") or [])
        lang = self._i18n.language if self._i18n is not None else "tr"
        self.case_status_combo.blockSignals(True)
        self.case_priority_combo.blockSignals(True)
        try:
            st_idx = self.case_status_combo.findData(c_status)
            if st_idx >= 0:
                self.case_status_combo.setCurrentIndex(st_idx)
            pr_idx = self.case_priority_combo.findData(c_priority)
            if pr_idx >= 0:
                self.case_priority_combo.setCurrentIndex(pr_idx)
            self.case_tags_input.setText(", ".join(c_tags))
        finally:
            self.case_status_combo.blockSignals(False)
            self.case_priority_combo.blockSignals(False)

        related = ", ".join(rec.get("related_ids") or [])
        src_display = localize_incident_source(str(rec.get("source", "")), i18n=self._i18n, lang=lang)
        meta = (
            f"{self._tr('alerts.meta_incident', 'Olay')}: {rec.get('id')} · "
            f"{self._tr('alerts.meta_source', 'Kaynak')}: {src_display} · "
            f"{self._tr('alerts.meta_status', 'Durum')}: {incident_status_label_tr(str(rec.get('status_code', '')), lang=lang)} · "
            f"{self._tr('alerts.meta_case', 'Vaka')}: {case_status_label_tr(c_status, lang=lang)} · "
            f"{self._tr('alerts.meta_priority', 'Öncelik')}: {case_priority_label_tr(c_priority, lang=lang)}"
        )
        if c_tags:
            meta += f" · {self._tr('alerts.meta_tags', 'Etiketler')}: {', '.join(c_tags)}"
        if related:
            meta += f" · {self._tr('alerts.meta_related', 'İlişkili Olaylar')}: {related}"
        if rec.get("analyst_notes"):
            meta += f"\n{self._tr('alerts.meta_notes', 'Analist Notları')}: {rec.get('analyst_notes')}"
        self.detail_card.set_result(rec.get("result") or {}, meta_header=meta)
        initial_matches = self._mitre_mapper.map_incident(rec)
        self._last_ioc_links = []
        self._last_mitre_matches = initial_matches
        self.mitre_panel.set_incident_data(rec_id, initial_matches, {})
        self._update_mitre_tab_title(len(initial_matches))
        self._rebuild_incident_graph(rec, ioc_links=[], mitre_matches=initial_matches)
        self.export_html_btn.setEnabled(True)
        self.export_pdf_btn.setEnabled(True)
        self.export_stix_btn.setEnabled(True)
        self.export_bundle_btn.setEnabled(True)
        self.incident_selected.emit(rec_id)

    def set_demo_mode(self, active: bool) -> None:
        """Record Demo Mode state so exported HTML/PDF reports clearly stamp the Demo banner."""
        self._demo_mode = bool(active)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _rebuild_incident_graph(
        self,
        rec: dict[str, Any] | None,
        *,
        ioc_links: list[dict[str, Any]],
        mitre_matches: list[Any],
    ) -> None:
        if rec is None:
            self._last_graph_data = None
            self.graph_view.clear()
            return
        lang = self._i18n.language if self._i18n is not None else "tr"
        gd = self._graph_builder.build(
            rec,
            ioc_links=ioc_links,
            mitre_matches=mitre_matches,
            lang=lang,
        )
        self._last_graph_data = gd
        self.graph_view.set_graph(gd)

    def build_current_report_data(self) -> IncidentReportData | None:
        """Build a structured IncidentReportData snapshot for the currently selected incident."""
        if not self._selected_record_id:
            return None
        rec = next((r for r in self._records if str(r.get("id", "")) == self._selected_record_id), None)
        if rec is None:
            return None
        return self._report_exporter.build_report_data(
            rec,
            ioc_links=self._last_ioc_links,
            mitre_matches=self._last_mitre_matches,
            playbook_progress=dict(self.mitre_panel._progress),
            graph_data=self._last_graph_data,
            demo_mode=self._demo_mode,
        )

    def export_selected_report(self, fmt: str, *, file_path: str | None = None) -> Path | None:
        """Export the selected incident as self-contained offline HTML or A4 PDF."""
        report_data = self.build_current_report_data()
        if report_data is None:
            self.export_feedback.emit(
                self._tr("report.no_selection", "Rapor dışa aktarmak için önce bir olay seçin."),
                "info",
            )
            return None

        clean_fmt = (fmt or "html").strip().lower()
        is_pdf = clean_fmt == "pdf"
        lang = self._i18n.language if self._i18n is not None else "tr"
        safe_id = "".join(c if (c.isalnum() or c in "-_") else "_" for c in report_data.incident_id)[:48] or "incident"

        target = file_path
        if not target:
            dlg_title = self._tr(
                "report.dialog_title_pdf" if is_pdf else "report.dialog_title_html",
                "SOC Olay Raporunu PDF Olarak Kaydet" if is_pdf else "SOC Olay Raporunu HTML Olarak Kaydet",
            )
            ext_filter = "PDF (*.pdf)" if is_pdf else "HTML (*.html)"
            default_name = f"kalkan_report_{safe_id}.{'pdf' if is_pdf else 'html'}"
            picked, _ = QFileDialog.getSaveFileName(self, dlg_title, default_name, ext_filter)
            if not picked:
                return None
            target = picked

        try:
            if is_pdf:
                out_path = self._report_exporter.export_pdf(target, report_data, lang=lang)
            else:
                out_path = self._report_exporter.export_html(target, report_data, lang=lang)
            self.export_feedback.emit(
                self._tr("report.export_success", "Rapor kaydedildi: {path}", path=str(out_path)),
                "success",
            )
            return out_path
        except Exception as exc:
            self.export_feedback.emit(
                self._tr(
                    "report.export_error",
                    "Rapor dışa aktarılamadı: {error}",
                    error=sanitize_ui_text(str(exc), max_len=160),
                ),
                "warning",
            )
            return None

    def export_selected_stix(self, *, file_path: str | None = None) -> Path | None:
        """Export the selected incident as a validated OASIS STIX 2.1 JSON bundle."""
        if not self._selected_record_id:
            self.export_feedback.emit(
                self._tr("report.no_selection", "Rapor dışa aktarmak için önce bir olay seçin."),
                "info",
            )
            return None
        rec = next((r for r in self._records if str(r.get("id", "")) == self._selected_record_id), None)
        if rec is None:
            return None

        default_name = sanitize_archive_filename(
            f"kalkan_stix21_{rec.get('id', 'incident')}.json",
            fallback="kalkan_stix21_incident.json",
        )
        target = file_path
        if not target:
            dlg_title = self._tr("report.dialog_title_stix", "STIX 2.1 JSON Paketini Kaydet")
            picked, _ = QFileDialog.getSaveFileName(self, dlg_title, default_name, "STIX 2.1 JSON (*.json)")
            if not picked:
                return None
            target = picked

        try:
            tl_entries = (
                [e.to_dict() for e in self._last_timeline.entries]
                if self._last_timeline is not None
                else []
            )
            bundle = self._stix_exporter.build_bundle(
                rec,
                ioc_links=self._last_ioc_links,
                notes=self._last_notes,
                cve_links=self._last_cve_links,
                timeline_entries=tl_entries,
                demo_mode=self._demo_mode,
            )
            out_path = self._stix_exporter.export_json(target, bundle)
            self.export_feedback.emit(
                self._tr("report.stix_export_success", "STIX 2.1 paketi kaydedildi: {path}", path=str(out_path)),
                "success",
            )
            return out_path
        except Exception as exc:
            self.export_feedback.emit(
                self._tr(
                    "report.export_error",
                    "Rapor dışa aktarılamadı: {error}",
                    error=sanitize_ui_text(str(exc), max_len=160),
                ),
                "warning",
            )
            return None

    def export_selected_case_bundle(self, *, file_path: str | None = None) -> Path | None:
        """Export the selected incident as a verifiable `.zip` Case Bundle with SHA-256 manifest."""
        report_data = self.build_current_report_data()
        if report_data is None:
            self.export_feedback.emit(
                self._tr("report.no_selection", "Rapor dışa aktarmak için önce bir olay seçin."),
                "info",
            )
            return None
        rec = next((r for r in self._records if str(r.get("id", "")) == self._selected_record_id), None)
        if rec is None:
            return None

        lang = self._i18n.language if self._i18n is not None else "tr"
        default_name = sanitize_archive_filename(
            f"kalkan_case_bundle_{report_data.incident_id}.zip",
            fallback="kalkan_case_bundle.zip",
        )
        target = file_path
        if not target:
            dlg_title = self._tr("report.dialog_title_bundle", "Vaka Paketini (.zip) Kaydet")
            picked, _ = QFileDialog.getSaveFileName(self, dlg_title, default_name, "ZIP (*.zip)")
            if not picked:
                return None
            target = picked

        try:
            out_path = self._case_bundle_exporter.export_case_bundle(
                target,
                incident=rec,
                report_data=report_data,
                ioc_links=self._last_ioc_links,
                cve_links=self._last_cve_links,
                notes=self._last_notes,
                case_audit_log=self._last_case_audit_log,
                tags=self._last_tags,
                tasks=self._last_tasks,
                timeline=self._last_timeline,
                playbook_progress=dict(self.mitre_panel._progress),
                lang=lang,
                demo_mode=self._demo_mode,
            )
            self.export_feedback.emit(
                self._tr("report.bundle_export_success", "Vaka paketi (.zip) kaydedildi: {path}", path=str(out_path)),
                "success",
            )
            return out_path
        except Exception as exc:
            self.export_feedback.emit(
                self._tr(
                    "report.export_error",
                    "Rapor dışa aktarılamadı: {error}",
                    error=sanitize_ui_text(str(exc), max_len=160),
                ),
                "warning",
            )
            return None

    def verify_case_bundle_file(self, *, file_path: str | None = None) -> tuple[bool, list[str]]:
        """Verify an offline `.zip` Unified Evidence Bundle (Zip-Slip, STIX 2.1, BOD 26-04, SHA-256)."""
        target = file_path
        if not target:
            dlg_title = self._tr(
                "report.dialog_title_verify_bundle",
                "Doğrulanacak Kanıt Paketini (.zip) Seçin",
            )
            picked, _ = QFileDialog.getOpenFileName(self, dlg_title, "", "ZIP (*.zip)")
            if not picked:
                return False, []
            target = picked

        ok, errs = verify_case_bundle_zip(target)
        safe_name = sanitize_ui_text(Path(target).name, max_len=80)
        if ok:
            self.export_feedback.emit(
                self._tr(
                    "report.bundle_verify_ok",
                    "Kanıt paketi doğrulandı (STIX 2.1 + Zaman Çizelgesi + BOD 26-04 + SHA-256): {name}",
                    name=safe_name,
                ),
                "success",
            )
        else:
            detail = sanitize_ui_text("; ".join(errs[:2]), max_len=160)
            self.export_feedback.emit(
                self._tr(
                    "report.bundle_verify_fail",
                    "Kanıt paketi doğrulaması başarısız ({count} sorun): {detail}",
                    count=len(errs),
                    detail=detail,
                ),
                "warning",
            )
        return ok, errs

    def _update_mitre_tab_title(self, count: int) -> None:
        if self._i18n is not None:
            raw = (
                self._i18n.tr("mitre.tab_title_count", count=count)
                if count > 0
                else self._i18n.tr("mitre.tab_title")
            )
        else:
            raw = f"MITRE & Playbook ({count})" if count > 0 else "MITRE & Playbook"
        self.detail_tabs.setTabText(4, escape_qt_mnemonic(raw))

    def clear_incident_evidence(self) -> None:
        """Clear IOC/CVE evidence, audit, and workflow tables so stale data from a previous incident never lingers."""
        self._selected_evidence = None
        self._selected_evidence_other_ids = []
        self._selected_evidence_cve_id = ""
        self._selected_indicator_id = None
        self._selected_indicator_type = ""
        self._intel_generation += 1
        self.approve_evidence_btn.setEnabled(False)
        self.reject_evidence_btn.setEnabled(False)
        self.confirm_impact_btn.setEnabled(False)
        self.jump_related_btn.setEnabled(False)
        self.enrich_vt_btn.setEnabled(False)
        self.enrich_abuseipdb_btn.setEnabled(False)
        self.ioc_intel_header.setText(
            self._i18n.tr("alerts.intel_header")
            if self._i18n is not None
            else "Seçili IOC İstihbaratı (Yerel Çevrimdışı Feed ve Harici İtibar ayrı gösterilir)"
        )
        self.add_tag_btn.setEnabled(False)
        self.remove_tag_btn.setEnabled(False)
        self.add_task_btn.setEnabled(False)
        self.toggle_task_btn.setEnabled(False)
        self.add_note_btn.setEnabled(False)
        self.delete_note_btn.setEnabled(False)
        self.case_status_combo.setEnabled(False)
        self.case_priority_combo.setEnabled(False)
        self.case_tags_input.setEnabled(False)
        self.save_case_btn.setEnabled(False)
        self.case_tags_input.clear()
        self.tag_input.clear()
        self.task_input.clear()
        self.note_input.clear()
        self._last_notes = []
        for tbl in (
            self.ioc_evidence_table,
            self.ioc_local_feed_table,
            self.ioc_external_enrich_table,
            self.cve_evidence_table,
            self.audit_table,
            self.tags_table,
            self.tasks_table,
            self.notes_table,
        ):
            tbl.blockSignals(True)
            try:
                tbl.setRowCount(0)
            finally:
                tbl.blockSignals(False)
        self.detail_tabs.setTabText(1, escape_qt_mnemonic(self._tr("alerts.tab_evidence", "IOC & CVE Kanıtları")))
        self.mitre_panel.clear()
        self._update_mitre_tab_title(0)
        self._last_ioc_links = []
        self._last_cve_links = []
        self._last_tags = []
        self._last_tasks = []
        self._last_case_audit_log = []
        self._last_mitre_matches = []
        self._last_graph_data = None
        self.graph_view.clear()
        self.export_html_btn.setEnabled(False)
        self.export_pdf_btn.setEnabled(False)
        self.export_stix_btn.setEnabled(False)
        self.export_bundle_btn.setEnabled(False)
        self.detail_tabs.setTabText(2, escape_qt_mnemonic(self._tr("alerts.tab_audit", "Denetim Geçmişi")))
        self.detail_tabs.setTabText(3, escape_qt_mnemonic(self._tr("alerts.tab_workflow", "İş Akışı & Notlar")))
        self._last_timeline = None
        self._render_timeline()

    def _format_relation_cell(self, relation_type: str) -> str:
        up = (relation_type or "").strip().upper()
        lang = self._i18n.language if self._i18n is not None else "tr"
        fallback = association_relation_label_tr(up, lang=lang)
        if self._i18n is not None and up in {
            "IOC_OBSERVED",
            "CVE_TEXT_MENTION",
            "AFFECTED_SYSTEM",
            "CONFIRMED_EXPLOIT",
            "LLM_HYPOTHESIS",
        }:
            return self._i18n.tr(f"evidence.rel_{up}")
        return fallback

    def _format_origin_cell(self, origin: str, initial_origin: str) -> str:
        lang = self._i18n.language if self._i18n is not None else "tr"
        known = {"AUTO_DETECTED", "ANALYST_APPROVED", "LLM_SUGGESTED"}
        cur_up = (origin or "").strip().upper()
        init_up = (initial_origin or "").strip().upper()
        cur = (
            self._i18n.tr(f"evidence.origin_{cur_up}")
            if self._i18n is not None and cur_up in known
            else association_origin_label_tr(origin, lang=lang)
        )
        init = (
            self._i18n.tr(f"evidence.origin_{init_up}")
            if self._i18n is not None and init_up in known
            else association_origin_label_tr(initial_origin, lang=lang)
        )
        if initial_origin and origin and init_up != cur_up:
            return self._tr("evidence.origin_initial", "{current} (İlk: {initial})", current=cur, initial=init)
        return cur

    @staticmethod
    def _format_multi_incident_cell(linked_count: int, other_ids: list[str]) -> tuple[str, str]:
        others = [str(x) for x in (other_ids or []) if str(x)]
        if others:
            label = f"Bu + {len(others)} diğer olay"
            tip = "İlişkili diğer olaylar: " + ", ".join(others[:10])
            if len(others) > 10:
                tip += f" (+{len(others) - 10})"
            return label, tip
        return ("Tekil olay" if linked_count <= 1 else f"{linked_count} olay"), ""

    @staticmethod
    def _format_audit_details(details: dict[str, Any]) -> str:
        if not isinstance(details, dict) or not details:
            return "—"
        parts: list[str] = []
        if "from" in details and "to" in details:
            parts.append(
                f"{incident_status_label_tr(str(details['from']))} → {incident_status_label_tr(str(details['to']))}"
            )
        if details.get("cve_id"):
            parts.append(str(details["cve_id"]))
        if details.get("indicator_id") is not None:
            parts.append(f"IOC #{details['indicator_id']}")
        if details.get("relation_type"):
            parts.append(association_relation_label_tr(str(details["relation_type"])))
        if details.get("approval_status"):
            parts.append(association_status_label_tr(str(details["approval_status"])))
        if details.get("initial_origin"):
            parts.append(f"İlk köken: {association_origin_label_tr(str(details['initial_origin']))}")
        if details.get("risk_score") is not None and "from" not in details:
            parts.append(f"Skor: {details['risk_score']}/100")
        if details.get("note"):
            parts.append(f"Not: {elide_text(str(details['note']), 60)}")
        return " · ".join(parts) if parts else "—"

    def set_incident_evidence(
        self,
        incident_id: str,
        *,
        ioc_links: list[dict[str, Any]],
        cve_links: list[dict[str, Any]],
        audit_logs: list[dict[str, Any]],
        tags: list[dict[str, Any]] = (),
        tasks: list[dict[str, Any]] = (),
        notes: list[dict[str, Any]] = (),
        case_audit_log: list[dict[str, Any]] = (),
        playbook_progress: dict[tuple[str, str], bool] | None = None,
    ) -> None:
        """Populate on-demand IOC/CVE evidence, audit history, workflow, and MITRE/Playbook state."""
        if not incident_id or incident_id != self._selected_record_id:
            return
        self._last_cve_links = list(cve_links or [])
        self._last_audit_logs = list(audit_logs or [])
        self._last_tags = list(tags or [])
        self._last_tasks = list(tasks or [])
        self._last_case_audit_log = list(case_audit_log or [])
        rec = next((r for r in self._records if str(r.get("id", "")) == incident_id), None)
        if rec is not None:
            matches = self._mitre_mapper.map_incident(rec, ioc_links=ioc_links)
            self._last_ioc_links = list(ioc_links or [])
            self._last_mitre_matches = matches
            self.mitre_panel.set_incident_data(incident_id, matches, playbook_progress or {})
            self._update_mitre_tab_title(len(matches))
            self._rebuild_incident_graph(rec, ioc_links=self._last_ioc_links, mitre_matches=matches)
            self.export_html_btn.setEnabled(True)
            self.export_pdf_btn.setEnabled(True)
            self.export_stix_btn.setEnabled(True)
            self.export_bundle_btn.setEnabled(True)

        self._selected_evidence = None
        self._selected_evidence_other_ids = []
        self._selected_evidence_cve_id = ""
        self.approve_evidence_btn.setEnabled(False)
        self.reject_evidence_btn.setEnabled(False)
        self.jump_related_btn.setEnabled(False)
        self.remove_tag_btn.setEnabled(False)
        self.toggle_task_btn.setEnabled(False)

        # Populate IOC evidence table
        self.ioc_evidence_table.blockSignals(True)
        try:
            self.ioc_evidence_table.setRowCount(0)
            for lnk in ioc_links:
                row = self.ioc_evidence_table.rowCount()
                self.ioc_evidence_table.insertRow(row)
                ioc_disp = defang_text(f"{lnk.get('ioc_type', '')}: {lnk.get('value_norm', '')}")
                lang = self._i18n.language if self._i18n is not None else "tr"
                rel_disp = self._format_relation_cell(str(lnk.get("relation_type", "")))
                orig_disp = self._format_origin_cell(str(lnk.get("origin", "")), str(lnk.get("initial_origin", "")))
                conf_disp = f"%{int(round(float(lnk.get('confidence', 0.0)) * 100))}"
                st_disp = association_status_label_tr(str(lnk.get("approval_status", "")), lang=lang)
                multi_disp, multi_tip = self._format_multi_incident_cell(
                    int(lnk.get("linked_incident_count", 1)),
                    list(lnk.get("other_incident_ids") or []),
                )
                summary_raw = str(lnk.get("evidence_summary") or "")
                summary_disp = elide_text(defang_text(summary_raw), 64) or "—"

                first_item = QTableWidgetItem(elide_text(ioc_disp, 42))
                first_item.setData(Qt.ItemDataRole.UserRole, int(lnk["id"]))
                first_item.setData(
                    Qt.ItemDataRole.UserRole + 1,
                    {
                        "indicator_id": int(lnk.get("indicator_id") or 0),
                        "ioc_type": str(lnk.get("ioc_type") or "").strip().lower(),
                        "value_norm": str(lnk.get("value_norm") or ""),
                    },
                )
                first_item.setToolTip(plain_tooltip_text(ioc_disp))
                self.ioc_evidence_table.setItem(row, 0, first_item)
                self.ioc_evidence_table.setItem(row, 1, QTableWidgetItem(rel_disp))

                orig_item = QTableWidgetItem(orig_disp)
                src_tip = f"Kaynak: {lnk.get('evidence_source', '—')}"
                if lnk.get("approved_by"):
                    src_tip += f"\nOnaylayan: {lnk.get('approved_by')} ({format_timestamp_tr(str(lnk.get('approved_at', '')))})"
                orig_item.setToolTip(plain_tooltip_text(src_tip))
                self.ioc_evidence_table.setItem(row, 2, orig_item)

                self.ioc_evidence_table.setItem(row, 3, QTableWidgetItem(conf_disp))
                self.ioc_evidence_table.setItem(row, 4, QTableWidgetItem(st_disp))

                multi_item = QTableWidgetItem(multi_disp)
                multi_item.setData(Qt.ItemDataRole.UserRole, list(lnk.get("other_incident_ids") or []))
                if multi_tip:
                    multi_item.setToolTip(plain_tooltip_text(multi_tip))
                self.ioc_evidence_table.setItem(row, 5, multi_item)

                sum_item = QTableWidgetItem(summary_disp)
                if summary_raw:
                    sum_item.setToolTip(plain_tooltip_text(defang_text(summary_raw)))
                self.ioc_evidence_table.setItem(row, 6, sum_item)
        finally:
            self.ioc_evidence_table.blockSignals(False)

        # Populate CVE evidence table
        self.cve_evidence_table.blockSignals(True)
        try:
            self.cve_evidence_table.setRowCount(0)
            for lnk in cve_links:
                row = self.cve_evidence_table.rowCount()
                self.cve_evidence_table.insertRow(row)
                cve_id = str(lnk.get("cve_id", ""))
                cvss_val = lnk.get("cvss_score")
                cvss_parts = [f"{float(cvss_val):.1f}" if cvss_val is not None else "—"]
                if lnk.get("kev_listed"):
                    cvss_parts.append("KEV")
                cvss_disp = " · ".join(cvss_parts)
                lang = self._i18n.language if self._i18n is not None else "tr"
                rel_disp = self._format_relation_cell(str(lnk.get("relation_type", "")))
                orig_disp = self._format_origin_cell(str(lnk.get("origin", "")), str(lnk.get("initial_origin", "")))
                conf_disp = f"%{int(round(float(lnk.get('confidence', 0.0)) * 100))}"
                st_disp = association_status_label_tr(str(lnk.get("approval_status", "")), lang=lang)
                impact_disp = (
                    "Doğrulanmış Etki" if bool(lnk.get("is_confirmed_system_impact", False)) else "Etki Kanıtı Değil"
                )
                multi_disp, multi_tip = self._format_multi_incident_cell(
                    int(lnk.get("linked_incident_count", 1)),
                    list(lnk.get("other_incident_ids") or []),
                )

                cve_item = QTableWidgetItem(cve_id)
                cve_item.setData(Qt.ItemDataRole.UserRole, int(lnk["id"]))
                summary_raw = str(lnk.get("evidence_summary") or "")
                if summary_raw:
                    cve_item.setToolTip(plain_tooltip_text(defang_text(summary_raw)))
                self.cve_evidence_table.setItem(row, 0, cve_item)
                self.cve_evidence_table.setItem(row, 1, QTableWidgetItem(cvss_disp))
                self.cve_evidence_table.setItem(row, 2, QTableWidgetItem(rel_disp))

                orig_item = QTableWidgetItem(orig_disp)
                src_tip = f"Kaynak: {lnk.get('evidence_source', '—')}"
                if lnk.get("approved_by"):
                    src_tip += f"\nOnaylayan: {lnk.get('approved_by')} ({format_timestamp_tr(str(lnk.get('approved_at', '')))})"
                orig_item.setToolTip(plain_tooltip_text(src_tip))
                self.cve_evidence_table.setItem(row, 3, orig_item)

                self.cve_evidence_table.setItem(row, 4, QTableWidgetItem(conf_disp))
                self.cve_evidence_table.setItem(row, 5, QTableWidgetItem(st_disp))
                self.cve_evidence_table.setItem(row, 6, QTableWidgetItem(impact_disp))

                multi_item = QTableWidgetItem(multi_disp)
                multi_item.setData(Qt.ItemDataRole.UserRole, list(lnk.get("other_incident_ids") or []))
                if multi_tip:
                    multi_item.setToolTip(plain_tooltip_text(multi_tip))
                self.cve_evidence_table.setItem(row, 7, multi_item)
        finally:
            self.cve_evidence_table.blockSignals(False)

        # Populate Audit History table
        self.audit_table.blockSignals(True)
        try:
            self.audit_table.setRowCount(0)
            for entry in audit_logs:
                row = self.audit_table.rowCount()
                self.audit_table.insertRow(row)
                ts_disp = format_timestamp_tr(str(entry.get("created_at", "")))
                actor_disp = str(entry.get("actor", "system"))
                action_disp = audit_action_label_tr(str(entry.get("action", "")))
                detail_disp = self._format_audit_details(entry.get("details") or {})

                self.audit_table.setItem(row, 0, QTableWidgetItem(ts_disp))
                self.audit_table.setItem(row, 1, QTableWidgetItem(actor_disp))
                self.audit_table.setItem(row, 2, QTableWidgetItem(action_disp))
                det_item = QTableWidgetItem(elide_text(detail_disp, 96))
                det_item.setToolTip(plain_tooltip_text(detail_disp))
                self.audit_table.setItem(row, 3, det_item)
        finally:
            self.audit_table.blockSignals(False)

        # Populate Tags & Triage Tasks tables
        self.tags_table.blockSignals(True)
        try:
            self.tags_table.setRowCount(0)
            for t in tags:
                row = self.tags_table.rowCount()
                self.tags_table.insertRow(row)
                tag_str = str(t.get("tag", ""))
                tag_disp = defang_text(tag_str)
                tag_item = QTableWidgetItem(tag_disp)
                tag_item.setData(Qt.ItemDataRole.UserRole, tag_str)
                tag_item.setToolTip(plain_tooltip_text(tag_disp))
                self.tags_table.setItem(row, 0, tag_item)
                self.tags_table.setItem(row, 1, QTableWidgetItem(str(t.get("created_by", ""))))
                self.tags_table.setItem(row, 2, QTableWidgetItem(format_timestamp_tr(str(t.get("created_at", "")))))
        finally:
            self.tags_table.blockSignals(False)

        self.tasks_table.blockSignals(True)
        try:
            self.tasks_table.setRowCount(0)
            for tk in tasks:
                row = self.tasks_table.rowCount()
                self.tasks_table.insertRow(row)
                done = bool(tk.get("completed", False))
                st_item = QTableWidgetItem("Tamamlandı" if done else "Açık")
                st_item.setData(Qt.ItemDataRole.UserRole, (int(tk["id"]), done))
                self.tasks_table.setItem(row, 0, st_item)
                title_str = defang_text(str(tk.get("title", "")))
                title_item = QTableWidgetItem(elide_text(title_str, 72))
                title_item.setToolTip(plain_tooltip_text(title_str))
                self.tasks_table.setItem(row, 1, title_item)
                self.tasks_table.setItem(row, 2, QTableWidgetItem(str(tk.get("updated_by", ""))))
                self.tasks_table.setItem(row, 3, QTableWidgetItem(format_timestamp_tr(str(tk.get("updated_at", "")))))
        finally:
            self.tasks_table.blockSignals(False)

        # Populate Structured Analyst Notes table (PAKET 4F)
        self._last_notes = list(notes or [])
        self._render_notes_table()

        ev_total = len(ioc_links) + len(cve_links)
        wf_total = len(tags) + len(tasks) + len(self._last_notes)
        ev_lbl = self._tr("alerts.tab_evidence", "IOC & CVE Kanıtları")
        au_lbl = self._tr("alerts.tab_audit", "Denetim Geçmişi")
        wf_lbl = self._tr("alerts.tab_workflow", "İş Akışı & Notlar")
        self.detail_tabs.setTabText(1, escape_qt_mnemonic(f"{ev_lbl} ({ev_total})" if ev_total else ev_lbl))
        self.detail_tabs.setTabText(2, escape_qt_mnemonic(f"{au_lbl} ({len(audit_logs)})" if audit_logs else au_lbl))
        self.detail_tabs.setTabText(3, escape_qt_mnemonic(f"{wf_lbl} ({wf_total})" if wf_total else wf_lbl))

        # PAKET 4D: Populate lightweight timeline automatically from loaded incident evidence
        rec = next((r for r in self._records if str(r.get("id", "")) == str(incident_id)), None)
        if rec is not None:
            auto_tl = TimelineCorrelator.build_from_evidence(
                rec,
                ioc_links=ioc_links,
                cve_links=cve_links,
                audit_logs=audit_logs,
            )
            self.set_correlated_timeline(auto_tl)

    def _on_detail_tab_changed(self, tab_index: int) -> None:
        if tab_index == 5 and self.graph_timeline_stack.currentIndex() == 0:
            self.graph_view.schedule_fit()

    def set_graph_timeline_mode(self, index: int) -> None:
        """Switch Tab 5 full-height view between Relationship Graph (0) and Cross-Module Timeline (1)."""
        idx = 1 if int(index) == 1 else 0
        self.graph_timeline_stack.setCurrentIndex(idx)
        self.timeline_status_label.setVisible(idx == 1)
        for btn_idx, btn in ((0, self.graph_mode_btn), (1, self.timeline_mode_btn)):
            btn.setProperty("selected", "true" if btn_idx == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if idx == 0:
            self.graph_view.schedule_fit()

    def set_correlated_timeline(self, timeline: CorrelatedTimeline | None) -> None:
        """Store and render a read-only CorrelatedTimeline safely through `sanitize_ui_text()`."""
        self._last_timeline = timeline
        self._render_timeline()

    def _timeline_module_label(self, source_module: str) -> str:
        key_map = {
            "incident": ("timeline.mod_incident", "Uyarı Merkezi"),
            "phishing": ("timeline.mod_phishing", "Mesaj Analizi"),
            "email": ("timeline.mod_email", "E-posta Tarama"),
            "ioc": ("timeline.mod_ioc", "IOC İstihbaratı"),
            "cve": ("timeline.mod_cve", "CVE İstihbaratı"),
            "endpoint": ("timeline.mod_endpoint", "Sistem & Güvenlik"),
            "event_log": ("timeline.mod_event_log", "Olay Günlüğü"),
            "audit": ("timeline.mod_audit", "Denetim"),
        }
        k, default = key_map.get(str(source_module or "").lower(), ("", str(source_module or "—")))
        return self._tr(k, default) if k else sanitize_ui_text(default, max_len=32)

    def _render_timeline(self) -> None:
        tl = self._last_timeline
        lang = self._i18n.language if self._i18n is not None else "tr"
        if tl is None or not tl.entries:
            self.timeline_table.setRowCount(0)
            self.timeline_status_label.setText(
                self._tr(
                    "timeline.empty_hint",
                    "Seçili olay için ortak gösterge üzerinden çapraz modül zaman çizelgesi kaydı bulunamadı.",
                )
            )
            self.timeline_title_label.setText(self._tr("timeline.tab_title", "Zaman Çizelgesi"))
            self.timeline_mode_btn.setText(escape_qt_mnemonic(self._tr("timeline.tab_title", "Zaman Çizelgesi")))
            return

        count = len(tl.entries)
        status_text = self._tr(
            "timeline.status_count",
            "Çapraz modül zaman çizelgesi: {count} olay ({indicators} ortak gösterge)",
            count=count,
            indicators=len(tl.query_indicators),
        )
        strength_map = {
            "HIGH": ("timeline.strength_high", "Çok Sinyalli Doğrulanmış"),
            "MEDIUM": ("timeline.strength_medium", "Tekil Doğrulanmış"),
            "LOW_MENTION_ONLY": ("timeline.strength_mention_only", "Yalnızca Metin Referansı"),
        }
        if tl.signal_strength in strength_map:
            s_key, s_def = strength_map[tl.signal_strength]
            status_text = f"{status_text} · {self._tr(s_key, s_def)}"
        if tl.excluded_indicators:
            status_text = f"{status_text} · " + self._tr(
                "timeline.excluded_note",
                "{count} yerel adres dışlandı",
                count=len(tl.excluded_indicators),
            )
        self.timeline_status_label.setText(status_text)
        tl_title = self._tr("timeline.tab_title_count", "Zaman Çizelgesi ({count})", count=count)
        self.timeline_title_label.setText(tl_title)
        self.timeline_mode_btn.setText(escape_qt_mnemonic(tl_title))

        was_sorting = self.timeline_table.isSortingEnabled()
        self.timeline_table.blockSignals(True)
        self.timeline_table.setUpdatesEnabled(False)
        self.timeline_table.setSortingEnabled(False)
        try:
            self.timeline_table.setRowCount(count)
            for idx, entry in enumerate(tl.entries):
                ts_safe = sanitize_ui_text(format_timestamp_tr(entry.timestamp), max_len=40) or "—"
                mod_safe = sanitize_ui_text(self._timeline_module_label(entry.source_module), max_len=40)
                sev_lbl = risk_level_label_tr(entry.severity, lang=lang)
                ind_raw = ", ".join(entry.matched_indicators[:4])
                ind_safe = sanitize_ui_text(ind_raw, max_len=160) or "—"
                sum_raw = f"{entry.title} · {entry.summary}" if entry.title else entry.summary
                sum_safe = sanitize_ui_text(sum_raw, max_len=240) or "—"

                self.timeline_table.setItem(idx, 0, QTableWidgetItem(ts_safe))
                self.timeline_table.setItem(idx, 1, QTableWidgetItem(mod_safe))
                self.timeline_table.setItem(idx, 2, QTableWidgetItem(sev_lbl))

                ind_item = QTableWidgetItem(elide_text(ind_safe, 34))
                ind_item.setToolTip(plain_tooltip_text(ind_safe))
                self.timeline_table.setItem(idx, 3, ind_item)

                sum_item = QTableWidgetItem(elide_text(sum_safe, 72))
                sum_item.setToolTip(plain_tooltip_text(sum_safe))
                self.timeline_table.setItem(idx, 4, sum_item)
        finally:
            self.timeline_table.setSortingEnabled(was_sorting)
            self.timeline_table.setUpdatesEnabled(True)
            self.timeline_table.blockSignals(False)

    def _update_enrichment_buttons(self) -> None:
        has_ind = self._selected_indicator_id is not None and self._selected_indicator_id > 0
        self.enrich_vt_btn.setEnabled((not self._enrichment_busy) and has_ind)
        is_ip = self._selected_indicator_type == "ip"
        self.enrich_abuseipdb_btn.setEnabled((not self._enrichment_busy) and has_ind and is_ip)
        if has_ind and not is_ip:
            self.enrich_abuseipdb_btn.setToolTip(
                plain_tooltip_text("AbuseIPDB yalnızca IP adreslerini destekler.")
            )
        else:
            self.enrich_abuseipdb_btn.setToolTip("")

    def set_enrichment_busy(self, busy: bool) -> None:
        self._enrichment_busy = bool(busy)
        self._update_enrichment_buttons()

    @property
    def current_intel_generation(self) -> int:
        return self._intel_generation

    def _clear_ioc_intel_tables(self) -> None:
        self._selected_indicator_id = None
        self._selected_indicator_type = ""
        self._intel_generation += 1
        self._update_enrichment_buttons()
        self.ioc_local_feed_table.setRowCount(0)
        self.ioc_external_enrich_table.setRowCount(0)
        self.ioc_intel_header.setText(
            self._i18n.tr("alerts.intel_header")
            if self._i18n is not None
            else "Seçili IOC İstihbaratı (Yerel Çevrimdışı Feed ve Harici İtibar ayrı gösterilir)"
        )

    def set_ioc_intel(
        self,
        indicator_id: int,
        *,
        offline_feed_entries: list[dict[str, Any]],
        external_enrichments: list[dict[str, Any]],
        request_generation: int | None = None,
    ) -> None:
        """Render separated offline feed findings and external reputation cache for the selected IOC.

        Strictly rejects stale responses when no IOC is selected, when the selected IOC changed,
        or when `request_generation` no longer matches `_intel_generation`.
        """
        if self._selected_indicator_id is None:
            return
        if int(indicator_id) != int(self._selected_indicator_id):
            return
        if request_generation is not None and int(request_generation) != int(self._intel_generation):
            return
        feed_rows = [e for e in (offline_feed_entries or ()) if isinstance(e, dict)]
        ext_rows = [e for e in (external_enrichments or ()) if isinstance(e, dict)]

        self.ioc_local_feed_table.setRowCount(len(feed_rows))
        for row, entry in enumerate(feed_rows):
            fname = sanitize_ui_text(entry.get("feed_name") or "")
            verdict = threat_verdict_label_tr(str(entry.get("verdict") or ""))
            conf = safe_confidence_pct(entry.get("confidence"))
            summ = sanitize_ui_text(entry.get("summary") or "—")
            for col, val in enumerate((elide_text(fname, 28), verdict, conf, elide_text(summ, 40))):
                item = QTableWidgetItem(val)
                if col == 0 and fname:
                    item.setToolTip(plain_tooltip_text(elide_text(fname, 320)))
                elif col == 3 and summ and summ != "—":
                    item.setToolTip(plain_tooltip_text(elide_text(summ, 320)))
                self.ioc_local_feed_table.setItem(row, col, item)

        self.ioc_external_enrich_table.setRowCount(len(ext_rows))
        for row, enr in enumerate(ext_rows):
            pname = sanitize_ui_text(enr.get("display_name") or enr.get("source_key") or "")
            verdict = threat_verdict_label_tr(str(enr.get("verdict") or ""))
            conf = safe_confidence_pct(enr.get("confidence"))
            cache_lbl = "Eski Önbellek" if bool(enr.get("is_stale", False)) else "Güncel"
            ts = format_timestamp_tr(str(enr.get("updated_at") or enr.get("queried_at") or ""))
            summ = sanitize_ui_text(enr.get("summary") or "—")
            for col, val in enumerate((elide_text(pname, 24), verdict, conf, cache_lbl, ts, elide_text(summ, 42))):
                item = QTableWidgetItem(val)
                if col == 5 and summ and summ != "—":
                    item.setToolTip(plain_tooltip_text(elide_text(summ, 320)))
                self.ioc_external_enrich_table.setItem(row, col, item)

    def _emit_external_enrichment(self, source_key: str) -> None:
        if self._selected_indicator_id and not self._enrichment_busy:
            self.external_enrichment_requested.emit(int(self._selected_indicator_id), source_key)

    def _on_ioc_evidence_selected(self) -> None:
        row = self.ioc_evidence_table.currentRow()
        if row < 0:
            if self._selected_evidence and self._selected_evidence[0] == "ioc":
                self._selected_evidence = None
                self._selected_evidence_other_ids = []
                self._selected_evidence_cve_id = ""
                self.approve_evidence_btn.setEnabled(False)
                self.reject_evidence_btn.setEnabled(False)
                self.jump_related_btn.setEnabled(False)
                self._clear_ioc_intel_tables()
            return
        item = self.ioc_evidence_table.item(row, 0)
        if item is None or item.data(Qt.ItemDataRole.UserRole) is None:
            return
        self.cve_evidence_table.blockSignals(True)
        try:
            self.cve_evidence_table.clearSelection()
        finally:
            self.cve_evidence_table.blockSignals(False)
        self._selected_evidence = ("ioc", int(item.data(Qt.ItemDataRole.UserRole)))
        self._selected_evidence_cve_id = ""
        multi_item = self.ioc_evidence_table.item(row, 5)
        self._selected_evidence_other_ids = list(
            (multi_item.data(Qt.ItemDataRole.UserRole) if multi_item else None) or []
        )
        self.approve_evidence_btn.setEnabled(True)
        self.reject_evidence_btn.setEnabled(True)
        self.jump_related_btn.setEnabled(bool(self._selected_evidence_other_ids))

        meta = item.data(Qt.ItemDataRole.UserRole + 1) or {}
        ind_id = int(meta.get("indicator_id") or 0)
        ioc_type = str(meta.get("ioc_type") or "").strip().lower()
        val_norm = str(meta.get("value_norm") or "")
        if ind_id > 0:
            self._selected_indicator_id = ind_id
            self._selected_indicator_type = ioc_type
            self._intel_generation += 1
            self.ioc_intel_header.setText(
                self._i18n.tr(
                    "alerts.intel_header_selected",
                    value=defang_text(val_norm),
                    type=ioc_type.upper(),
                )
                if self._i18n is not None
                else f"Seçili IOC İstihbaratı: {defang_text(val_norm)} ({ioc_type.upper()})"
            )
            self._update_enrichment_buttons()
            self.ioc_intel_requested.emit(ind_id)
        else:
            self._clear_ioc_intel_tables()

    def _on_cve_evidence_selected(self) -> None:
        row = self.cve_evidence_table.currentRow()
        if row < 0:
            if self._selected_evidence and self._selected_evidence[0] == "cve":
                self._selected_evidence = None
                self._selected_evidence_other_ids = []
                self._selected_evidence_cve_id = ""
                self.approve_evidence_btn.setEnabled(False)
                self.reject_evidence_btn.setEnabled(False)
                self.jump_related_btn.setEnabled(False)
            return
        item = self.cve_evidence_table.item(row, 0)
        if item is None or item.data(Qt.ItemDataRole.UserRole) is None:
            return
        self.ioc_evidence_table.blockSignals(True)
        try:
            self.ioc_evidence_table.clearSelection()
        finally:
            self.ioc_evidence_table.blockSignals(False)
        self._clear_ioc_intel_tables()
        self._selected_evidence = ("cve", int(item.data(Qt.ItemDataRole.UserRole)))
        self._selected_evidence_cve_id = item.text().strip().upper()
        multi_item = self.cve_evidence_table.item(row, 7)
        self._selected_evidence_other_ids = list(
            (multi_item.data(Qt.ItemDataRole.UserRole) if multi_item else None) or []
        )
        self.approve_evidence_btn.setEnabled(True)
        self.reject_evidence_btn.setEnabled(True)
        self.jump_related_btn.setEnabled(bool(self._selected_evidence_other_ids))

    def _emit_evidence_review(self, approve: bool) -> None:
        if self._selected_evidence is None:
            return
        kind, link_id = self._selected_evidence
        self.review_evidence_requested.emit(kind, link_id, approve)

    def _emit_confirm_cve_impact(self) -> None:
        if not self._selected_record_id:
            return
        self.confirm_cve_impact_requested.emit(self._selected_record_id, self._selected_evidence_cve_id)

    def _jump_to_related_incident(self) -> None:
        if not self._selected_evidence_other_ids:
            return
        self.select_incident_by_id(str(self._selected_evidence_other_ids[0]))

    def select_incident_by_id(self, incident_id: str) -> bool:
        """Navigate directly to an incident row by ID (clearing filters if needed)."""
        target = (incident_id or "").strip()
        if not target:
            return False
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item and str(item.data(Qt.ItemDataRole.UserRole) or "") == target:
                self._selected_record_id = target
                self.table.blockSignals(True)
                try:
                    self.table.selectRow(row)
                finally:
                    self.table.blockSignals(False)
                self._render_detail_for_id(target)
                return True
        # If hidden by active filter/search, reset to ALL and retry once
        if (
            self._active_filter != "ALL"
            or self._active_case_status_filter
            or self._active_case_priority_filter
            or self.search_input.text().strip()
        ):
            self.search_input.blockSignals(True)
            self.case_status_filter_combo.blockSignals(True)
            self.case_priority_filter_combo.blockSignals(True)
            try:
                self.search_input.clear()
                self.case_status_filter_combo.setCurrentIndex(0)
                self.case_priority_filter_combo.setCurrentIndex(0)
                self._active_case_status_filter = ""
                self._active_case_priority_filter = ""
            finally:
                self.search_input.blockSignals(False)
                self.case_status_filter_combo.blockSignals(False)
                self.case_priority_filter_combo.blockSignals(False)
            self._set_filter("ALL")
            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if item and str(item.data(Qt.ItemDataRole.UserRole) or "") == target:
                    self._selected_record_id = target
                    self.table.blockSignals(True)
                    try:
                        self.table.selectRow(row)
                    finally:
                        self.table.blockSignals(False)
                    self._render_detail_for_id(target)
                    return True
        return False

    def _emit_add_tag(self) -> None:
        if not self._selected_record_id:
            return
        tag = self.tag_input.text().strip()
        if not tag:
            return
        self.tag_input.clear()
        self.add_tag_requested.emit(self._selected_record_id, tag)

    def _emit_remove_tag(self) -> None:
        if not self._selected_record_id:
            return
        row = self.tags_table.currentRow()
        if row < 0:
            return
        item = self.tags_table.item(row, 0)
        if item is None:
            return
        tag = str(item.data(Qt.ItemDataRole.UserRole) or item.text()).strip()
        if tag:
            self.remove_tag_requested.emit(self._selected_record_id, tag)

    def _emit_add_task(self) -> None:
        if not self._selected_record_id:
            return
        title = self.task_input.text().strip()
        if not title:
            return
        self.task_input.clear()
        self.add_task_requested.emit(self._selected_record_id, title)

    def _emit_toggle_task(self) -> None:
        row = self.tasks_table.currentRow()
        if row < 0:
            return
        item = self.tasks_table.item(row, 0)
        if item is None or item.data(Qt.ItemDataRole.UserRole) is None:
            return
        task_id, current_done = item.data(Qt.ItemDataRole.UserRole)
        self.toggle_task_requested.emit(int(task_id), not bool(current_done))

    def _render_notes_table(self) -> None:
        self.notes_table.blockSignals(True)
        try:
            self.notes_table.setRowCount(0)
            for note in self._last_notes:
                row = self.notes_table.rowCount()
                self.notes_table.insertRow(row)
                ts_item = QTableWidgetItem(format_timestamp_tr(str(note.get("created_at", ""))))
                ts_item.setData(Qt.ItemDataRole.UserRole, int(note.get("id", 0)))
                self.notes_table.setItem(row, 0, ts_item)
                author_safe = sanitize_ui_text(note.get("author", "analyst"), max_len=60)
                self.notes_table.setItem(row, 1, QTableWidgetItem(author_safe))
                body_safe = sanitize_ui_text(note.get("body", ""), max_len=360)
                body_item = QTableWidgetItem(elide_text(body_safe, 110))
                body_item.setToolTip(plain_tooltip_text(body_safe))
                self.notes_table.setItem(row, 2, body_item)
        finally:
            self.notes_table.blockSignals(False)
        self.delete_note_btn.setEnabled(False)

    def _emit_case_update(self) -> None:
        if not self._selected_record_id:
            return
        status_val = str(self.case_status_combo.currentData() or "open")
        prio_val = str(self.case_priority_combo.currentData() or "medium")
        tags_val = self.case_tags_input.text().strip()
        self.case_update_requested.emit(self._selected_record_id, status_val, prio_val, tags_val)

    def _emit_add_note(self) -> None:
        if not self._selected_record_id:
            return
        note = self.note_input.text().strip()
        if not note:
            return
        self.note_input.clear()
        self.add_note_requested.emit(self._selected_record_id, note)

    def _emit_delete_note(self) -> None:
        if not self._selected_record_id:
            return
        row = self.notes_table.currentRow()
        if row < 0:
            return
        item = self.notes_table.item(row, 0)
        if item is None or item.data(Qt.ItemDataRole.UserRole) is None:
            return
        note_id = int(item.data(Qt.ItemDataRole.UserRole))
        if note_id > 0:
            self.delete_note_requested.emit(self._selected_record_id, note_id)

    def _on_row_clicked(self, row: int, _col: int) -> None:
        item = self.table.item(row, 0)
        if not item:
            return
        rec_id = str(item.data(Qt.ItemDataRole.UserRole) or "")
        if not rec_id or rec_id == self._selected_record_id:
            return
        self._selected_record_id = rec_id
        self._render_detail_for_id(rec_id)

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate all Alert Center controls, tables, tabs & panels while preserving live state."""
        self._i18n = i18n
        self.title_label.setText(i18n.tr("alerts.title"))
        self.subtitle_label.setText(i18n.tr("alerts.subtitle"))
        self.manage_allowlist_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_allowlist")))
        self.ack_all_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_ack_all")))
        self.search_input.setPlaceholderText(i18n.tr("alerts.search_placeholder"))
        self.table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_time"),
            i18n.tr("alerts.col_severity"),
            i18n.tr("alerts.col_source"),
            i18n.tr("alerts.col_summary"),
            i18n.tr("alerts.col_status"),
            i18n.tr("case.col_priority"),
        ])

        # Preserve case filter combo selections during retranslation
        lang = i18n.language
        sel_cf_status = str(self.case_status_filter_combo.currentData() or "")
        sel_cf_prio = str(self.case_priority_filter_combo.currentData() or "")
        sel_case_status = str(self.case_status_combo.currentData() or "open")
        sel_case_prio = str(self.case_priority_combo.currentData() or "medium")

        for combo, all_key, options, label_fn, current_val in (
            (self.case_status_filter_combo, "case.filter_status_all", _CASE_STATUS_OPTIONS, case_status_label_tr, sel_cf_status),
            (self.case_priority_filter_combo, "case.filter_priority_all", _CASE_PRIORITY_OPTIONS, case_priority_label_tr, sel_cf_prio),
        ):
            combo.blockSignals(True)
            try:
                combo.clear()
                combo.addItem(i18n.tr(all_key), "")
                for code, _k in options:
                    combo.addItem(label_fn(code, lang=lang), code)
                idx = combo.findData(current_val)
                combo.setCurrentIndex(idx if idx >= 0 else 0)
            finally:
                combo.blockSignals(False)

        for combo, options, label_fn, current_val in (
            (self.case_status_combo, _CASE_STATUS_OPTIONS, case_status_label_tr, sel_case_status),
            (self.case_priority_combo, _CASE_PRIORITY_OPTIONS, case_priority_label_tr, sel_case_prio),
        ):
            combo.blockSignals(True)
            try:
                combo.clear()
                for code, _k in options:
                    combo.addItem(label_fn(code, lang=lang), code)
                idx = combo.findData(current_val)
                combo.setCurrentIndex(idx if idx >= 0 else 0)
            finally:
                combo.blockSignals(False)

        self.case_status_label.setText(i18n.tr("case.label_status"))
        self.case_priority_label.setText(i18n.tr("case.label_priority"))
        self.case_tags_label.setText(i18n.tr("case.label_tags"))
        self.case_tags_input.setPlaceholderText(i18n.tr("case.tags_placeholder"))
        self.save_case_btn.setText(escape_qt_mnemonic(i18n.tr("case.btn_save")))
        self.notes_section_label.setText(i18n.tr("case.notes_title"))
        self.notes_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_time"),
            i18n.tr("case.col_author"),
            i18n.tr("case.col_note"),
        ])
        self.delete_note_btn.setText(escape_qt_mnemonic(i18n.tr("case.btn_delete_note")))

        # Detail tabs (all escaped for Qt mnemonic &, preserving active item counts)
        self.detail_tabs.setTabText(0, escape_qt_mnemonic(i18n.tr("alerts.tab_overview")))
        ev_total = len(self._last_ioc_links) + len(self._last_cve_links)
        au_total = len(self._last_audit_logs)
        wf_total = len(self._last_tags) + len(self._last_tasks) + len(self._last_notes)
        ev_lbl = i18n.tr("alerts.tab_evidence")
        au_lbl = i18n.tr("alerts.tab_audit")
        wf_lbl = i18n.tr("alerts.tab_workflow")
        self.detail_tabs.setTabText(1, escape_qt_mnemonic(f"{ev_lbl} ({ev_total})" if ev_total else ev_lbl))
        self.detail_tabs.setTabText(2, escape_qt_mnemonic(f"{au_lbl} ({au_total})" if au_total else au_lbl))
        self.detail_tabs.setTabText(3, escape_qt_mnemonic(f"{wf_lbl} ({wf_total})" if wf_total else wf_lbl))
        self._update_mitre_tab_title(len(self.mitre_panel.matched_technique_ids))
        self.detail_tabs.setTabText(5, escape_qt_mnemonic(i18n.tr("graph.tab_title")))

        self.detail_card.set_language_texts(
            lang=i18n.language,
            empty_badge=i18n.tr("alerts.empty_badge"),
            empty_title=i18n.tr("alerts.empty_title"),
            empty_placeholder=i18n.tr("alerts.empty_placeholder"),
            action_title=i18n.tr("risk_card.action_title"),
        )

        # Evidence, Audit & Workflow tabs
        self.ioc_section_label.setText(i18n.tr("alerts.ioc_section"))
        self.cve_section_label.setText(i18n.tr("alerts.cve_section"))
        self.ioc_intel_header.setText(i18n.tr("alerts.intel_header"))
        self.enrich_vt_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_enrich_vt")))
        self.enrich_abuseipdb_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_enrich_abuse")))
        self.evidence_notice_label.setText(i18n.tr("alerts.evidence_notice"))
        self.approve_evidence_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_approve_ev")))
        self.reject_evidence_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_reject_ev")))
        self.confirm_impact_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_confirm_impact")))
        self.jump_related_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_jump_related")))
        self.ioc_evidence_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_ioc"),
            i18n.tr("alerts.col_relation"),
            i18n.tr("alerts.col_origin"),
            i18n.tr("alerts.col_confidence"),
            i18n.tr("alerts.col_status"),
            i18n.tr("alerts.col_multi"),
            i18n.tr("alerts.col_evidence_summary"),
        ])
        self.ioc_local_feed_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_offline_feed"),
            i18n.tr("alerts.col_verdict"),
            i18n.tr("alerts.col_confidence"),
            i18n.tr("alerts.col_summary"),
        ])
        self.ioc_external_enrich_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_provider"),
            i18n.tr("alerts.col_verdict"),
            i18n.tr("alerts.col_confidence"),
            i18n.tr("alerts.col_cache"),
            i18n.tr("alerts.col_queried"),
            i18n.tr("alerts.col_summary"),
        ])
        self.cve_evidence_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_cve_id"),
            i18n.tr("alerts.col_cvss_kev"),
            i18n.tr("alerts.col_relation"),
            i18n.tr("alerts.col_origin"),
            i18n.tr("alerts.col_confidence"),
            i18n.tr("alerts.col_status"),
            i18n.tr("alerts.col_impact"),
            i18n.tr("alerts.col_multi"),
        ])
        self.audit_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_time"),
            i18n.tr("alerts.col_actor"),
            i18n.tr("alerts.col_action"),
            i18n.tr("alerts.col_detail"),
        ])
        self.tag_input.setPlaceholderText(i18n.tr("alerts.tag_placeholder"))
        self.add_tag_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_add_tag")))
        self.remove_tag_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_remove_tag")))
        self.tags_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_tag"),
            i18n.tr("alerts.col_actor"),
            i18n.tr("alerts.col_time"),
        ])
        self.task_input.setPlaceholderText(i18n.tr("alerts.task_placeholder"))
        self.add_task_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_add_task")))
        self.toggle_task_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_toggle_task")))
        self.tasks_table.setHorizontalHeaderLabels([
            i18n.tr("alerts.col_status"),
            i18n.tr("alerts.col_task"),
            i18n.tr("alerts.col_actor"),
            i18n.tr("alerts.col_time"),
        ])
        self.note_input.setPlaceholderText(i18n.tr("alerts.note_placeholder"))
        self.add_note_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_add_note")))

        # Action & Export dropdown menus + items
        self.status_actions_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_status_actions")))
        self.export_menu_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_export_menu")))
        self.ack_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_ack")))
        self.resolve_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_resolve")))
        self.mark_safe_btn.setText(escape_qt_mnemonic(i18n.tr("alerts.btn_mark_safe")))
        self.export_html_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_export_html")))
        self.export_pdf_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_export_pdf")))
        self.export_stix_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_export_stix")))
        self.export_bundle_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_export_bundle")))
        self.export_bundle_btn.setToolTip(i18n.tr("report.bundle_tooltip"))
        self.verify_bundle_btn.setText(escape_qt_mnemonic(i18n.tr("report.btn_verify_bundle")))

        # Refresh filter pill texts with counts & re-render table preserving selection
        counts = {"ALL": len(self._records), "NEW": 0, "INVESTIGATING": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0}
        for rec in self._records:
            st = str(rec.get("status_code", "NEW")).upper()
            if st in counts:
                counts[st] += 1
        for key, default_lbl in _FILTER_STATES:
            cnt = counts.get(key, 0)
            lbl = i18n.tr(f"alerts.filter_{key}")
            self._filter_buttons[key].setText(escape_qt_mnemonic(f"{lbl} ({cnt})" if cnt else lbl))
        preserved_timeline = self._last_timeline
        preserved_notes = list(self._last_notes)
        preserved_ioc_links = list(self._last_ioc_links)
        preserved_cve_links = list(self._last_cve_links)
        preserved_audit_logs = list(self._last_audit_logs)
        preserved_tags = list(self._last_tags)
        preserved_tasks = list(self._last_tasks)
        self._render_table()
        if self._last_timeline is None and preserved_timeline is not None:
            self._last_timeline = preserved_timeline
        if not self._last_ioc_links and preserved_ioc_links:
            self._last_ioc_links = preserved_ioc_links
        if not self._last_cve_links and preserved_cve_links:
            self._last_cve_links = preserved_cve_links
        if not self._last_audit_logs and preserved_audit_logs:
            self._last_audit_logs = preserved_audit_logs
        if not self._last_tags and preserved_tags:
            self._last_tags = preserved_tags
        if not self._last_tasks and preserved_tasks:
            self._last_tasks = preserved_tasks
        if not self._last_notes and preserved_notes:
            self._last_notes = preserved_notes
            self._render_notes_table()

        if self._selected_record_id and (self._last_ioc_links or self._last_cve_links):
            self.set_incident_evidence(
                self._selected_record_id,
                ioc_links=self._last_ioc_links,
                cve_links=self._last_cve_links,
                audit_logs=self._last_audit_logs,
                tags=self._last_tags,
                tasks=self._last_tasks,
                notes=self._last_notes,
                case_audit_log=self._last_case_audit_log,
            )

        ev_total = len(self._last_ioc_links) + len(self._last_cve_links)
        au_total = len(self._last_audit_logs)
        wf_total = len(self._last_tags) + len(self._last_tasks) + len(self._last_notes)
        ev_lbl = i18n.tr("alerts.tab_evidence")
        au_lbl = i18n.tr("alerts.tab_audit")
        wf_lbl = i18n.tr("alerts.tab_workflow")
        self.detail_tabs.setTabText(1, escape_qt_mnemonic(f"{ev_lbl} ({ev_total})" if ev_total else ev_lbl))
        self.detail_tabs.setTabText(2, escape_qt_mnemonic(f"{au_lbl} ({au_total})" if au_total else au_lbl))
        self.detail_tabs.setTabText(3, escape_qt_mnemonic(f"{wf_lbl} ({wf_total})" if wf_total else wf_lbl))

        self.mitre_panel.retranslate_ui(i18n)
        if self._selected_record_id:
            rec = next((r for r in self._records if str(r.get("id", "")) == self._selected_record_id), None)
            if rec is not None:
                self._rebuild_incident_graph(
                    rec,
                    ioc_links=self._last_ioc_links,
                    mitre_matches=self._last_mitre_matches,
                )
        self.graph_view.retranslate_ui(i18n)
        self.graph_mode_btn.setText(escape_qt_mnemonic(i18n.tr("graph.tab_title")))
        self.timeline_table.setHorizontalHeaderLabels([
            i18n.tr("timeline.col_time"),
            i18n.tr("timeline.col_module"),
            i18n.tr("timeline.col_severity"),
            i18n.tr("timeline.col_indicators"),
            i18n.tr("timeline.col_summary"),
        ])
        self._render_timeline()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.table_card.apply_theme(tokens)
        self.table.apply_theme(tokens)
        self.detail_card.apply_theme(tokens)
        self.ioc_evidence_table.apply_theme(tokens)
        self.ioc_local_feed_table.apply_theme(tokens)
        self.ioc_external_enrich_table.apply_theme(tokens)
        self.cve_evidence_table.apply_theme(tokens)
        self.audit_table.apply_theme(tokens)
        self.tags_table.apply_theme(tokens)
        self.tasks_table.apply_theme(tokens)
        self.notes_table.apply_theme(tokens)
        self.mitre_panel.apply_theme(tokens)
        self.graph_view.apply_theme(tokens)
        self.timeline_table.apply_theme(tokens)


__all__ = ["AlertsPage"]
