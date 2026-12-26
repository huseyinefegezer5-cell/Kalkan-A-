"""Categorical Settings dialog with 5 sidebar sections & interactive 'How to Use' guide (PAKET 3J)."""
from __future__ import annotations

import json
import logging
from pathlib import Path

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.config import (
    LLAMA_SERVER_DEFAULT_URL,
    LLM_BACKEND_LLAMA_SERVER,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
    LLM_BACKEND_SETTINGS_KEY,
    LM_STUDIO_DEFAULT_URL,
    OLLAMA_DEFAULT_URL,
)
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.release_integrity import verify_release_manifest
from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log
from kalkan_ai.endpoint.active_sentinel import ALLOWED_IMAP_INTERVAL_MINUTES, SentinelConfig
from kalkan_ai.intelligence.scheduled_intel_sync import (
    ALLOWED_INTEL_SYNC_INTERVALS,
    ScheduledIntelSyncConfig,
)
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine, RuleValidationError
from kalkan_ai.ui.desktop.controllers.ui_state import TrayPreferencesState
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, plain_tooltip_text, risk_level_label_tr, sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeMode, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard

_GUIDE_MODULE_KEYS: tuple[str, ...] = (
    "phishing",
    "email",
    "alerts",
    "cve",
    "logs",
    "endpoint",
)


class SettingsDialog(QDialog):
    """5-category theme-aware, i18n-synced Settings dialog:
      0. General & Appearance
      1. Active Sentinel (PAKET 3G)
      2. Local AI & Privacy
      3. Demo & Data Management
      4. How to Use & About
    """

    language_selected = Signal(str)  # "tr" | "en"
    theme_selected = Signal(object)  # ThemeMode
    demo_toggle_requested = Signal()
    sentinel_config_changed = Signal(object)  # SentinelConfig
    llm_backend_selected = Signal(str)  # "lm_studio" | "ollama" | "llama_server"
    tray_preferences_changed = Signal(object)  # TrayPreferencesState
    intel_sync_config_changed = Signal(object)  # ScheduledIntelSyncConfig
    watchlist_add_requested = Signal(str)
    onboarding_requested = Signal()

    def __init__(
        self,
        *,
        tokens: ThemeTokens = LIGHT_TOKENS,
        i18n: I18nManager | None = None,
        demo_active: bool = False,
        sentinel_config: SentinelConfig | None = None,
        sentinel_status: str = "off",
        tray_preferences: TrayPreferencesState | None = None,
        lm_endpoint: str = "http://127.0.0.1:1234/v1",
        llm_backend: str = LLM_BACKEND_LM_STUDIO,
        db_path_text: str = "",
        rule_engine: CustomRuleEngine | None = None,
        settings_repo: Any | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._tokens = tokens
        self._i18n = i18n or I18nManager(language="tr")
        self._demo_active = bool(demo_active)
        self._sentinel_config: SentinelConfig = sentinel_config or SentinelConfig()
        self._sentinel_status: str = sentinel_status or "off"
        self._tray_preferences: TrayPreferencesState = tray_preferences or TrayPreferencesState()
        self._settings_repo = settings_repo
        initial_backend = str(llm_backend or LLM_BACKEND_LM_STUDIO).strip().lower()
        if not self._demo_active and self._settings_repo is not None:
            saved_backend = self._settings_repo.get(LLM_BACKEND_SETTINGS_KEY)
            if saved_backend in {LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA}:
                initial_backend = str(saved_backend)
        self._llm_backend: str = (
            initial_backend if initial_backend in {LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA} else LLM_BACKEND_LM_STUDIO
        )
        default_ep = OLLAMA_DEFAULT_URL if self._llm_backend == LLM_BACKEND_OLLAMA else LM_STUDIO_DEFAULT_URL
        self._lm_endpoint: str = str(lm_endpoint or default_ep)
        if self._llm_backend == LLM_BACKEND_OLLAMA and self._lm_endpoint == LM_STUDIO_DEFAULT_URL:
            self._lm_endpoint = OLLAMA_DEFAULT_URL
        self._db_path_text: str = str(db_path_text or "")
        self._external_rule_engine: bool = rule_engine is not None
        self._rule_engine: CustomRuleEngine = rule_engine or self._build_rule_engine(
            demo_active=self._demo_active,
            db_path_text=self._db_path_text,
        )
        self._rules_status_is_default: bool = True
        self._guide_cards: list[tuple[GlassCard, QLabel, QLabel, str]] = []

        self.setMinimumSize(720, 540)
        self.resize(840, 640)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        # Header
        self.title_label = QLabel()
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setProperty("role", "page-title")
        root.addWidget(self.title_label)

        self.subtitle_label = QLabel()
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setProperty("role", "subtitle")
        self.subtitle_label.setWordWrap(True)
        root.addWidget(self.subtitle_label)

        # Body: Left Category Sidebar + Right Stacked Scrollable Pages
        body = QHBoxLayout()
        body.setSpacing(14)

        self.category_list = QListWidget()
        self.category_list.setFixedWidth(224)
        self.category_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.category_list.setSpacing(4)
        for _ in range(5):
            self.category_list.addItem("")
        self.category_list.currentRowChanged.connect(self._on_category_changed)
        body.addWidget(self.category_list)

        self.category_stack = QStackedWidget()
        self.category_stack.addWidget(self._wrap_scroll(self._build_general_page()))
        self.category_stack.addWidget(self._wrap_scroll(self._build_sentinel_page()))
        self.category_stack.addWidget(self._wrap_scroll(self._build_privacy_page()))
        self.category_stack.addWidget(self._wrap_scroll(self._build_demo_data_page()))
        self.category_stack.addWidget(self._wrap_scroll(self._build_guide_page()))
        body.addWidget(self.category_stack, 1)
        root.addLayout(body, 1)

        # Footer
        footer = QHBoxLayout()
        footer.addStretch(1)
        self.close_button = QPushButton()
        self.close_button.setProperty("variant", "ghost")
        self.close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_button.clicked.connect(self.close)
        footer.addWidget(self.close_button)
        root.addLayout(footer)

        self.category_list.setCurrentRow(0)
        self.retranslate_ui(self._i18n)
        self.sync_state(
            language=self._i18n.language,
            theme_mode=tokens.mode,
            demo_active=self._demo_active,
            sentinel_config=self._sentinel_config,
            sentinel_status=self._sentinel_status,
            tray_preferences=self._tray_preferences,
            llm_backend=self._llm_backend,
            lm_endpoint=self._lm_endpoint,
            db_path_text=self._db_path_text,
        )
        self.apply_theme(tokens)

    @staticmethod
    def _wrap_scroll(inner: QWidget) -> QScrollArea:
        sa = QScrollArea()
        sa.setFrameShape(QScrollArea.Shape.NoFrame)
        sa.setWidgetResizable(True)
        sa.setWidget(inner)
        return sa

    # ------------------------------------------------------------------
    # Category 0: General & Appearance
    # ------------------------------------------------------------------
    def _build_general_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 8, 8)
        lay.setSpacing(12)

        self.appearance_card = GlassCard(elevated=True)
        ac_l = QVBoxLayout(self.appearance_card)
        ac_l.setContentsMargins(16, 14, 16, 14)
        ac_l.setSpacing(10)

        self.appearance_section_label = QLabel()
        self.appearance_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.appearance_section_label.setProperty("role", "section-title")
        ac_l.addWidget(self.appearance_section_label)

        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.language_row_label = QLabel()
        self.language_row_label.setTextFormat(Qt.TextFormat.PlainText)
        self.language_combo = QComboBox()
        self.language_combo.setMinimumHeight(34)
        self.language_combo.addItem("Türkçe (TR)", "tr")
        self.language_combo.addItem("English (EN)", "en")
        self.language_combo.currentIndexChanged.connect(self._on_language_combo_changed)
        form.addRow(self.language_row_label, self.language_combo)

        self.theme_row_label = QLabel()
        self.theme_row_label.setTextFormat(Qt.TextFormat.PlainText)
        self.theme_combo = QComboBox()
        self.theme_combo.setMinimumHeight(34)
        self.theme_combo.addItem("Açık Tema", ThemeMode.LIGHT.value)
        self.theme_combo.addItem("Koyu Tema", ThemeMode.DARK.value)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_combo_changed)
        form.addRow(self.theme_row_label, self.theme_combo)

        ac_l.addLayout(form)
        lay.addWidget(self.appearance_card)

        # PAKET 4G: System Tray & Smart Desktop Notifications Card
        self.tray_card = GlassCard(elevated=True)
        tc_l = QVBoxLayout(self.tray_card)
        tc_l.setContentsMargins(16, 14, 16, 14)
        tc_l.setSpacing(10)

        self.tray_section_label = QLabel()
        self.tray_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.tray_section_label.setProperty("role", "section-title")
        tc_l.addWidget(self.tray_section_label)

        self.minimize_to_tray_check = QCheckBox()
        self.minimize_to_tray_check.setChecked(False)
        self.minimize_to_tray_check.toggled.connect(self._emit_tray_preferences)
        tc_l.addWidget(self.minimize_to_tray_check)

        self.smart_notifications_check = QCheckBox()
        self.smart_notifications_check.setChecked(True)
        self.smart_notifications_check.toggled.connect(self._emit_tray_preferences)
        tc_l.addWidget(self.smart_notifications_check)

        cd_row = QHBoxLayout()
        cd_row.setSpacing(8)
        self.notification_cooldown_label = QLabel()
        self.notification_cooldown_label.setTextFormat(Qt.TextFormat.PlainText)
        cd_row.addWidget(self.notification_cooldown_label)
        self.notification_cooldown_spin = QSpinBox()
        self.notification_cooldown_spin.setRange(5, 3600)
        self.notification_cooldown_spin.setValue(120)
        self.notification_cooldown_spin.setSuffix(" s")
        self.notification_cooldown_spin.valueChanged.connect(self._emit_tray_preferences)
        cd_row.addWidget(self.notification_cooldown_spin)
        cd_row.addStretch(1)
        tc_l.addLayout(cd_row)

        lay.addWidget(self.tray_card)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Category 1: Active Sentinel (PAKET 3G — preserved inside extra_sections_layout)
    # ------------------------------------------------------------------
    def _build_sentinel_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 8, 8)
        lay.setSpacing(12)

        self.extra_sections_layout = QVBoxLayout()
        self.extra_sections_layout.setContentsMargins(0, 0, 0, 0)
        self.extra_sections_layout.setSpacing(12)

        self.sentinel_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.sentinel_card)
        sc_l.setContentsMargins(16, 14, 16, 14)
        sc_l.setSpacing(10)

        head_row = QHBoxLayout()
        head_row.setSpacing(8)
        self.sentinel_section_label = QLabel()
        self.sentinel_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.sentinel_section_label.setProperty("role", "section-title")
        head_row.addWidget(self.sentinel_section_label, 1)

        self.sentinel_status_label = QLabel()
        self.sentinel_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.sentinel_status_label.setProperty("role", "caption")
        head_row.addWidget(self.sentinel_status_label)
        sc_l.addLayout(head_row)

        self.sentinel_subtitle_label = QLabel()
        self.sentinel_subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.sentinel_subtitle_label.setProperty("role", "subtitle")
        self.sentinel_subtitle_label.setWordWrap(True)
        sc_l.addWidget(self.sentinel_subtitle_label)

        self.sentinel_downloads_check = QCheckBox()
        self.sentinel_downloads_check.toggled.connect(self._emit_sentinel_config)
        sc_l.addWidget(self.sentinel_downloads_check)

        dir_row = QHBoxLayout()
        dir_row.setSpacing(8)
        self.sentinel_dir_label = QLabel()
        self.sentinel_dir_label.setTextFormat(Qt.TextFormat.PlainText)
        dir_row.addWidget(self.sentinel_dir_label)

        self.sentinel_dir_edit = QLineEdit()
        self.sentinel_dir_edit.setReadOnly(True)
        dir_row.addWidget(self.sentinel_dir_edit, 1)

        self.sentinel_browse_button = QPushButton()
        self.sentinel_browse_button.setProperty("variant", "secondary")
        self.sentinel_browse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sentinel_browse_button.clicked.connect(self._browse_sentinel_dir)
        dir_row.addWidget(self.sentinel_browse_button)
        sc_l.addLayout(dir_row)

        imap_row = QHBoxLayout()
        imap_row.setSpacing(8)
        self.sentinel_imap_check = QCheckBox()
        self.sentinel_imap_check.toggled.connect(self._emit_sentinel_config)
        imap_row.addWidget(self.sentinel_imap_check, 1)

        self.sentinel_interval_label = QLabel()
        self.sentinel_interval_label.setTextFormat(Qt.TextFormat.PlainText)
        imap_row.addWidget(self.sentinel_interval_label)

        self.sentinel_interval_combo = QComboBox()
        self.sentinel_interval_combo.setMinimumHeight(32)
        for mins in ALLOWED_IMAP_INTERVAL_MINUTES:
            self.sentinel_interval_combo.addItem(f"{mins} dk", mins)
        self.sentinel_interval_combo.currentIndexChanged.connect(self._emit_sentinel_config)
        imap_row.addWidget(self.sentinel_interval_combo)
        sc_l.addLayout(imap_row)

        self.sentinel_imap_note_label = QLabel()
        self.sentinel_imap_note_label.setTextFormat(Qt.TextFormat.PlainText)
        self.sentinel_imap_note_label.setProperty("role", "caption")
        self.sentinel_imap_note_label.setWordWrap(True)
        sc_l.addWidget(self.sentinel_imap_note_label)

        self.sentinel_tray_check = QCheckBox()
        self.sentinel_tray_check.toggled.connect(self._emit_sentinel_config)
        sc_l.addWidget(self.sentinel_tray_check)

        self.extra_sections_layout.addWidget(self.sentinel_card)

        # PAKET 4B: Custom Detection Rules (Sigma-Lite) Management Card
        self.rules_card = GlassCard(elevated=True)
        rc_l = QVBoxLayout(self.rules_card)
        rc_l.setContentsMargins(16, 14, 16, 14)
        rc_l.setSpacing(10)

        self.rules_section_label = QLabel()
        self.rules_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rules_section_label.setProperty("role", "section-title")
        rc_l.addWidget(self.rules_section_label)

        self.rules_subtitle_label = QLabel()
        self.rules_subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rules_subtitle_label.setProperty("role", "subtitle")
        self.rules_subtitle_label.setWordWrap(True)
        rc_l.addWidget(self.rules_subtitle_label)

        self.rules_table = KalkanTableWidget(
            ["Kural", "Hedef", "Önem", "MITRE", "Durum"],
            badge_columns=(2,),
        )
        self.rules_table.setMinimumHeight(180)
        self.rules_table.setColumnWidth(0, 210)
        self.rules_table.setColumnWidth(1, 80)
        self.rules_table.setColumnWidth(2, 85)
        self.rules_table.setColumnWidth(3, 85)
        rc_l.addWidget(self.rules_table)

        rules_btn_row = QHBoxLayout()
        rules_btn_row.setSpacing(6)
        self.rules_toggle_button = QPushButton()
        self.rules_toggle_button.setProperty("variant", "secondary")
        self.rules_toggle_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rules_toggle_button.setStyleSheet("padding: 6px 10px;")
        self.rules_toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rules_toggle_button.clicked.connect(self.toggle_selected_rule)
        rules_btn_row.addWidget(self.rules_toggle_button)

        self.rules_import_button = QPushButton()
        self.rules_import_button.setProperty("variant", "secondary")
        self.rules_import_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rules_import_button.setStyleSheet("padding: 6px 10px;")
        self.rules_import_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rules_import_button.clicked.connect(self._browse_import_rules)
        rules_btn_row.addWidget(self.rules_import_button)

        self.rules_export_button = QPushButton()
        self.rules_export_button.setProperty("variant", "ghost")
        self.rules_export_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rules_export_button.setStyleSheet("padding: 6px 10px;")
        self.rules_export_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rules_export_button.clicked.connect(self._browse_export_rules)
        rules_btn_row.addWidget(self.rules_export_button)
        rules_btn_row.addStretch(1)
        rc_l.addLayout(rules_btn_row)

        self.rules_status_label = QLabel()
        self.rules_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rules_status_label.setProperty("role", "caption")
        self.rules_status_label.setWordWrap(True)
        rc_l.addWidget(self.rules_status_label)

        # PAKET 5B: Sigma-Lite Rule Studio (responsive multi-row layout prevents button clipping)
        studio_row1 = QHBoxLayout()
        studio_row1.setSpacing(6)
        self.rule_id_edit = QLineEdit()
        self.rule_id_edit.setPlaceholderText("Kural ID (ör. CUSTOM-PS-01)")
        studio_row1.addWidget(self.rule_id_edit, 1)

        self.rule_title_edit = QLineEdit()
        self.rule_title_edit.setPlaceholderText("Kural başlığı…")
        studio_row1.addWidget(self.rule_title_edit, 2)
        rc_l.addLayout(studio_row1)

        studio_row1b = QHBoxLayout()
        studio_row1b.setSpacing(6)
        self.rule_target_combo = QComboBox()
        self.rule_target_combo.setMinimumWidth(110)
        for tgt in ("event_log", "process", "email", "file"):
            self.rule_target_combo.addItem(tgt, tgt)
        studio_row1b.addWidget(self.rule_target_combo)

        self.rule_severity_combo = QComboBox()
        self.rule_severity_combo.setMinimumWidth(110)
        for sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            self.rule_severity_combo.addItem(sev, sev)
        self.rule_severity_combo.setCurrentIndex(2)
        studio_row1b.addWidget(self.rule_severity_combo)
        studio_row1b.addStretch(1)
        rc_l.addLayout(studio_row1b)

        self.rule_patterns_edit = QLineEdit()
        self.rule_patterns_edit.setPlaceholderText("Desenler (virgülle ayırın, regex:... desteklenir)")
        rc_l.addWidget(self.rule_patterns_edit)

        studio_btn_row = QHBoxLayout()
        studio_btn_row.setSpacing(8)
        self.rule_save_button = QPushButton()
        self.rule_save_button.setProperty("variant", "primary")
        self.rule_save_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rule_save_button.setStyleSheet("padding: 6px 12px;")
        self.rule_save_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rule_save_button.clicked.connect(self.save_studio_rule)
        studio_btn_row.addWidget(self.rule_save_button)

        self.rule_delete_button = QPushButton()
        self.rule_delete_button.setProperty("variant", "secondary")
        self.rule_delete_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rule_delete_button.setStyleSheet("padding: 6px 12px;")
        self.rule_delete_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rule_delete_button.clicked.connect(self.delete_selected_rule)
        studio_btn_row.addWidget(self.rule_delete_button)
        studio_btn_row.addStretch(1)
        rc_l.addLayout(studio_btn_row)

        self.rule_dry_run_input = QLineEdit()
        self.rule_dry_run_input.setPlaceholderText("Dry-run için örnek olay/log metni yapıştırın…")
        rc_l.addWidget(self.rule_dry_run_input)

        dry_btn_row = QHBoxLayout()
        dry_btn_row.setSpacing(8)
        self.rule_dry_run_button = QPushButton()
        self.rule_dry_run_button.setProperty("variant", "secondary")
        self.rule_dry_run_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.rule_dry_run_button.setStyleSheet("padding: 6px 12px;")
        self.rule_dry_run_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rule_dry_run_button.clicked.connect(self.run_studio_dry_run)
        dry_btn_row.addWidget(self.rule_dry_run_button)
        dry_btn_row.addStretch(1)
        rc_l.addLayout(dry_btn_row)

        self.rule_dry_run_result_label = QLabel("")
        self.rule_dry_run_result_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rule_dry_run_result_label.setProperty("role", "caption")
        self.rule_dry_run_result_label.setWordWrap(True)
        rc_l.addWidget(self.rule_dry_run_result_label)

        self.extra_sections_layout.addWidget(self.rules_card)

        # PAKET 5C: Live IOC Watchlist & Opt-In Scheduled NVD/KEV Intel Sync Card
        self.watchlist_card = GlassCard(elevated=True)
        wc_l = QVBoxLayout(self.watchlist_card)
        wc_l.setContentsMargins(16, 14, 16, 14)
        wc_l.setSpacing(8)

        self.watchlist_section_label = QLabel()
        self.watchlist_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.watchlist_section_label.setProperty("role", "section-title")
        wc_l.addWidget(self.watchlist_section_label)

        self.watchlist_input = QLineEdit()
        self.watchlist_input.setPlaceholderText("Kritik IOC ekle (IP, domain, URL, MD5/SHA-1/SHA-256)…")
        wc_l.addWidget(self.watchlist_input)

        wl_btn_row = QHBoxLayout()
        wl_btn_row.setSpacing(8)
        self.watchlist_add_button = QPushButton()
        self.watchlist_add_button.setProperty("variant", "secondary")
        self.watchlist_add_button.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.watchlist_add_button.setStyleSheet("padding: 6px 12px;")
        self.watchlist_add_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.watchlist_add_button.clicked.connect(self._emit_watchlist_add)
        wl_btn_row.addWidget(self.watchlist_add_button)
        wl_btn_row.addStretch(1)
        wc_l.addLayout(wl_btn_row)

        self.intel_sync_enabled_check = QCheckBox()
        self.intel_sync_enabled_check.setChecked(False)
        self.intel_sync_enabled_check.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.intel_sync_enabled_check.toggled.connect(self._emit_intel_sync_config)
        wc_l.addWidget(self.intel_sync_enabled_check)

        sync_row = QHBoxLayout()
        sync_row.setSpacing(8)
        self.intel_sync_interval_label = QLabel()
        self.intel_sync_interval_label.setTextFormat(Qt.TextFormat.PlainText)
        sync_row.addWidget(self.intel_sync_interval_label)
        self.intel_sync_interval_combo = QComboBox()
        for mins in ALLOWED_INTEL_SYNC_INTERVALS:
            self.intel_sync_interval_combo.addItem(f"{mins // 60} h" if mins >= 60 else f"{mins} m", mins)
        idx_default = self.intel_sync_interval_combo.findData(360)
        if idx_default >= 0:
            self.intel_sync_interval_combo.setCurrentIndex(idx_default)
        self.intel_sync_interval_combo.currentIndexChanged.connect(self._emit_intel_sync_config)
        sync_row.addWidget(self.intel_sync_interval_combo)
        sync_row.addStretch(1)
        wc_l.addLayout(sync_row)

        self.intel_sync_status_label = QLabel()
        self.intel_sync_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.intel_sync_status_label.setProperty("role", "caption")
        self.intel_sync_status_label.setWordWrap(True)
        wc_l.addWidget(self.intel_sync_status_label)

        self.extra_sections_layout.addWidget(self.watchlist_card)
        lay.addLayout(self.extra_sections_layout)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Category 2: Local AI & Privacy
    # ------------------------------------------------------------------
    def _build_privacy_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 8, 8)
        lay.setSpacing(12)

        self.privacy_card = GlassCard(elevated=True)
        pc_l = QVBoxLayout(self.privacy_card)
        pc_l.setContentsMargins(16, 14, 16, 14)
        pc_l.setSpacing(10)

        self.privacy_section_label = QLabel()
        self.privacy_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.privacy_section_label.setProperty("role", "section-title")
        pc_l.addWidget(self.privacy_section_label)

        backend_row = QHBoxLayout()
        backend_row.setSpacing(8)
        self.privacy_backend_label = QLabel()
        self.privacy_backend_label.setTextFormat(Qt.TextFormat.PlainText)
        backend_row.addWidget(self.privacy_backend_label)
        self.privacy_backend_combo = QComboBox()
        self.privacy_backend_combo.setMinimumHeight(34)
        self.privacy_backend_combo.addItem("LM Studio (127.0.0.1:1234)", LLM_BACKEND_LM_STUDIO)
        self.privacy_backend_combo.addItem("Ollama (127.0.0.1:11434)", LLM_BACKEND_OLLAMA)
        self.privacy_backend_combo.addItem("Yönetilen Yerel Motor (llama-server)", LLM_BACKEND_LLAMA_SERVER)
        self.privacy_backend_combo.currentIndexChanged.connect(self._on_llm_backend_changed)
        backend_row.addWidget(self.privacy_backend_combo, 1)
        pc_l.addLayout(backend_row)

        hw_row = QHBoxLayout()
        hw_row.setSpacing(8)
        self.hardware_profile_title = QLabel()
        self.hardware_profile_title.setTextFormat(Qt.TextFormat.PlainText)
        hw_row.addWidget(self.hardware_profile_title)
        self.hardware_profile_label = QLabel("—")
        self.hardware_profile_label.setTextFormat(Qt.TextFormat.PlainText)
        self.hardware_profile_label.setProperty("role", "caption")
        self.hardware_profile_label.setWordWrap(True)
        hw_row.addWidget(self.hardware_profile_label, 1)
        pc_l.addLayout(hw_row)

        # PAKET 8C: Concise Local AI Engine Summary (VRAM budget, TTFT/latency, staged summarization)
        budget_row = QHBoxLayout()
        budget_row.setSpacing(8)
        self.ai_budget_title = QLabel()
        self.ai_budget_title.setTextFormat(Qt.TextFormat.PlainText)
        budget_row.addWidget(self.ai_budget_title)
        self.ai_budget_label = QLabel("—")
        self.ai_budget_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ai_budget_label.setProperty("role", "caption")
        self.ai_budget_label.setWordWrap(True)
        budget_row.addWidget(self.ai_budget_label, 1)
        pc_l.addLayout(budget_row)

        latency_row = QHBoxLayout()
        latency_row.setSpacing(8)
        self.ai_latency_title = QLabel()
        self.ai_latency_title.setTextFormat(Qt.TextFormat.PlainText)
        latency_row.addWidget(self.ai_latency_title)
        self.ai_latency_label = QLabel("—")
        self.ai_latency_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ai_latency_label.setProperty("role", "caption")
        self.ai_latency_label.setWordWrap(True)
        latency_row.addWidget(self.ai_latency_label, 1)
        pc_l.addLayout(latency_row)

        staged_row = QHBoxLayout()
        staged_row.setSpacing(8)
        self.ai_staged_title = QLabel()
        self.ai_staged_title.setTextFormat(Qt.TextFormat.PlainText)
        staged_row.addWidget(self.ai_staged_title)
        self.ai_staged_label = QLabel("—")
        self.ai_staged_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ai_staged_label.setProperty("role", "caption")
        self.ai_staged_label.setWordWrap(True)
        staged_row.addWidget(self.ai_staged_label, 1)
        pc_l.addLayout(staged_row)

        lm_row = QHBoxLayout()
        lm_row.setSpacing(8)
        self.privacy_lm_label = QLabel()
        self.privacy_lm_label.setTextFormat(Qt.TextFormat.PlainText)
        lm_row.addWidget(self.privacy_lm_label)
        self.privacy_lm_edit = QLineEdit()
        self.privacy_lm_edit.setReadOnly(True)
        lm_row.addWidget(self.privacy_lm_edit, 1)
        pc_l.addLayout(lm_row)

        self.privacy_bullets: list[QLabel] = []
        for _ in range(3):
            b = QLabel()
            b.setTextFormat(Qt.TextFormat.PlainText)
            b.setProperty("role", "subtitle")
            b.setWordWrap(True)
            self.privacy_bullets.append(b)
            pc_l.addWidget(b)

        lay.addWidget(self.privacy_card)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Category 3: Demo & Data Management
    # ------------------------------------------------------------------
    def _build_demo_data_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 8, 8)
        lay.setSpacing(12)

        self.demo_card = GlassCard(elevated=True)
        dc_l = QVBoxLayout(self.demo_card)
        dc_l.setContentsMargins(16, 14, 16, 14)
        dc_l.setSpacing(8)

        self.demo_section_label = QLabel()
        self.demo_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.demo_section_label.setProperty("role", "section-title")
        dc_l.addWidget(self.demo_section_label)

        self.demo_desc_label = QLabel()
        self.demo_desc_label.setTextFormat(Qt.TextFormat.PlainText)
        self.demo_desc_label.setProperty("role", "subtitle")
        self.demo_desc_label.setWordWrap(True)
        dc_l.addWidget(self.demo_desc_label)

        demo_row = QHBoxLayout()
        demo_row.setSpacing(10)
        self.demo_status_label = QLabel()
        self.demo_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.demo_status_label.setProperty("role", "caption")
        demo_row.addWidget(self.demo_status_label, 1)

        self.demo_toggle_button = QPushButton()
        self.demo_toggle_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.demo_toggle_button.clicked.connect(self.demo_toggle_requested.emit)
        demo_row.addWidget(self.demo_toggle_button)
        dc_l.addLayout(demo_row)
        lay.addWidget(self.demo_card)

        self.data_card = GlassCard(elevated=True)
        dt_l = QVBoxLayout(self.data_card)
        dt_l.setContentsMargins(16, 14, 16, 14)
        dt_l.setSpacing(8)
        self.db_path_label = QLabel()
        self.db_path_label.setTextFormat(Qt.TextFormat.PlainText)
        self.db_path_label.setProperty("role", "section-title")
        dt_l.addWidget(self.db_path_label)
        self.db_path_edit = QLineEdit()
        self.db_path_edit.setReadOnly(True)
        dt_l.addWidget(self.db_path_edit)
        lay.addWidget(self.data_card)

        # PAKET 2.0A: Offline Release Manifest & Data-Preserving Upgrade Verification Card
        self.release_verify_card = GlassCard(elevated=True)
        rv_l = QVBoxLayout(self.release_verify_card)
        rv_l.setContentsMargins(16, 14, 16, 14)
        rv_l.setSpacing(8)

        self.release_section_label = QLabel()
        self.release_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.release_section_label.setProperty("role", "section-title")
        self.release_section_label.setWordWrap(True)
        rv_l.addWidget(self.release_section_label)

        self.release_desc_label = QLabel()
        self.release_desc_label.setTextFormat(Qt.TextFormat.PlainText)
        self.release_desc_label.setProperty("role", "subtitle")
        self.release_desc_label.setWordWrap(True)
        rv_l.addWidget(self.release_desc_label)

        rv_row = QHBoxLayout()
        rv_row.setSpacing(10)
        self.release_verify_status_label = QLabel()
        self.release_verify_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.release_verify_status_label.setProperty("role", "caption")
        self.release_verify_status_label.setWordWrap(True)
        rv_row.addWidget(self.release_verify_status_label, 1)

        self.verify_release_manifest_btn = QPushButton()
        self.verify_release_manifest_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.verify_release_manifest_btn.clicked.connect(lambda: self.verify_release_manifest_file())
        rv_row.addWidget(self.verify_release_manifest_btn)
        rv_l.addLayout(rv_row)
        lay.addWidget(self.release_verify_card)
        lay.addStretch(1)
        return page

    def verify_release_manifest_file(
        self,
        *,
        file_path: str | None = None,
        artifact_dir: str | None = None,
    ) -> tuple[bool, list[str]]:
        """Offline verification of a local `RELEASE_MANIFEST.json` and its artifact SHA-256 hashes."""
        target = file_path
        if not target:
            dlg_title = self._i18n.tr("settings.release_dialog_title")
            picked, _ = QFileDialog.getOpenFileName(self, dlg_title, "", "JSON (*.json)")
            if not picked:
                return False, []
            target = picked

        mpath = Path(target)
        if not mpath.is_file() or mpath.is_symlink():
            errs = ["Manifest dosyası okunamadı veya symlink."]
            self.release_verify_status_label.setText(
                self._i18n.tr("settings.release_verify_fail", count=1, detail=sanitize_ui_text(errs[0], max_len=140))
            )
            return False, errs
        try:
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errs = [sanitize_exception_for_log(exc)]
            self.release_verify_status_label.setText(
                self._i18n.tr("settings.release_verify_fail", count=1, detail=sanitize_ui_text(errs[0], max_len=140))
            )
            return False, errs

        ok, errs = verify_release_manifest(
            manifest,
            artifact_dir=Path(artifact_dir) if artifact_dir else mpath.parent,
        )
        if ok:
            ver = sanitize_ui_text(str(manifest.get("version") or ""), max_len=32)
            cnt = len(manifest.get("artifacts") or ())
            self.release_verify_status_label.setText(
                self._i18n.tr("settings.release_verify_ok", version=ver, count=cnt)
            )
        else:
            detail = sanitize_ui_text("; ".join(errs[:2]), max_len=140)
            self.release_verify_status_label.setText(
                self._i18n.tr("settings.release_verify_fail", count=len(errs), detail=detail)
            )
        return ok, errs

    # ------------------------------------------------------------------
    # Category 4: How to Use & About
    # ------------------------------------------------------------------
    def _build_guide_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 8, 8)
        lay.setSpacing(10)

        head_row = QHBoxLayout()
        head_row.setSpacing(8)
        h_col = QVBoxLayout()
        h_col.setSpacing(2)
        self.guide_title_label = QLabel()
        self.guide_title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.guide_title_label.setProperty("role", "section-title")
        h_col.addWidget(self.guide_title_label)

        self.guide_subtitle_label = QLabel()
        self.guide_subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.guide_subtitle_label.setProperty("role", "caption")
        self.guide_subtitle_label.setWordWrap(True)
        h_col.addWidget(self.guide_subtitle_label)
        head_row.addLayout(h_col, 1)

        self.guide_demo_button = QPushButton()
        self.guide_demo_button.setProperty("variant", "primary")
        self.guide_demo_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.guide_demo_button.clicked.connect(self.demo_toggle_requested.emit)
        head_row.addWidget(self.guide_demo_button)
        lay.addLayout(head_row)

        for mod_key in _GUIDE_MODULE_KEYS:
            card = GlassCard(elevated=True)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 10, 14, 10)
            cl.setSpacing(4)
            t_lbl = QLabel()
            t_lbl.setTextFormat(Qt.TextFormat.PlainText)
            t_lbl.setProperty("role", "card-title")
            t_lbl.setWordWrap(True)
            cl.addWidget(t_lbl)
            b_lbl = QLabel()
            b_lbl.setTextFormat(Qt.TextFormat.PlainText)
            b_lbl.setProperty("role", "subtitle")
            b_lbl.setWordWrap(True)
            cl.addWidget(b_lbl)
            self._guide_cards.append((card, t_lbl, b_lbl, mod_key))
            lay.addWidget(card)

        self.guide_about_label = QLabel()
        self.guide_about_label.setTextFormat(Qt.TextFormat.PlainText)
        self.guide_about_label.setProperty("role", "caption")
        self.guide_about_label.setWordWrap(True)
        lay.addWidget(self.guide_about_label)

        self.guide_onboarding_button = QPushButton()
        self.guide_onboarding_button.setProperty("variant", "secondary")
        self.guide_onboarding_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.guide_onboarding_button.clicked.connect(self.onboarding_requested.emit)
        lay.addWidget(self.guide_onboarding_button, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Navigation, State Sync & Events
    # ------------------------------------------------------------------
    @staticmethod
    def _build_rule_engine(*, demo_active: bool, db_path_text: str) -> CustomRuleEngine:
        if demo_active:
            return CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        cleaned = str(db_path_text or "").strip()
        if cleaned:
            return CustomRuleEngine(rules_path=Path(cleaned).parent / "custom_rules.json", demo_mode=False)
        return CustomRuleEngine.load_default(demo_mode=False)

    @property
    def rule_engine(self) -> CustomRuleEngine:
        return self._rule_engine

    def _refresh_rules_table(self) -> None:
        i18n = self._i18n
        lang = i18n.language
        rules = self._rule_engine.list_rules()
        enabled_lbl = i18n.tr("rules.status_enabled")
        disabled_lbl = i18n.tr("rules.status_disabled")

        selected_id = self._selected_rule_id()
        was_sorting = self.rules_table.isSortingEnabled()
        self.rules_table.blockSignals(True)
        self.rules_table.setUpdatesEnabled(False)
        self.rules_table.setSortingEnabled(False)
        try:
            self.rules_table.setRowCount(len(rules))
            for idx, r in enumerate(rules):
                name_safe = sanitize_ui_text(f"{r.id} · {r.title}", max_len=140)
                name_item = QTableWidgetItem(name_safe)
                name_item.setData(Qt.ItemDataRole.UserRole, r.id)
                tip = sanitize_ui_text(r.description or r.title, max_len=240)
                name_item.setToolTip(plain_tooltip_text(tip))
                self.rules_table.setItem(idx, 0, name_item)
                self.rules_table.setItem(idx, 1, QTableWidgetItem(sanitize_ui_text(r.target, max_len=24)))
                self.rules_table.setItem(idx, 2, QTableWidgetItem(risk_level_label_tr(r.severity, lang=lang)))
                self.rules_table.setItem(idx, 3, QTableWidgetItem(sanitize_ui_text(r.mitre_technique or "—", max_len=20)))
                self.rules_table.setItem(idx, 4, QTableWidgetItem(enabled_lbl if r.enabled else disabled_lbl))
                if selected_id and r.id == selected_id:
                    self.rules_table.selectRow(idx)
        finally:
            self.rules_table.setSortingEnabled(was_sorting)
            self.rules_table.setUpdatesEnabled(True)
            self.rules_table.blockSignals(False)

    def _selected_rule_id(self) -> str:
        row = self.rules_table.currentRow()
        if row < 0:
            return ""
        item = self.rules_table.item(row, 0)
        return str(item.data(Qt.ItemDataRole.UserRole) or "") if item is not None else ""

    def toggle_selected_rule(self) -> bool:
        rid = self._selected_rule_id()
        if not rid:
            self._rules_status_is_default = False
            self.rules_status_label.setText(self._i18n.tr("rules.select_first"))
            return False
        rule = self._rule_engine.get_rule(rid)
        if rule is None:
            return False
        updated = self._rule_engine.set_rule_enabled(rid, not rule.enabled)
        self._refresh_rules_table()
        state_lbl = self._i18n.tr("rules.status_enabled" if updated.enabled else "rules.status_disabled")
        self._rules_status_is_default = False
        self.rules_status_label.setText(
            sanitize_ui_text(
                self._i18n.tr("rules.toggled_status", rule_id=updated.id, state=state_lbl),
                max_len=200,
            )
        )
        return True

    def _build_studio_rule_payload(self) -> dict[str, Any]:
        patterns = [p.strip() for p in self.rule_patterns_edit.text().split(",") if p.strip()]
        return {
            "id": self.rule_id_edit.text().strip(),
            "title": self.rule_title_edit.text().strip(),
            "description": self.rule_title_edit.text().strip(),
            "target": str(self.rule_target_combo.currentData() or "event_log"),
            "severity": str(self.rule_severity_combo.currentData() or "HIGH"),
            "match_mode": "any_of",
            "patterns": patterns,
            "enabled": True,
        }

    def save_studio_rule(self) -> tuple[bool, str]:
        try:
            saved = self._rule_engine.add_or_update_rule(self._build_studio_rule_payload())
            self._refresh_rules_table()
            msg = self._i18n.tr("rules.studio_saved", rule_id=saved.id)
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(msg, max_len=220))
            return True, msg
        except RuleValidationError as exc:
            err = self._i18n.tr("rules.import_error", error=str(exc))
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(err, max_len=220))
            return False, err

    def delete_selected_rule(self) -> tuple[bool, str]:
        rid = self._selected_rule_id() or self.rule_id_edit.text().strip()
        if not rid:
            msg = self._i18n.tr("rules.select_first")
            self._rules_status_is_default = False
            self.rules_status_label.setText(msg)
            return False, msg
        try:
            removed = self._rule_engine.delete_rule(rid)
            if removed:
                self._refresh_rules_table()
                msg = self._i18n.tr("rules.studio_deleted", rule_id=rid)
                self._rules_status_is_default = False
                self.rules_status_label.setText(sanitize_ui_text(msg, max_len=220))
                return True, msg
            return False, ""
        except RuleValidationError as exc:
            err = self._i18n.tr("rules.import_error", error=str(exc))
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(err, max_len=220))
            return False, err

    def run_studio_dry_run(self) -> tuple[bool, str]:
        sample = self.rule_dry_run_input.text()
        try:
            if self.rule_id_edit.text().strip() and self.rule_patterns_edit.text().strip():
                res = self._rule_engine.dry_run_rule(self._build_studio_rule_payload(), sample)
            else:
                rid = self._selected_rule_id()
                rule = self._rule_engine.get_rule(rid) if rid else None
                if rule is None:
                    msg = self._i18n.tr("rules.select_first")
                    self.rule_dry_run_result_label.setText(msg)
                    return False, msg
                res = self._rule_engine.dry_run_rule(rule, sample)
            if res.matched:
                msg = self._i18n.tr(
                    "rules.studio_dry_run_hit",
                    rule_id=res.rule_id,
                    severity=res.severity,
                    patterns=", ".join(res.matched_patterns),
                    ms=f"{res.elapsed_ms:.1f}",
                )
            else:
                msg = self._i18n.tr(
                    "rules.studio_dry_run_miss",
                    rule_id=res.rule_id,
                    ms=f"{res.elapsed_ms:.1f}",
                )
            self.rule_dry_run_result_label.setText(sanitize_ui_text(msg, max_len=240))
            return res.matched, msg
        except RuleValidationError as exc:
            err = self._i18n.tr("rules.import_error", error=str(exc))
            self.rule_dry_run_result_label.setText(sanitize_ui_text(err, max_len=240))
            return False, err

    def import_rules_from_path(self, file_path: str | Path) -> tuple[bool, str]:
        try:
            count, warnings = self._rule_engine.import_json_file(file_path)
            self._refresh_rules_table()
            msg = self._i18n.tr("rules.import_ok", count=count, skipped=len(warnings))
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(msg, max_len=220))
            return True, msg
        except RuleValidationError as exc:
            err = self._i18n.tr("rules.import_error", error=str(exc))
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(err, max_len=220))
            return False, err

    def export_rules_to_path(self, file_path: str | Path) -> tuple[bool, str]:
        try:
            count = self._rule_engine.export_json_file(file_path)
            msg = self._i18n.tr("rules.export_ok", count=count)
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(msg, max_len=220))
            return True, msg
        except Exception as exc:
            err = self._i18n.tr("rules.export_error", error=str(exc))
            self._rules_status_is_default = False
            self.rules_status_label.setText(sanitize_ui_text(err, max_len=220))
            return False, err

    def _browse_import_rules(self) -> None:
        picked, _ = QFileDialog.getOpenFileName(
            self,
            self._i18n.tr("rules.import_dialog_title"),
            "",
            "JSON (*.json)",
        )
        if picked:
            self.import_rules_from_path(picked)

    def _browse_export_rules(self) -> None:
        picked, _ = QFileDialog.getSaveFileName(
            self,
            self._i18n.tr("rules.export_dialog_title"),
            "kalkan_custom_rules.json",
            "JSON (*.json)",
        )
        if picked:
            self.export_rules_to_path(picked)

    def select_category(self, index: int) -> None:
        if 0 <= index < self.category_list.count():
            self.category_list.setCurrentRow(index)

    def _on_category_changed(self, row: int) -> None:
        if 0 <= row < self.category_stack.count():
            self.category_stack.setCurrentIndex(row)

    def _browse_sentinel_dir(self) -> None:
        start_dir = str(self._sentinel_config.resolved_downloads_dir())
        picked = QFileDialog.getExistingDirectory(
            self,
            self._i18n.tr("sentinel.dir_picker_title"),
            start_dir,
        )
        if not picked:
            return
        self._sentinel_config = SentinelConfig(
            downloads_enabled=self.sentinel_downloads_check.isChecked(),
            downloads_dir=str(picked).strip(),
            imap_enabled=self.sentinel_imap_check.isChecked(),
            imap_interval_minutes=int(self.sentinel_interval_combo.currentData() or 15),
            tray_notifications=self.sentinel_tray_check.isChecked(),
        )
        self.sentinel_dir_edit.setText(sanitize_ui_text(self._sentinel_config.downloads_dir, max_len=240))
        self.sentinel_config_changed.emit(self._sentinel_config)

    def _emit_sentinel_config(self, *_args) -> None:
        cfg = SentinelConfig(
            downloads_enabled=self.sentinel_downloads_check.isChecked(),
            downloads_dir=self._sentinel_config.downloads_dir,
            imap_enabled=self.sentinel_imap_check.isChecked(),
            imap_interval_minutes=int(self.sentinel_interval_combo.currentData() or 15),
            tray_notifications=self.sentinel_tray_check.isChecked(),
        )
        self._sentinel_config = cfg
        self.sentinel_config_changed.emit(cfg)

    def _on_llm_backend_changed(self, idx: int) -> None:
        backend = str(self.privacy_backend_combo.itemData(idx) or LLM_BACKEND_LM_STUDIO)
        self._llm_backend = backend
        if backend == LLM_BACKEND_OLLAMA:
            self._lm_endpoint = OLLAMA_DEFAULT_URL
        elif backend == LLM_BACKEND_LLAMA_SERVER:
            self._lm_endpoint = LLAMA_SERVER_DEFAULT_URL
        else:
            self._lm_endpoint = LM_STUDIO_DEFAULT_URL
        self.privacy_lm_edit.setText(sanitize_ui_text(self._lm_endpoint, max_len=160))
        if not self._demo_active and self._settings_repo is not None:
            try:
                self._settings_repo.set(LLM_BACKEND_SETTINGS_KEY, backend)
            except Exception as exc:
                logging.getLogger(__name__).debug(
                    "Could not persist LLM backend setting: %s",
                    sanitize_exception_for_log(exc),
                )
        self.llm_backend_selected.emit(backend)

    def _emit_tray_preferences(self, *_args) -> None:
        prefs = TrayPreferencesState(
            minimize_to_tray_on_close=self.minimize_to_tray_check.isChecked(),
            smart_notifications_enabled=self.smart_notifications_check.isChecked(),
            notification_cooldown_seconds=int(self.notification_cooldown_spin.value()),
        )
        self._tray_preferences = prefs
        self.tray_preferences_changed.emit(prefs)

    def _emit_intel_sync_config(self, *_args) -> None:
        cfg = ScheduledIntelSyncConfig(
            enabled=self.intel_sync_enabled_check.isChecked(),
            interval_minutes=int(self.intel_sync_interval_combo.currentData() or 360),
        )
        self.intel_sync_config_changed.emit(cfg)

    def _emit_watchlist_add(self) -> None:
        raw = self.watchlist_input.text().strip()
        if raw:
            self.watchlist_input.clear()
            self.watchlist_add_requested.emit(raw)

    def _on_language_combo_changed(self, idx: int) -> None:
        lang = str(self.language_combo.itemData(idx) or "tr")
        self.language_selected.emit(lang)

    def _on_theme_combo_changed(self, idx: int) -> None:
        raw = self.theme_combo.itemData(idx)
        if isinstance(raw, ThemeMode):
            self.theme_selected.emit(raw)
        elif raw in (ThemeMode.LIGHT.value, ThemeMode.DARK.value):
            self.theme_selected.emit(ThemeMode(raw))

    def sync_state(
        self,
        *,
        language: str | None = None,
        theme_mode: ThemeMode | None = None,
        demo_active: bool | None = None,
        sentinel_config: SentinelConfig | None = None,
        sentinel_status: str | None = None,
        tray_preferences: TrayPreferencesState | None = None,
        llm_backend: str | None = None,
        lm_endpoint: str | None = None,
        db_path_text: str | None = None,
        rule_engine: CustomRuleEngine | None = None,
        hardware_profile: Any | None = None,
        model_orchestrator: Any | None = None,
        ai_engine_summary: dict[str, Any] | None = None,
    ) -> None:
        """Synchronize controls to live controller state without emitting feedback loops."""
        if language is not None:
            self.language_combo.blockSignals(True)
            try:
                idx = self.language_combo.findData(language)
                if idx >= 0:
                    self.language_combo.setCurrentIndex(idx)
            finally:
                self.language_combo.blockSignals(False)

        if theme_mode is not None:
            self.theme_combo.blockSignals(True)
            try:
                mode_val = theme_mode.value if isinstance(theme_mode, ThemeMode) else str(theme_mode)
                idx = self.theme_combo.findData(mode_val)
                if idx >= 0:
                    self.theme_combo.setCurrentIndex(idx)
            finally:
                self.theme_combo.blockSignals(False)

        if demo_active is not None:
            changed = bool(demo_active) != self._demo_active
            self._demo_active = bool(demo_active)
            if changed and not self._external_rule_engine:
                self._rule_engine = self._build_rule_engine(
                    demo_active=self._demo_active,
                    db_path_text=self._db_path_text,
                )
                self._refresh_rules_table()
            self._refresh_demo_controls()

        if sentinel_config is not None:
            self._sentinel_config = sentinel_config
            for w in (
                self.sentinel_downloads_check,
                self.sentinel_imap_check,
                self.sentinel_interval_combo,
                self.sentinel_tray_check,
            ):
                w.blockSignals(True)
            try:
                self.sentinel_downloads_check.setChecked(bool(sentinel_config.downloads_enabled))
                display_dir = sentinel_config.downloads_dir or str(sentinel_config.resolved_downloads_dir())
                self.sentinel_dir_edit.setText(sanitize_ui_text(display_dir, max_len=240))
                self.sentinel_imap_check.setChecked(bool(sentinel_config.imap_enabled))
                idx = self.sentinel_interval_combo.findData(int(sentinel_config.imap_interval_minutes))
                if idx >= 0:
                    self.sentinel_interval_combo.setCurrentIndex(idx)
                self.sentinel_tray_check.setChecked(bool(sentinel_config.tray_notifications))
            finally:
                for w in (
                    self.sentinel_downloads_check,
                    self.sentinel_imap_check,
                    self.sentinel_interval_combo,
                    self.sentinel_tray_check,
                ):
                    w.blockSignals(False)

        if sentinel_status is not None:
            self._sentinel_status = sentinel_status
            self._refresh_sentinel_status()

        if tray_preferences is not None:
            self._tray_preferences = tray_preferences
            for w in (
                self.minimize_to_tray_check,
                self.smart_notifications_check,
                self.notification_cooldown_spin,
            ):
                w.blockSignals(True)
            try:
                self.minimize_to_tray_check.setChecked(bool(tray_preferences.minimize_to_tray_on_close))
                self.smart_notifications_check.setChecked(bool(tray_preferences.smart_notifications_enabled))
                self.notification_cooldown_spin.setValue(int(tray_preferences.notification_cooldown_seconds))
            finally:
                for w in (
                    self.minimize_to_tray_check,
                    self.smart_notifications_check,
                    self.notification_cooldown_spin,
                ):
                    w.blockSignals(False)

        if llm_backend is not None:
            norm = str(llm_backend).strip().lower()
            if norm in {LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA, LLM_BACKEND_LLAMA_SERVER}:
                self._llm_backend = norm
                self.privacy_backend_combo.blockSignals(True)
                try:
                    idx = self.privacy_backend_combo.findData(norm)
                    if idx >= 0:
                        self.privacy_backend_combo.setCurrentIndex(idx)
                finally:
                    self.privacy_backend_combo.blockSignals(False)

        if lm_endpoint is not None:
            self._lm_endpoint = str(lm_endpoint)
            self.privacy_lm_edit.setText(sanitize_ui_text(self._lm_endpoint, max_len=160))

        if hardware_profile is not None:
            self._hardware_profile = hardware_profile
            self._refresh_hardware_profile_label()

        if model_orchestrator is not None:
            self._model_orchestrator = model_orchestrator
        if ai_engine_summary is not None:
            self._ai_engine_summary = dict(ai_engine_summary)
        if hardware_profile is not None or model_orchestrator is not None or ai_engine_summary is not None:
            self._refresh_ai_engine_summary()

        if rule_engine is not None:
            self._rule_engine = rule_engine
            self._external_rule_engine = True
            self._refresh_rules_table()

        if db_path_text is not None:
            new_db = str(db_path_text)
            changed_db = new_db != self._db_path_text
            self._db_path_text = new_db
            self.db_path_edit.setText(sanitize_ui_text(self._db_path_text, max_len=240))
            if changed_db and not self._external_rule_engine:
                self._rule_engine = self._build_rule_engine(
                    demo_active=self._demo_active,
                    db_path_text=self._db_path_text,
                )
                self._refresh_rules_table()

    def _refresh_hardware_profile_label(self) -> None:
        prof = getattr(self, "_hardware_profile", None)
        if prof is None:
            self.hardware_profile_label.setText("—")
            return
        if isinstance(prof, str):
            text = prof.strip()
        else:
            text = (
                getattr(prof, "summary_en", "")
                if self._i18n.language == "en"
                else getattr(prof, "summary_tr", "")
            ).strip()
        self.hardware_profile_label.setText(sanitize_ui_text(text, max_len=240) if text else "—")

    def _refresh_ai_engine_summary(self) -> None:
        """Render the concise Local AI Engine Summary (VRAM budget, TTFT/latency, staged summarization)."""
        lang = self._i18n.language
        orch = getattr(self, "_model_orchestrator", None)
        summary: dict[str, Any] | None = None
        if orch is not None and hasattr(orch, "build_engine_summary"):
            try:
                summary = orch.build_engine_summary(
                    backend=self._llm_backend,
                    endpoint=self._lm_endpoint,
                    lang=lang,
                )
            except Exception:
                summary = None
        elif isinstance(getattr(self, "_ai_engine_summary", None), dict):
            summary = self._ai_engine_summary
        else:
            prof = getattr(self, "_hardware_profile", None)
            if prof is not None and not isinstance(prof, str):
                from kalkan_ai.ai.model_orchestrator import LocalModelOrchestrator

                summary = LocalModelOrchestrator(hardware_profile=prof).build_engine_summary(
                    backend=self._llm_backend,
                    endpoint=self._lm_endpoint,
                    lang=lang,
                )

        if not summary:
            self.ai_budget_label.setText("—")
            self.ai_latency_label.setText(self._i18n.tr("settings.ai_latency_empty"))
            self.ai_staged_label.setText(self._i18n.tr("settings.ai_staged_default"))
            return

        prof_lbl = str(summary.get("profile_label") or "").strip()
        budget_txt = str(summary.get("budget_summary") or "").strip()
        combined_budget = f"{prof_lbl} — {budget_txt}" if (prof_lbl and budget_txt) else (budget_txt or prof_lbl or "—")
        self.ai_budget_label.setText(sanitize_ui_text(combined_budget, max_len=240))
        self.ai_latency_label.setText(
            sanitize_ui_text(
                str(summary.get("latency_summary") or self._i18n.tr("settings.ai_latency_empty")),
                max_len=240,
            )
        )
        self.ai_staged_label.setText(
            sanitize_ui_text(
                str(summary.get("staged_summary") or self._i18n.tr("settings.ai_staged_default")),
                max_len=240,
            )
        )

    def _refresh_sentinel_status(self) -> None:
        key_map = {
            "watching": "sentinel.status_watching",
            "paused_demo": "sentinel.status_paused_demo",
            "off": "sentinel.status_off",
        }
        key = key_map.get(self._sentinel_status, "sentinel.status_off")
        self.sentinel_status_label.setText(self._i18n.tr(key))

    def _refresh_demo_controls(self) -> None:
        i18n = self._i18n
        if self._demo_active:
            self.demo_status_label.setText(i18n.tr("settings.demo_status_active"))
            self.demo_toggle_button.setText(escape_qt_mnemonic(i18n.tr("demo.button_exit")))
            self.demo_toggle_button.setProperty("variant", "danger")
            self.guide_demo_button.setText(escape_qt_mnemonic(i18n.tr("demo.button_exit")))
            self.guide_demo_button.setProperty("variant", "danger")
        else:
            self.demo_status_label.setText(i18n.tr("settings.demo_status_inactive"))
            self.demo_toggle_button.setText(escape_qt_mnemonic(i18n.tr("settings.demo_button_enter")))
            self.demo_toggle_button.setProperty("variant", "primary")
            self.guide_demo_button.setText(escape_qt_mnemonic(i18n.tr("guide.btn_try_demo")))
            self.guide_demo_button.setProperty("variant", "primary")
        for btn in (self.demo_toggle_button, self.guide_demo_button):
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate all 5 categories, guide cards, and controls while preserving live state."""
        self._i18n = i18n
        self.setWindowTitle(i18n.tr("settings.title"))
        self.title_label.setText(i18n.tr("settings.title"))
        self.subtitle_label.setText(i18n.tr("settings.subtitle"))
        self.close_button.setText(escape_qt_mnemonic(i18n.tr("common.close")))

        cat_keys = (
            "settings.cat_general",
            "settings.cat_sentinel",
            "settings.cat_privacy",
            "settings.cat_demo",
            "settings.cat_guide",
        )
        for idx, k in enumerate(cat_keys):
            item = self.category_list.item(idx)
            if item is not None:
                item.setText(i18n.tr(k))

        # Cat 0: General & Appearance + System Tray (PAKET 4G)
        self.appearance_section_label.setText(i18n.tr("settings.appearance_section"))
        self.language_row_label.setText(i18n.tr("settings.lang_label"))
        self.theme_row_label.setText(i18n.tr("settings.theme_label"))
        self.tray_section_label.setText(i18n.tr("tray.settings_section"))
        self.minimize_to_tray_check.setText(escape_qt_mnemonic(i18n.tr("tray.minimize_on_close")))
        self.smart_notifications_check.setText(escape_qt_mnemonic(i18n.tr("tray.smart_notifications")))
        self.notification_cooldown_label.setText(i18n.tr("tray.cooldown_label"))
        self.notification_cooldown_spin.setSuffix(f" {i18n.tr('common.seconds_short')}")

        self.language_combo.blockSignals(True)
        try:
            tr_idx = self.language_combo.findData("tr")
            en_idx = self.language_combo.findData("en")
            if tr_idx >= 0:
                self.language_combo.setItemText(tr_idx, i18n.tr("settings.lang_tr"))
            if en_idx >= 0:
                self.language_combo.setItemText(en_idx, i18n.tr("settings.lang_en"))
            cur_idx = self.language_combo.findData(i18n.language)
            if cur_idx >= 0:
                self.language_combo.setCurrentIndex(cur_idx)
        finally:
            self.language_combo.blockSignals(False)

        self.theme_combo.blockSignals(True)
        try:
            l_idx = self.theme_combo.findData(ThemeMode.LIGHT.value)
            d_idx = self.theme_combo.findData(ThemeMode.DARK.value)
            if l_idx >= 0:
                self.theme_combo.setItemText(l_idx, i18n.tr("topbar.theme_light"))
            if d_idx >= 0:
                self.theme_combo.setItemText(d_idx, i18n.tr("topbar.theme_dark"))
        finally:
            self.theme_combo.blockSignals(False)

        # Cat 1: Active Sentinel
        self.sentinel_section_label.setText(i18n.tr("sentinel.section_title"))
        self.sentinel_subtitle_label.setText(i18n.tr("sentinel.subtitle"))
        self.sentinel_downloads_check.setText(escape_qt_mnemonic(i18n.tr("sentinel.downloads_check")))
        self.sentinel_dir_label.setText(i18n.tr("sentinel.dir_label"))
        self.sentinel_browse_button.setText(escape_qt_mnemonic(i18n.tr("sentinel.browse_button")))
        self.sentinel_imap_check.setText(escape_qt_mnemonic(i18n.tr("sentinel.imap_check")))
        self.sentinel_interval_label.setText(i18n.tr("sentinel.imap_interval_label"))
        self.sentinel_imap_note_label.setText(i18n.tr("sentinel.imap_note"))
        self.sentinel_tray_check.setText(escape_qt_mnemonic(i18n.tr("sentinel.tray_check")))

        self.sentinel_interval_combo.blockSignals(True)
        try:
            for mins in ALLOWED_IMAP_INTERVAL_MINUTES:
                idx = self.sentinel_interval_combo.findData(mins)
                if idx >= 0:
                    self.sentinel_interval_combo.setItemText(idx, i18n.tr(f"sentinel.imap_interval_{mins}"))
        finally:
            self.sentinel_interval_combo.blockSignals(False)

        # Cat 1b: Custom Detection Rules (Sigma-Lite)
        self.rules_section_label.setText(i18n.tr("rules.section_title"))
        self.rules_subtitle_label.setText(i18n.tr("rules.subtitle"))
        self.rules_table.setHorizontalHeaderLabels([
            i18n.tr("rules.col_rule"),
            i18n.tr("rules.col_target"),
            i18n.tr("rules.col_severity"),
            i18n.tr("rules.col_mitre"),
            i18n.tr("rules.col_status"),
        ])
        self.rules_toggle_button.setText(escape_qt_mnemonic(i18n.tr("rules.btn_toggle")))
        self.rules_import_button.setText(escape_qt_mnemonic(i18n.tr("rules.btn_import")))
        self.rules_export_button.setText(escape_qt_mnemonic(i18n.tr("rules.btn_export")))
        self.rule_id_edit.setPlaceholderText(i18n.tr("rules.studio_id_placeholder"))
        self.rule_title_edit.setPlaceholderText(i18n.tr("rules.studio_title_placeholder"))
        self.rule_patterns_edit.setPlaceholderText(i18n.tr("rules.studio_patterns_placeholder"))
        self.rule_save_button.setText(escape_qt_mnemonic(i18n.tr("rules.studio_btn_save")))
        self.rule_delete_button.setText(escape_qt_mnemonic(i18n.tr("rules.studio_btn_delete")))
        self.rule_dry_run_input.setPlaceholderText(i18n.tr("rules.studio_dry_run_placeholder"))
        self.rule_dry_run_button.setText(escape_qt_mnemonic(i18n.tr("rules.studio_btn_dry_run")))
        self.watchlist_section_label.setText(i18n.tr("watchlist.section_title"))
        self.watchlist_input.setPlaceholderText(i18n.tr("watchlist.input_placeholder"))
        self.watchlist_add_button.setText(escape_qt_mnemonic(i18n.tr("watchlist.btn_add")))
        self.intel_sync_enabled_check.setText(escape_qt_mnemonic(i18n.tr("watchlist.sync_check")))
        self.intel_sync_interval_label.setText(i18n.tr("watchlist.sync_interval_label"))
        self.intel_sync_status_label.setText(i18n.tr("watchlist.sync_status_idle"))
        if self._rules_status_is_default:
            self.rules_status_label.setText(i18n.tr("rules.status_ready"))
        self._refresh_rules_table()

        # Cat 2: Local AI & Privacy
        self.privacy_section_label.setText(i18n.tr("settings.privacy_section"))
        self.privacy_backend_label.setText(i18n.tr("settings.privacy_backend_label"))
        self.hardware_profile_title.setText(i18n.tr("settings.hardware_profile_label"))
        self.ai_budget_title.setText(i18n.tr("settings.ai_budget_label"))
        self.ai_latency_title.setText(i18n.tr("settings.ai_latency_label"))
        self.ai_staged_title.setText(i18n.tr("settings.ai_staged_label"))
        self._refresh_hardware_profile_label()
        self._refresh_ai_engine_summary()
        self.privacy_backend_combo.blockSignals(True)
        try:
            lm_idx = self.privacy_backend_combo.findData(LLM_BACKEND_LM_STUDIO)
            ol_idx = self.privacy_backend_combo.findData(LLM_BACKEND_OLLAMA)
            ls_idx = self.privacy_backend_combo.findData(LLM_BACKEND_LLAMA_SERVER)
            if lm_idx >= 0:
                self.privacy_backend_combo.setItemText(lm_idx, i18n.tr("settings.privacy_backend_lm_studio"))
            if ol_idx >= 0:
                self.privacy_backend_combo.setItemText(ol_idx, i18n.tr("settings.privacy_backend_ollama"))
            if ls_idx >= 0:
                self.privacy_backend_combo.setItemText(ls_idx, i18n.tr("settings.privacy_backend_llama_server"))
        finally:
            self.privacy_backend_combo.blockSignals(False)
        self.privacy_lm_label.setText(i18n.tr("settings.privacy_lm_label"))
        for idx, b in enumerate(self.privacy_bullets, start=1):
            b.setText(i18n.tr(f"settings.privacy_bullet_{idx}"))

        # Cat 3: Demo & Data
        self.demo_section_label.setText(i18n.tr("settings.demo_section"))
        self.demo_desc_label.setText(i18n.tr("settings.demo_desc"))
        self.db_path_label.setText(i18n.tr("settings.db_path_label"))
        self.release_section_label.setText(i18n.tr("settings.release_section"))
        self.release_desc_label.setText(i18n.tr("settings.release_desc"))
        self.verify_release_manifest_btn.setText(escape_qt_mnemonic(i18n.tr("settings.release_btn_verify")))
        if not self.release_verify_status_label.text().strip():
            self.release_verify_status_label.setText(i18n.tr("settings.release_status_idle"))

        # Cat 4: How to Use & About
        self.guide_title_label.setText(i18n.tr("guide.title"))
        self.guide_subtitle_label.setText(i18n.tr("guide.subtitle"))
        self.guide_onboarding_button.setText(escape_qt_mnemonic(i18n.tr("onboarding.btn_reopen")))
        for _card, t_lbl, b_lbl, mod_key in self._guide_cards:
            t_lbl.setText(i18n.tr(f"guide.card_{mod_key}_title"))
            b_lbl.setText(i18n.tr(f"guide.card_{mod_key}_body"))
        self.guide_about_label.setText(i18n.tr("guide.about_note"))

        self._refresh_demo_controls()
        self._refresh_sentinel_status()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.appearance_card.apply_theme(tokens)
        self.tray_card.apply_theme(tokens)
        self.sentinel_card.apply_theme(tokens)
        self.rules_card.apply_theme(tokens)
        self.rules_table.apply_theme(tokens)
        self.watchlist_card.apply_theme(tokens)
        self.privacy_card.apply_theme(tokens)
        self.demo_card.apply_theme(tokens)
        self.data_card.apply_theme(tokens)
        self.release_verify_card.apply_theme(tokens)
        for card, _t, _b, _k in self._guide_cards:
            card.apply_theme(tokens)
        self.category_list.setStyleSheet(
            f"QListWidget {{ background-color: {tokens.card_bg}; border: 1px solid {tokens.border_hairline}; "
            f"border-radius: 12px; padding: 6px; outline: none; }}"
            f"QListWidget::item {{ padding: 9px 10px; border-radius: 8px; color: {tokens.text_primary}; }}"
            f"QListWidget::item:selected {{ background-color: {tokens.accent_soft_bg}; color: {tokens.accent_soft_fg}; font-weight: 600; }}"
        )
        self.sync_state(theme_mode=tokens.mode)


__all__ = ["SettingsDialog"]
