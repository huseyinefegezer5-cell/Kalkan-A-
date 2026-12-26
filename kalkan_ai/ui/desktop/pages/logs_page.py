"""SOC Activity Log page with client-side filter, zero-click detail view, and safe CSV/JSON export."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.helpers import (
    escape_qt_mnemonic,
    format_timestamp_tr,
    matches_search_query,
    risk_level_label_tr,
    risk_search_aliases,
)
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard
from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard
from kalkan_ai.ui.desktop.widgets.soc_metrics_card import SocMetricsSummaryCard


class SocLogsPage(QWidget):
    """Displays persisted local SOC analysis logs with formula-safe CSV/JSON export and detail preview."""

    export_requested = Signal(str)  # "csv" | "json"
    clear_requested = Signal()

    def __init__(self, db_path_text: str, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n = None
        self._db_path_text: str = db_path_text
        self._logs: list[dict[str, Any]] = []
        self._selected_log_id: str = ""

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 12, 28, 22)
        root.setSpacing(12)

        # Two-row responsive header prevents subtitle clipping by export buttons at ~1000-1100px
        head_top = QHBoxLayout()
        head_top.setSpacing(8)
        self.title_label = QLabel("SOC Analiz Günlüğü")
        self.title_label.setProperty("role", "page-title")
        self.title_label.setWordWrap(True)
        head_top.addWidget(self.title_label, 1)

        self.csv_btn = QPushButton("CSV Dışa Aktar")
        self.csv_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.csv_btn.setIconSize(QSize(15, 15))
        self.csv_btn.clicked.connect(lambda: self.export_requested.emit("csv"))
        head_top.addWidget(self.csv_btn)

        self.json_btn = QPushButton("JSON Dışa Aktar")
        self.json_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.json_btn.setIconSize(QSize(15, 15))
        self.json_btn.clicked.connect(lambda: self.export_requested.emit("json"))
        head_top.addWidget(self.json_btn)

        self.clear_btn = QPushButton("Yerel Günlüğü Sil")
        self.clear_btn.setProperty("variant", "danger")
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.setIconSize(QSize(15, 15))
        self.clear_btn.clicked.connect(self.clear_requested.emit)
        head_top.addWidget(self.clear_btn)
        root.addLayout(head_top)

        self.subtitle_label = QLabel("Bu cihazda yürütülen analizlerin PII maskeli yerel kayıtları (90 gün otomatik saklama).")
        self.subtitle_label.setProperty("role", "subtitle")
        self.subtitle_label.setWordWrap(True)
        root.addWidget(self.subtitle_label)

        # Search row
        search_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Kayıtlarda ara (modül, özet, durum)…")
        self.search_input.textChanged.connect(self._render_table)
        search_row.addWidget(self.search_input, 1)

        self.count_label = QLabel("0 kayıt")
        self.count_label.setTextFormat(Qt.TextFormat.PlainText)
        self.count_label.setProperty("role", "caption")
        search_row.addWidget(self.count_label)
        root.addLayout(search_row)

        # Master-Detail Splitter
        self.splitter = QSplitter(Qt.Orientation.Vertical)

        self.table_card = GlassCard(elevated=True)
        self.table_card.setMinimumHeight(205)
        tc_l = QVBoxLayout(self.table_card)
        tc_l.setContentsMargins(14, 12, 14, 12)
        self.table = KalkanTableWidget(
            ["Zaman", "Modül", "Özet", "Durum"],
            badge_columns=(3,),
        )
        self.table.setMinimumHeight(175)
        self.table.setColumnWidth(0, 145)
        self.table.setColumnWidth(1, 140)
        self.table.setColumnWidth(2, 430)
        self.table.cellClicked.connect(self._on_row_clicked)
        tc_l.addWidget(self.table)
        self.splitter.addWidget(self.table_card)

        self.detail_card = RiskResultCard(
            empty_badge="KAYIT SEÇİLMEDİ",
            empty_title="Detayları görüntülemek için listeden bir analiz kaydı seçin.",
            empty_placeholder="Bir analiz kaydı seçildiğinde teknik detaylar, taktikler ve risk kırılımı burada görünür.",
        )
        self.detail_card.setMinimumHeight(220)
        self.splitter.addWidget(self.detail_card)
        self.splitter.setStretchFactor(0, 5)
        self.splitter.setStretchFactor(1, 5)
        root.addWidget(self.splitter, 1)

        # PAKET 5D: Compact read-only SOC Metrics KPI summary card
        self.metrics_card = SocMetricsSummaryCard(self)
        root.addWidget(self.metrics_card)

        self.location_label = QLabel(f"Yerel SQLite veritabanı: {db_path_text}")
        self.location_label.setTextFormat(Qt.TextFormat.PlainText)
        self.location_label.setProperty("role", "caption")
        self.location_label.setWordWrap(True)
        root.addWidget(self.location_label)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def set_db_path_text(self, db_path_text: str) -> None:
        """Update displayed SQLite location label (e.g. when entering/exiting Demo Mode)."""
        self._db_path_text = db_path_text
        self.location_label.setText(
            self._tr("logs.db_location", "Yerel SQLite veritabanı: {path}", path=db_path_text)
        )

    def set_metrics(self, snapshot) -> None:
        self.metrics_card.set_snapshot(snapshot)

    def set_logs(self, logs: list[dict[str, Any]]) -> None:
        self._logs = list(logs)
        self._render_table()

    def _render_table(self) -> None:
        query = self.search_input.text().strip()
        lang = self._i18n.language if self._i18n is not None else "tr"
        self.table.setRowCount(0)
        visible = 0
        matched_selected_row = -1
        for idx, log in enumerate(self._logs):
            risk_level = str(log.get("risk_level") or "")
            legacy_durum = str(log.get("durum") or "")
            status_disp = risk_level_label_tr(risk_level or legacy_durum, lang=lang)
            if query:
                level_aliases = risk_search_aliases(risk_level) if risk_level else risk_search_aliases(legacy_durum)
                if not matches_search_query(
                    query,
                    log.get("id", ""),
                    log.get("modül", ""),
                    log.get("özet", ""),
                    legacy_durum,
                    risk_level,
                    status_disp,
                    level_aliases,
                ):
                    continue
            row = self.table.rowCount()
            self.table.insertRow(row)
            t_item = QTableWidgetItem(format_timestamp_tr(str(log.get("zaman", ""))))
            t_item.setData(Qt.ItemDataRole.UserRole, idx)
            self.table.setItem(row, 0, t_item)
            self.table.setItem(row, 1, QTableWidgetItem(str(log.get("modül", ""))))
            self.table.setItem(row, 2, QTableWidgetItem(str(log.get("özet", ""))))
            self.table.setItem(row, 3, QTableWidgetItem(status_disp))
            if self._selected_log_id and str(log.get("id", "")) == self._selected_log_id:
                matched_selected_row = row
            visible += 1
        if not self._logs:
            self.count_label.setText(self._tr("logs.count_empty", "Henüz analiz kaydı yok"))
        elif query and visible == 0:
            self.count_label.setText(
                self._tr("logs.count_no_match", "Aramayla eşleşen kayıt yok (0 / {total})", total=len(self._logs))
            )
        else:
            self.count_label.setText(
                self._tr("logs.count_shown", "{visible} / {total} kayıt", visible=visible, total=len(self._logs))
            )

        if matched_selected_row >= 0:
            self.table.selectRow(matched_selected_row)
            self._on_row_clicked(matched_selected_row, 0)
        else:
            self._selected_log_id = ""
            self.detail_card.clear()

    def retranslate_ui(self, i18n) -> None:
        self._i18n = i18n
        self.title_label.setText(i18n.tr("logs.title"))
        self.subtitle_label.setText(i18n.tr("logs.subtitle"))
        self.csv_btn.setText(escape_qt_mnemonic(i18n.tr("logs.btn_csv")))
        self.json_btn.setText(escape_qt_mnemonic(i18n.tr("logs.btn_json")))
        self.clear_btn.setText(escape_qt_mnemonic(i18n.tr("logs.btn_clear")))
        self.search_input.setPlaceholderText(i18n.tr("logs.search_placeholder"))
        self.table.setHorizontalHeaderLabels([
            i18n.tr("logs.col_time"),
            i18n.tr("logs.col_module"),
            i18n.tr("logs.col_summary"),
            i18n.tr("logs.col_status"),
        ])
        self.detail_card.set_language_texts(
            lang=i18n.language,
            empty_badge=i18n.tr("logs.empty_badge"),
            empty_title=i18n.tr("logs.empty_title"),
            empty_placeholder=i18n.tr("logs.empty_placeholder"),
            action_title=i18n.tr("risk_card.action_title"),
        )
        self.set_db_path_text(self._db_path_text)
        self.metrics_card.retranslate_ui(i18n)
        self._render_table()

    def _on_row_clicked(self, row: int, _col: int) -> None:
        item = self.table.item(row, 0)
        if not item:
            return
        idx = int(item.data(Qt.ItemDataRole.UserRole))
        if 0 <= idx < len(self._logs):
            log = self._logs[idx]
            self._selected_log_id = str(log.get("id", ""))
            result = log.get("sonuç") or {}
            if isinstance(result, dict):
                meta = f"Modül: {log.get('modül','')} · Zaman: {format_timestamp_tr(str(log.get('zaman','')))}"
                self.detail_card.set_result(result, meta_header=meta)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.table_card.apply_theme(tokens)
        self.table.apply_theme(tokens)
        self.detail_card.apply_theme(tokens)
        self.metrics_card.apply_theme(tokens)
        self.csv_btn.setIcon(IconRegistry.get("download", color=tokens.text_secondary, size=15))
        self.json_btn.setIcon(IconRegistry.get("download", color=tokens.text_secondary, size=15))
        self.clear_btn.setIcon(IconRegistry.get("trash", color=tokens.danger_fg, size=15))


__all__ = ["SocLogsPage"]
