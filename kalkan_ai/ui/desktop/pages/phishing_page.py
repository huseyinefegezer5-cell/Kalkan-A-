"""Main screen (Mesaj ve Tehdit Analizi): frosted composer card, real-data Bento cards, and RiskResultCard."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.helpers import DEMOS, escape_qt_mnemonic, format_timestamp_tr, risk_level_label_tr
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens, risk_style_for
from kalkan_ai.ui.desktop.widgets.drop_analyzer_panel import DropAnalyzerPanel
from kalkan_ai.ui.desktop.widgets.glass_surface import ClickableBentoCard, GlassCard
from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard


class PhishingPage(QWidget):
    """Primary Kalkan AI workspace with corporate SOC header, glass composer, and live SQLite overview."""

    analyze_requested = Signal(str)
    import_eml_requested = Signal()
    defang_requested = Signal()
    url_inspector_requested = Signal(str)
    file_static_analyze_requested = Signal(str)
    navigate_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n = None
        self._recent_rows: list[dict[str, Any]] = []
        self._overview_metrics: dict[str, Any] | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Approved fixed corporate SOC header positioned OUTSIDE the main scroll area (never clips on scroll)
        self.header_widget = QWidget()
        header_col = QVBoxLayout(self.header_widget)
        header_col.setContentsMargins(28, 12, 28, 10)
        header_col.setSpacing(4)
        self.title_label = QLabel("Mesaj ve Tehdit Analizi")
        self.title_label.setProperty("role", "display")
        self.title_label.setWordWrap(True)
        header_col.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            "Şüpheli mesajları analiz edin, tehditleri değerlendirin ve güvenlik durumunu takip edin."
        )
        self.subtitle_label.setProperty("role", "subtitle")
        self.subtitle_label.setWordWrap(True)
        header_col.addWidget(self.subtitle_label)
        outer.addWidget(self.header_widget)

        self.workspace_tabs = QTabWidget(self)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.workspace_tabs.addTab(self.scroll, "Mesaj Analizi")

        self.drop_analyzer_panel = DropAnalyzerPanel(tokens=self._tokens, parent=self)
        self.drop_analyzer_panel.file_analyze_requested.connect(self.file_static_analyze_requested.emit)
        self.workspace_tabs.addTab(self.drop_analyzer_panel, escape_qt_mnemonic("Dosya & .eml Statik Analiz"))
        outer.addWidget(self.workspace_tabs, 1)

        container = QWidget()
        self.scroll.setWidget(container)
        root = QVBoxLayout(container)
        root.setContentsMargins(28, 6, 28, 24)
        root.setSpacing(16)

        # Central Frosted Composer Card
        self.composer_card = GlassCard(elevated=True)
        comp_l = QVBoxLayout(self.composer_card)
        comp_l.setContentsMargins(16, 14, 16, 14)
        comp_l.setSpacing(10)

        # Top toolbar inside composer card (two balanced rows prevent horizontal overflow at 980-1100px)
        top_bar = QHBoxLayout()
        top_bar.setSpacing(8)

        self.import_button = QPushButton("E-posta (.eml) İçe Aktar")
        self.import_button.setProperty("variant", "pill")
        self.import_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.import_button.setIconSize(QSize(14, 14))
        self.import_button.clicked.connect(self.import_eml_requested.emit)
        top_bar.addWidget(self.import_button)

        self.defang_button = QPushButton("Bağlantıları Etkisizleştir")
        self.defang_button.setProperty("variant", "pill")
        self.defang_button.setToolTip("http/https bağlantılarını hxxp/hxxps ve noktaları [.] yaparak tıklanamaz hale getirir")
        self.defang_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.defang_button.setIconSize(QSize(14, 14))
        self.defang_button.clicked.connect(self.defang_requested.emit)
        top_bar.addWidget(self.defang_button)
        top_bar.addStretch(1)
        comp_l.addLayout(top_bar)

        sample_bar = QHBoxLayout()
        sample_bar.setSpacing(8)

        self.url_inspector_button = QPushButton(escape_qt_mnemonic("Link & Homograph İncele"))
        self.url_inspector_button.setProperty("variant", "pill")
        self.url_inspector_button.setToolTip(
            "Punycode/Kiril homograph analizi (çevrimdışı) ve SSRF korumalı güvenli link çözücü"
        )
        self.url_inspector_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.url_inspector_button.setIconSize(QSize(14, 14))
        self.url_inspector_button.clicked.connect(lambda: self.url_inspector_requested.emit(""))
        sample_bar.addWidget(self.url_inspector_button)
        sample_bar.addStretch(1)

        self.demo_label = QLabel("Örnek:")
        self.demo_label.setProperty("role", "caption")
        sample_bar.addWidget(self.demo_label)

        self.demo_selector = QComboBox()
        for demo_key in DEMOS.keys():
            self.demo_selector.addItem(demo_key, demo_key)
        self.demo_selector.setMinimumWidth(120)
        self.demo_selector.setMaximumWidth(230)
        sample_bar.addWidget(self.demo_selector)

        self.load_demo_btn = QPushButton("Yükle")
        self.load_demo_btn.setProperty("variant", "ghost")
        self.load_demo_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.load_demo_btn.clicked.connect(self._load_selected_demo)
        sample_bar.addWidget(self.load_demo_btn)
        comp_l.addLayout(sample_bar)

        # Message Input
        self.message_input = QPlainTextEdit()
        self.message_input.setProperty("composer", "true")
        self.message_input.setPlaceholderText(
            "İncelenecek SMS, e-posta veya şüpheli mesajı buraya yapıştırın…"
        )
        self.message_input.setMinimumHeight(138)
        self.message_input.setMaximumHeight(240)
        self.message_input.textChanged.connect(self._update_char_count)
        comp_l.addWidget(self.message_input)

        # Inline scoped progress bar (independent from IMAP/CVE/Endpoint)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        comp_l.addWidget(self.progress_bar)

        # Bottom action strip inside composer card
        bottom_bar = QHBoxLayout()
        bottom_bar.setSpacing(10)

        self.privacy_hint = QLabel("Yerel analiz · Mesaj içerikleri cihazınızdaki yerel AI dışına gönderilmez · 0 / 12.000")
        self.privacy_hint.setTextFormat(Qt.TextFormat.PlainText)
        self.privacy_hint.setProperty("role", "caption")
        self.privacy_hint.setWordWrap(True)
        self.privacy_hint.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        bottom_bar.addWidget(self.privacy_hint, 1)

        self.clear_button = QPushButton("Temizle")
        self.clear_button.setProperty("variant", "ghost")
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.clicked.connect(self.clear_inputs)
        bottom_bar.addWidget(self.clear_button)

        self.analyze_button = QPushButton("Mesajı Analiz Et")
        self.analyze_button.setProperty("variant", "primary")
        self.analyze_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.analyze_button.setIconSize(QSize(15, 15))
        self.analyze_button.clicked.connect(self._emit_analyze)
        bottom_bar.addWidget(self.analyze_button)

        comp_l.addLayout(bottom_bar)
        root.addWidget(self.composer_card)

        # Result Container (hidden until an analysis result is shown)
        self.result_wrapper = QWidget()
        rw_l = QVBoxLayout(self.result_wrapper)
        rw_l.setContentsMargins(0, 0, 0, 0)
        rw_l.setSpacing(8)

        res_head = QHBoxLayout()
        self.result_title_label = QLabel("Analiz Sonucu")
        self.result_title_label.setProperty("role", "card-title")
        res_head.addWidget(self.result_title_label)
        res_head.addStretch(1)
        self.back_overview_btn = QPushButton("Özet Görünüme Dön")
        self.back_overview_btn.setProperty("variant", "ghost")
        self.back_overview_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_overview_btn.clicked.connect(self.show_overview)
        res_head.addWidget(self.back_overview_btn)
        rw_l.addLayout(res_head)

        self.result_card = RiskResultCard(auto_expand=True)
        rw_l.addWidget(self.result_card)
        self.result_wrapper.hide()
        root.addWidget(self.result_wrapper)

        # Real-Data Overview Section (3 Bento Cards + Recent Activities)
        self.overview_wrapper = QWidget()
        ov_l = QVBoxLayout(self.overview_wrapper)
        ov_l.setContentsMargins(0, 0, 0, 0)
        ov_l.setSpacing(14)

        bento_row = QHBoxLayout()
        bento_row.setSpacing(14)

        self.card_history = ClickableBentoCard(
            "Analiz Geçmişi",
            "Yerel SQLite analiz kayıtlarını inceleyin",
            "scroll",
            "#2563EB",
        )
        self.card_history.clicked.connect(lambda: self.navigate_requested.emit("logs"))
        bento_row.addWidget(self.card_history, 1)

        self.card_alerts = ClickableBentoCard(
            "Uyarı Merkezi",
            "İnceleme bekleyen güvenlik olayları",
            "bell",
            "#10B981",
        )
        self.card_alerts.clicked.connect(lambda: self.navigate_requested.emit("alerts"))
        bento_row.addWidget(self.card_alerts, 1)

        self.card_system = ClickableBentoCard(
            "Sistem ve Güvenlik",
            "Salt okunur envanter ve CVE eşleştirme",
            "cpu",
            "#7C3AED",
        )
        self.card_system.clicked.connect(lambda: self.navigate_requested.emit("endpoint"))
        bento_row.addWidget(self.card_system, 1)

        ov_l.addLayout(bento_row)

        # Recent Activities Frosted Strip (Strictly Real SQLite Data)
        self.activity_card = GlassCard(elevated=True)
        act_l = QVBoxLayout(self.activity_card)
        act_l.setContentsMargins(18, 14, 18, 14)
        act_l.setSpacing(10)

        act_head = QHBoxLayout()
        self.activity_title_label = QLabel("Son Aktiviteler")
        self.activity_title_label.setProperty("role", "card-title")
        act_head.addWidget(self.activity_title_label)
        act_head.addStretch(1)
        self.see_all_btn = QPushButton("Tümünü Gör →")
        self.see_all_btn.setProperty("variant", "ghost")
        self.see_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.see_all_btn.clicked.connect(lambda: self.navigate_requested.emit("logs"))
        act_head.addWidget(self.see_all_btn)
        act_l.addLayout(act_head)

        self.activity_items_layout = QHBoxLayout()
        self.activity_items_layout.setSpacing(14)
        act_l.addLayout(self.activity_items_layout)
        ov_l.addWidget(self.activity_card)

        root.addWidget(self.overview_wrapper)
        root.addStretch(1)
        self._render_recent_activities()

    def _load_selected_demo(self) -> None:
        key = str(self.demo_selector.currentData() or self.demo_selector.currentText())
        if key in DEMOS:
            self.message_input.setPlainText(DEMOS[key])

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _update_char_count(self) -> None:
        length = len(self.message_input.toPlainText())
        self.privacy_hint.setText(
            self._tr(
                "phishing.privacy_hint",
                "Yerel analiz · Mesaj içerikleri cihazınızdaki yerel AI dışına gönderilmez · {count} / 12.000",
                count=f"{length:,}",
            )
        )

    def _emit_analyze(self) -> None:
        self.analyze_requested.emit(self.message_input.toPlainText())

    def clear_inputs(self) -> None:
        self.message_input.clear()
        self.result_card.clear()
        self.show_overview()

    def show_overview(self) -> None:
        self.result_wrapper.hide()
        self.overview_wrapper.show()

    def show_result(self, result: dict[str, Any]) -> None:
        self.result_card.set_result(result)
        self.overview_wrapper.hide()
        self.result_wrapper.show()

    def set_busy(self, busy: bool, message: str = "") -> None:
        self.analyze_button.setEnabled(not busy)
        self.import_button.setEnabled(not busy)
        if busy:
            self.progress_bar.show()
            if message:
                self.privacy_hint.setText(message)
        else:
            self.progress_bar.hide()
            self._update_char_count()

    def update_overview_metrics(
        self,
        *,
        total_analyses: int,
        open_alerts: int,
        cached_cves: int,
        allowlist_count: int,
        recent_rows: list[dict[str, Any]],
        new_alerts: int | None = None,
        investigating_alerts: int | None = None,
    ) -> None:
        self._overview_metrics = {
            "total_analyses": total_analyses,
            "open_alerts": open_alerts,
            "cached_cves": cached_cves,
            "allowlist_count": allowlist_count,
            "new_alerts": new_alerts,
            "investigating_alerts": investigating_alerts,
        }
        self._apply_overview_metrics()
        self._recent_rows = list(recent_rows[:3])
        self._render_recent_activities()

    def _apply_overview_metrics(self) -> None:
        m = self._overview_metrics
        if m is None:
            return
        total_analyses = int(m["total_analyses"])
        open_alerts = int(m["open_alerts"])
        cached_cves = int(m["cached_cves"])
        allowlist_count = int(m["allowlist_count"])
        new_alerts = m["new_alerts"]
        investigating_alerts = m["investigating_alerts"]

        self.card_history.set_metric(
            str(total_analyses),
            self._tr("phishing.bento_history_sub_count", "{count} yerel analiz kaydı", count=total_analyses)
            if total_analyses
            else self._tr("phishing.bento_history_sub_empty", "Henüz analiz kaydı yok"),
        )
        if open_alerts:
            if new_alerts is not None and investigating_alerts is not None:
                alert_sub = self._tr(
                    "phishing.bento_alerts_sub_detailed",
                    "{new} yeni · {investigating} inceleniyor · {allowlist} beyaz liste",
                    new=new_alerts,
                    investigating=investigating_alerts,
                    allowlist=allowlist_count,
                )
            else:
                alert_sub = self._tr(
                    "phishing.bento_alerts_sub_open",
                    "{open} açık olay · {allowlist} beyaz liste",
                    open=open_alerts,
                    allowlist=allowlist_count,
                )
        else:
            alert_sub = self._tr(
                "phishing.bento_alerts_sub_empty",
                "Açık olay yok · {allowlist} beyaz liste",
                allowlist=allowlist_count,
            )
        self.card_alerts.set_metric(str(open_alerts), alert_sub)
        self.card_system.set_metric(
            str(cached_cves),
            self._tr(
                "phishing.bento_system_sub_count",
                "{count} yerel CVE önbellekte · Salt okunur denetim",
                count=cached_cves,
            ),
        )

    def _render_recent_activities(self) -> None:
        while self.activity_items_layout.count():
            item = self.activity_items_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

        t = self._tokens
        lang = self._i18n.language if self._i18n is not None else "tr"
        if not self._recent_rows:
            empty = QLabel(
                self._tr(
                    "phishing.activity_empty",
                    "Henüz analiz kaydı bulunmuyor. Yukarıdaki panelden ilk mesaj analizini başlatabilirsiniz.",
                )
            )
            empty.setProperty("role", "caption")
            empty.setWordWrap(True)
            self.activity_items_layout.addWidget(empty, 1)
            return

        for row in self._recent_rows:
            cell = QFrame()
            cell.setObjectName("activityCell")
            cell.setStyleSheet(
                f"QFrame#activityCell {{ background-color: {t.subtle_bg}; border: 1px solid {t.border_hairline}; border-radius: 12px; }}"
            )
            cl = QVBoxLayout(cell)
            cl.setContentsMargins(12, 10, 12, 10)
            cl.setSpacing(4)

            top = QHBoxLayout()
            status_raw = str(row.get("risk_level") or row.get("durum") or "BILGI")
            rstyle = risk_style_for(status_raw, t)
            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(f"background-color: {rstyle.bar}; border-radius: 4px;")
            top.addWidget(dot)

            mod = QLabel(f"{row.get('modül', 'Analiz')} · {risk_level_label_tr(status_raw, lang=lang)}")
            mod.setTextFormat(Qt.TextFormat.PlainText)
            mod.setStyleSheet(f"font-size: 12.5px; font-weight: 700; color: {t.text_primary}; background: transparent;")
            top.addWidget(mod, 1)
            cl.addLayout(top)

            summary = QLabel(str(row.get("özet", ""))[:72] or "—")
            summary.setTextFormat(Qt.TextFormat.PlainText)
            summary.setProperty("role", "caption")
            summary.setWordWrap(True)
            cl.addWidget(summary)

            ts = QLabel(format_timestamp_tr(str(row.get("zaman", ""))))
            ts.setProperty("role", "caption")
            cl.addWidget(ts)

            self.activity_items_layout.addWidget(cell, 1)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.composer_card.apply_theme(tokens)
        self.result_card.apply_theme(tokens)
        self.card_history.apply_theme(tokens)
        self.card_alerts.apply_theme(tokens)
        self.card_system.apply_theme(tokens)
        self.activity_card.apply_theme(tokens)
        self.drop_analyzer_panel.apply_theme(tokens)

        self.import_button.setIcon(IconRegistry.get("upload", color=tokens.text_secondary, size=15))
        self.defang_button.setIcon(IconRegistry.get("link-off", color=tokens.text_secondary, size=15))
        self.url_inspector_button.setIcon(IconRegistry.get("search", color=tokens.text_secondary, size=15))
        self.analyze_button.setIcon(IconRegistry.get("send", color="#FFFFFF", size=15))
        self._render_recent_activities()

    def retranslate_ui(self, i18n) -> None:
        self._i18n = i18n
        self.title_label.setText(i18n.tr("phishing.title"))
        self.subtitle_label.setText(i18n.tr("phishing.subtitle"))
        self.import_button.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_import_eml")))
        self.defang_button.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_defang")))
        self.defang_button.setToolTip(i18n.tr("phishing.btn_defang_tooltip"))
        self.url_inspector_button.setText(escape_qt_mnemonic(i18n.tr("url_inspector.btn_open_from_phishing")))
        self.url_inspector_button.setToolTip(i18n.tr("url_inspector.subtitle"))
        self.demo_label.setText(i18n.tr("phishing.demo_label"))
        demo_key_map = {
            "Sahte HGS / Kargo": "phishing.demo_hgs",
            "Prompt injection e-postası": "phishing.demo_injection",
            "Güvenli toplantı mesajı": "phishing.demo_safe",
        }
        self.demo_selector.blockSignals(True)
        try:
            for idx in range(self.demo_selector.count()):
                canon = str(self.demo_selector.itemData(idx) or self.demo_selector.itemText(idx))
                loc_key = demo_key_map.get(canon)
                if loc_key:
                    self.demo_selector.setItemText(idx, i18n.tr(loc_key))
        finally:
            self.demo_selector.blockSignals(False)
        self.load_demo_btn.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_load_demo")))
        self.message_input.setPlaceholderText(i18n.tr("phishing.input_placeholder"))
        self.clear_button.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_clear")))
        self.analyze_button.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_analyze")))
        self.result_title_label.setText(i18n.tr("phishing.result_title"))
        self.back_overview_btn.setText(escape_qt_mnemonic(i18n.tr("phishing.btn_back_overview")))
        self.card_history.title_label.setText(i18n.tr("phishing.bento_history_title"))
        self.card_alerts.title_label.setText(i18n.tr("phishing.bento_alerts_title"))
        self.card_system.title_label.setText(i18n.tr("phishing.bento_system_title"))
        if self._overview_metrics is not None:
            self._apply_overview_metrics()
        else:
            self.card_history.subtitle_label.setText(i18n.tr("phishing.bento_history_sub"))
            self.card_alerts.subtitle_label.setText(i18n.tr("phishing.bento_alerts_sub"))
            self.card_system.subtitle_label.setText(i18n.tr("phishing.bento_system_sub"))
        self.activity_title_label.setText(i18n.tr("phishing.activity_title"))
        self.see_all_btn.setText(escape_qt_mnemonic(i18n.tr("phishing.activity_see_all")))
        self.result_card.set_language_texts(
            lang=i18n.language,
            empty_badge=i18n.tr("risk_card.empty_badge"),
            empty_title=i18n.tr("risk_card.empty_title"),
            empty_placeholder=i18n.tr("risk_card.empty_placeholder"),
            action_title=i18n.tr("risk_card.action_title"),
        )
        self._update_char_count()
        self._render_recent_activities()
        self.workspace_tabs.setTabText(0, escape_qt_mnemonic(i18n.tr("file_analyzer.tab_message")))
        self.workspace_tabs.setTabText(1, escape_qt_mnemonic(i18n.tr("file_analyzer.tab_file_static")))
        self.drop_analyzer_panel.retranslate_ui(i18n)


__all__ = ["PhishingPage"]
