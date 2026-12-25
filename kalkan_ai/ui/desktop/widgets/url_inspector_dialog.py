"""Theme-aware, i18n-ready URL Unshortener & Homograph/Punycode Inspector dialog (PAKET 3C).

Security Invariants:
- All dynamic QLabels use `Qt.TextFormat.PlainText` (zero HTML/RichText injection).
- All untrusted URL, host, warning, and SSL certificate fields pass through `sanitize_ui_text()`.
- Zero clickable external links; all tables are strictly read-only (`NoEditTriggers`).
"""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.engines.homograph_detector import HomographReport
from kalkan_ai.intelligence.url_unshortener import SslCertSummary, UnshortenResult
from kalkan_ai.ui.desktop.helpers import (
    elide_text,
    escape_qt_mnemonic,
    plain_tooltip_text,
    risk_level_label_tr,
    sanitize_ui_text,
)
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


class UrlInspectorDialog(QDialog):
    """Interactive dialog for offline Homograph/Punycode analysis and consented SSRF-safe link unshortening."""

    homograph_requested = Signal(str)
    unshorten_requested = Signal(str, bool)  # (raw_url, offline_only)

    def __init__(
        self,
        *,
        tokens: ThemeTokens = LIGHT_TOKENS,
        i18n: I18nManager | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._tokens = tokens
        self._i18n = i18n
        self._busy = False
        self._last_homograph: HomographReport | None = None
        self._last_unshorten: UnshortenResult | None = None

        self.setMinimumSize(780, 640)
        self.resize(840, 690)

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

        # Input & Action Bar
        input_row = QHBoxLayout()
        input_row.setSpacing(8)
        self.url_input = QLineEdit()
        self.url_input.setMinimumHeight(38)
        self.url_input.returnPressed.connect(self._emit_homograph)
        input_row.addWidget(self.url_input, 1)

        self.offline_checkbox = QCheckBox()
        self.offline_checkbox.setChecked(False)
        input_row.addWidget(self.offline_checkbox)
        root.addLayout(input_row)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.homograph_button = QPushButton()
        self.homograph_button.setProperty("variant", "primary")
        self.homograph_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.homograph_button.clicked.connect(self._emit_homograph)
        btn_row.addWidget(self.homograph_button)

        self.unshorten_button = QPushButton()
        self.unshorten_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.unshorten_button.clicked.connect(self._emit_unshorten)
        btn_row.addWidget(self.unshorten_button)
        btn_row.addStretch(1)

        self.close_button = QPushButton()
        self.close_button.setProperty("variant", "ghost")
        self.close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_button.clicked.connect(self.close)
        btn_row.addWidget(self.close_button)
        root.addLayout(btn_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        root.addWidget(self.progress_bar)

        self.status_label = QLabel()
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setProperty("role", "caption")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # Section 1: Homograph & Punycode Card
        self.homograph_card = GlassCard(elevated=True)
        hc_l = QVBoxLayout(self.homograph_card)
        hc_l.setContentsMargins(14, 12, 14, 12)
        hc_l.setSpacing(8)

        self.homograph_section_label = QLabel()
        self.homograph_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.homograph_section_label.setProperty("role", "section-title")
        hc_l.addWidget(self.homograph_section_label)

        self.homograph_summary_label = QLabel("—")
        self.homograph_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.homograph_summary_label.setWordWrap(True)
        hc_l.addWidget(self.homograph_summary_label)

        self.confusables_table = KalkanTableWidget(["Konum", "Karakter", "Unicode", "Alfabe", "Benzediği Harf"])
        self.confusables_table.setMinimumHeight(110)
        self.confusables_table.setColumnWidth(0, 70)
        self.confusables_table.setColumnWidth(1, 80)
        self.confusables_table.setColumnWidth(2, 100)
        self.confusables_table.setColumnWidth(3, 120)
        hc_l.addWidget(self.confusables_table)
        root.addWidget(self.homograph_card, 1)

        # Section 2: Redirect Chain Card
        self.unshorten_card = GlassCard(elevated=True)
        uc_l = QVBoxLayout(self.unshorten_card)
        uc_l.setContentsMargins(14, 12, 14, 12)
        uc_l.setSpacing(8)

        self.unshorten_section_label = QLabel()
        self.unshorten_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.unshorten_section_label.setProperty("role", "section-title")
        uc_l.addWidget(self.unshorten_section_label)

        self.hops_table = KalkanTableWidget(["Adım", "HTTP", "Yöntem", "Hedef URL (Etkisizleştirilmiş)", "Çözülen IP"])
        self.hops_table.setMinimumHeight(120)
        self.hops_table.setColumnWidth(0, 56)
        self.hops_table.setColumnWidth(1, 66)
        self.hops_table.setColumnWidth(2, 74)
        self.hops_table.setColumnWidth(3, 390)
        uc_l.addWidget(self.hops_table)
        root.addWidget(self.unshorten_card, 1)

        # Section 3: SSL Certificate Summary Card
        self.ssl_card = GlassCard(elevated=True)
        sc_l = QVBoxLayout(self.ssl_card)
        sc_l.setContentsMargins(14, 10, 14, 10)
        sc_l.setSpacing(6)

        self.ssl_section_label = QLabel()
        self.ssl_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ssl_section_label.setProperty("role", "section-title")
        sc_l.addWidget(self.ssl_section_label)

        self.ssl_summary_label = QLabel()
        self.ssl_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ssl_summary_label.setWordWrap(True)
        sc_l.addWidget(self.ssl_summary_label)
        root.addWidget(self.ssl_card)

        self.retranslate_ui(i18n or I18nManager(language="tr"))
        self.apply_theme(tokens)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _emit_homograph(self) -> None:
        self.homograph_requested.emit(self.url_input.text().strip())

    def _emit_unshorten(self) -> None:
        if not self._busy:
            self.unshorten_requested.emit(self.url_input.text().strip(), self.offline_checkbox.isChecked())

    def set_url(self, raw_url: str) -> None:
        self.url_input.setText(str(raw_url or "").strip())

    def set_busy(self, busy: bool, message: str = "") -> None:
        self._busy = bool(busy)
        self.unshorten_button.setEnabled(not self._busy)
        if self._busy:
            self.progress_bar.show()
            if message:
                self.status_label.setText(sanitize_ui_text(message, max_len=180))
        else:
            self.progress_bar.hide()

    def set_status_message(self, message: str) -> None:
        self.status_label.setText(sanitize_ui_text(message, max_len=240))

    def show_homograph_report(self, report: HomographReport) -> None:
        """Render offline Homograph/Punycode findings safely with PlainText + defanging."""
        self._last_homograph = report
        lang = self._i18n.language if self._i18n is not None else "tr"
        ascii_safe = sanitize_ui_text(report.ascii_host, defang_all_dots=True) or "—"
        unicode_safe = sanitize_ui_text(report.unicode_host, defang_all_dots=True) or "—"
        scripts_safe = ", ".join(report.detected_scripts) if report.detected_scripts else "—"
        risk_disp = risk_level_label_tr(report.risk_level, lang=lang)

        if report.brand_match is not None:
            bm = report.brand_match
            brand_safe = sanitize_ui_text(bm.target_brand, defang_all_dots=True)
            brand_text = f"{brand_safe} (d={bm.distance})"
        else:
            brand_text = self._tr("url_inspector.no_brand_match", "Korunan marka taklidi saptanmadı")

        lines = [
            f"{self._tr('url_inspector.label_ascii_host', 'ASCII / Punycode')}: {ascii_safe}",
            f"{self._tr('url_inspector.label_unicode_host', 'Unicode Görünüm')}: {unicode_safe}",
            f"{self._tr('url_inspector.label_scripts', 'Alfabeler')}: {scripts_safe} · "
            f"{self._tr('url_inspector.label_risk', 'Risk')}: {risk_disp}",
            f"{self._tr('url_inspector.label_brand', 'Marka Benzerliği')}: {brand_text}",
        ]
        for warn in report.warnings[:3]:
            lines.append(f"• {sanitize_ui_text(warn, max_len=180, defang_all_dots=True)}")
        self.homograph_summary_label.setText("\n".join(lines))

        self.confusables_table.blockSignals(True)
        self.confusables_table.setUpdatesEnabled(False)
        try:
            self.confusables_table.setRowCount(len(report.confusable_chars))
            for row, item in enumerate(report.confusable_chars):
                self.confusables_table.setItem(row, 0, QTableWidgetItem(str(item.index)))
                self.confusables_table.setItem(row, 1, QTableWidgetItem(sanitize_ui_text(item.char, max_len=8)))
                self.confusables_table.setItem(row, 2, QTableWidgetItem(sanitize_ui_text(item.code_point, max_len=16)))
                self.confusables_table.setItem(row, 3, QTableWidgetItem(sanitize_ui_text(item.script, max_len=24)))
                looks_item = QTableWidgetItem(sanitize_ui_text(item.looks_like, max_len=8))
                looks_item.setToolTip(plain_tooltip_text(sanitize_ui_text(item.unicode_name, max_len=120)))
                self.confusables_table.setItem(row, 4, looks_item)
        finally:
            self.confusables_table.setUpdatesEnabled(True)
            self.confusables_table.blockSignals(False)

    def show_unshorten_result(self, result: UnshortenResult) -> None:
        """Render verified redirect chain and sanitized SSL certificate summary."""
        self._last_unshorten = result
        self.hops_table.blockSignals(True)
        self.hops_table.setUpdatesEnabled(False)
        try:
            self.hops_table.setRowCount(len(result.hops))
            for row, hop in enumerate(result.hops):
                url_safe = sanitize_ui_text(hop.url, defang_all_dots=True)
                ip_safe = sanitize_ui_text(hop.resolved_ip, max_len=64)
                self.hops_table.setItem(row, 0, QTableWidgetItem(str(hop.hop_number)))
                self.hops_table.setItem(row, 1, QTableWidgetItem(str(hop.status_code)))
                self.hops_table.setItem(row, 2, QTableWidgetItem(sanitize_ui_text(hop.method, max_len=12)))
                url_item = QTableWidgetItem(elide_text(url_safe, 72))
                url_item.setToolTip(plain_tooltip_text(elide_text(url_safe, 320)))
                self.hops_table.setItem(row, 3, url_item)
                self.hops_table.setItem(row, 4, QTableWidgetItem(ip_safe))
        finally:
            self.hops_table.setUpdatesEnabled(True)
            self.hops_table.blockSignals(False)

        self._render_ssl_summary(result.ssl_summary)
        if result.stopped_reason:
            self.set_status_message(result.stopped_reason)

    def _render_ssl_summary(self, ssl_summary: SslCertSummary | None) -> None:
        if ssl_summary is None:
            self.ssl_summary_label.setText(
                self._tr(
                    "url_inspector.ssl_empty",
                    "HTTPS bağlantısı tamamlandığında salt okunur SSL sertifika özeti burada görünür.",
                )
            )
            return

        subj = sanitize_ui_text(ssl_summary.subject_cn, max_len=120, defang_all_dots=True) or "—"
        issuer = sanitize_ui_text(ssl_summary.issuer, max_len=140) or "—"
        nb = sanitize_ui_text(ssl_summary.not_before, max_len=48) or "—"
        na = sanitize_ui_text(ssl_summary.not_after, max_len=48) or "—"
        if ssl_summary.is_expired:
            status_txt = self._tr("url_inspector.ssl_status_expired", "Süresi Dolmuş")
        elif ssl_summary.days_remaining is not None:
            status_txt = self._tr(
                "url_inspector.ssl_status_valid",
                "Geçerli ({days} gün kaldı)",
                days=ssl_summary.days_remaining,
            )
        else:
            status_txt = "—"

        lines = [
            f"{self._tr('url_inspector.ssl_subject', 'Konu (CN)')}: {subj}",
            f"{self._tr('url_inspector.ssl_issuer', 'Sağlayıcı (Issuer)')}: {issuer}",
            f"{self._tr('url_inspector.ssl_validity', 'Geçerlilik')}: {nb} → {na} · {status_txt}",
            f"{self._tr('url_inspector.ssl_san_count', 'SAN Sayısı')}: {ssl_summary.san_count}",
        ]
        self.ssl_summary_label.setText("\n".join(lines))

    def retranslate_ui(self, i18n: I18nManager) -> None:
        self._i18n = i18n
        self.setWindowTitle(i18n.tr("url_inspector.title"))
        self.title_label.setText(i18n.tr("url_inspector.title"))
        self.subtitle_label.setText(i18n.tr("url_inspector.subtitle"))
        self.url_input.setPlaceholderText(i18n.tr("url_inspector.input_placeholder"))
        self.offline_checkbox.setText(i18n.tr("url_inspector.offline_checkbox"))
        self.homograph_button.setText(escape_qt_mnemonic(i18n.tr("url_inspector.btn_homograph")))
        self.unshorten_button.setText(escape_qt_mnemonic(i18n.tr("url_inspector.btn_unshorten")))
        self.close_button.setText(escape_qt_mnemonic(i18n.tr("common.close")))
        self.homograph_section_label.setText(i18n.tr("url_inspector.homograph_section"))
        self.unshorten_section_label.setText(i18n.tr("url_inspector.unshorten_section"))
        self.ssl_section_label.setText(i18n.tr("url_inspector.ssl_section"))
        self.confusables_table.setHorizontalHeaderLabels([
            i18n.tr("url_inspector.col_index"),
            i18n.tr("url_inspector.col_char"),
            i18n.tr("url_inspector.col_code_point"),
            i18n.tr("url_inspector.col_script"),
            i18n.tr("url_inspector.col_looks_like"),
        ])
        self.hops_table.setHorizontalHeaderLabels([
            i18n.tr("url_inspector.col_hop"),
            i18n.tr("url_inspector.col_status"),
            i18n.tr("url_inspector.col_method"),
            i18n.tr("url_inspector.col_url"),
            i18n.tr("url_inspector.col_ip"),
        ])
        if self._last_homograph is not None:
            self.show_homograph_report(self._last_homograph)
        if self._last_unshorten is not None:
            self.show_unshorten_result(self._last_unshorten)
        else:
            self.status_label.setText(i18n.tr("url_inspector.status_ready"))
            self._render_ssl_summary(None)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.homograph_card.apply_theme(tokens)
        self.unshorten_card.apply_theme(tokens)
        self.ssl_card.apply_theme(tokens)
        self.confusables_table.apply_theme(tokens)
        self.hops_table.apply_theme(tokens)


__all__ = ["UrlInspectorDialog"]
