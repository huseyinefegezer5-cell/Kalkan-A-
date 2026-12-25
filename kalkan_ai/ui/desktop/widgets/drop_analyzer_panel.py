"""Drag-and-drop static file & .eml analyzer panel with live-state i18n and strict sanitization (PAKET 3D).

Security Invariants:
- Accepts ONLY local regular file paths on drop (rejects directories and remote URLs cleanly).
- All dynamic QLabels use `Qt.TextFormat.PlainText` (zero HTML/RichText injection).
- All untrusted filenames, headers, strings, IOCs, and attachment names pass through `sanitize_ui_text()`.
- Zero clickable external links; all tables are strictly read-only (`NoEditTriggers`).
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.engines.file_static_analyzer import FileStaticAnalysisReport
from kalkan_ai.ui.desktop.helpers import (
    elide_text,
    escape_qt_mnemonic,
    plain_tooltip_text,
    risk_level_label_tr,
    sanitize_ui_text,
    threat_verdict_label_tr,
)
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


def _format_size(size_bytes: int) -> str:
    n = max(0, int(size_bytes))
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KB"
    return f"{n / (1024.0 * 1024.0):.2f} MB"


class DropAnalyzerPanel(QWidget):
    """Drag-and-drop offline static file & .eml analyzer panel."""

    file_analyze_requested = Signal(str)

    def __init__(
        self,
        *,
        tokens: ThemeTokens = LIGHT_TOKENS,
        i18n: I18nManager | None = None,
        file_picker_fn: Callable[..., tuple[str, str]] | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._tokens = tokens
        self._i18n = i18n
        self._file_picker_fn = file_picker_fn or QFileDialog.getOpenFileName
        self._busy = False
        self._last_report: FileStaticAnalysisReport | None = None

        self.setAcceptDrops(True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.scroll = QScrollArea(self)
        self.scroll.setWidgetResizable(True)
        outer.addWidget(self.scroll, 1)

        container = QWidget()
        self.scroll.setWidget(container)
        root = QVBoxLayout(container)
        root.setContentsMargins(28, 10, 28, 24)
        root.setSpacing(14)

        # Drop Zone Card
        self.drop_card = GlassCard(elevated=True)
        dc_l = QVBoxLayout(self.drop_card)
        dc_l.setContentsMargins(18, 16, 18, 16)
        dc_l.setSpacing(10)

        drop_row = QHBoxLayout()
        drop_row.setSpacing(12)
        self.drop_hint_label = QLabel()
        self.drop_hint_label.setTextFormat(Qt.TextFormat.PlainText)
        self.drop_hint_label.setWordWrap(True)
        drop_row.addWidget(self.drop_hint_label, 1)

        self.browse_button = QPushButton()
        self.browse_button.setProperty("variant", "primary")
        self.browse_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.browse_button.clicked.connect(self._browse_file)
        drop_row.addWidget(self.browse_button)
        dc_l.addLayout(drop_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        dc_l.addWidget(self.progress_bar)

        self.status_label = QLabel()
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setProperty("role", "caption")
        self.status_label.setWordWrap(True)
        dc_l.addWidget(self.status_label)
        root.addWidget(self.drop_card)

        # 1. File Identity, Hashes & Entropy Card
        self.identity_card = GlassCard(elevated=True)
        ic_l = QVBoxLayout(self.identity_card)
        ic_l.setContentsMargins(16, 12, 16, 12)
        ic_l.setSpacing(8)

        self.identity_section_label = QLabel()
        self.identity_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.identity_section_label.setProperty("role", "section-title")
        ic_l.addWidget(self.identity_section_label)

        self.identity_summary_label = QLabel("—")
        self.identity_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.identity_summary_label.setWordWrap(True)
        ic_l.addWidget(self.identity_summary_label)
        root.addWidget(self.identity_card)

        # 2. Local Pattern Rules Card
        self.rules_card = GlassCard(elevated=True)
        rc_l = QVBoxLayout(self.rules_card)
        rc_l.setContentsMargins(16, 12, 16, 12)
        rc_l.setSpacing(8)

        self.rules_section_label = QLabel()
        self.rules_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rules_section_label.setProperty("role", "section-title")
        rc_l.addWidget(self.rules_section_label)

        self.rules_table = KalkanTableWidget(["Kural ID", "Önem", "MITRE", "Kural Adı", "Eşleşen Desenler"])
        self.rules_table.setMinimumHeight(115)
        self.rules_table.setColumnWidth(0, 175)
        self.rules_table.setColumnWidth(1, 80)
        self.rules_table.setColumnWidth(2, 95)
        self.rules_table.setColumnWidth(3, 210)
        rc_l.addWidget(self.rules_table)
        root.addWidget(self.rules_card)

        # 3. .eml Details & Attachments Card (visible ONLY when .eml report is loaded)
        self.eml_card = GlassCard(elevated=True)
        ec_l = QVBoxLayout(self.eml_card)
        ec_l.setContentsMargins(16, 12, 16, 12)
        ec_l.setSpacing(8)

        self.eml_section_label = QLabel()
        self.eml_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.eml_section_label.setProperty("role", "section-title")
        ec_l.addWidget(self.eml_section_label)

        self.eml_summary_label = QLabel("—")
        self.eml_summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.eml_summary_label.setWordWrap(True)
        ec_l.addWidget(self.eml_summary_label)

        self.eml_attachments_table = KalkanTableWidget(["Ek Dosya", "Boyut", "SHA-256", "Denetim", "Kural Eşleşmesi"])
        self.eml_attachments_table.setMinimumHeight(105)
        self.eml_attachments_table.setColumnWidth(0, 180)
        self.eml_attachments_table.setColumnWidth(1, 80)
        self.eml_attachments_table.setColumnWidth(2, 180)
        self.eml_attachments_table.setColumnWidth(3, 140)
        ec_l.addWidget(self.eml_attachments_table)
        self.eml_card.hide()
        root.addWidget(self.eml_card)

        # 4. Extracted IOCs & Local Threat Intel Cross-Check Card
        self.ioc_card = GlassCard(elevated=True)
        ioc_l = QVBoxLayout(self.ioc_card)
        ioc_l.setContentsMargins(16, 12, 16, 12)
        ioc_l.setSpacing(8)

        self.ioc_section_label = QLabel()
        self.ioc_section_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ioc_section_label.setProperty("role", "section-title")
        ioc_l.addWidget(self.ioc_section_label)

        self.ioc_table = KalkanTableWidget(["Tür", "Gösterge (Etkisizleştirilmiş)", "Kaynak", "Yerel İstihbarat / Feed"])
        self.ioc_table.setMinimumHeight(125)
        self.ioc_table.setColumnWidth(0, 76)
        self.ioc_table.setColumnWidth(1, 310)
        self.ioc_table.setColumnWidth(2, 110)
        ioc_l.addWidget(self.ioc_table)
        root.addWidget(self.ioc_card)

        root.addStretch(1)

        self.retranslate_ui(i18n or I18nManager(language="tr"))
        self.apply_theme(tokens)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _browse_file(self) -> None:
        if self._busy:
            return
        path, _ = self._file_picker_fn(
            self,
            self._tr("file_analyzer.picker_title", "Statik Analiz İçin Yerel Dosya Seç"),
            "",
            "All Files (*.*);;Email (*.eml)",
        )
        if path:
            self.submit_file_path(path)

    def submit_file_path(self, raw_path: str) -> bool:
        """Validate dropped/selected local file path before emitting analysis request."""
        cleaned = str(raw_path or "").strip()
        if not cleaned:
            return False
        p = Path(cleaned)
        if p.exists() and p.is_dir():
            self.set_status_message(
                self._tr("file_analyzer.drop_invalid_dir", "Dizinler analiz edilemez; lütfen tek bir yerel dosya bırakın.")
            )
            return False
        self.file_analyze_requested.emit(str(p))
        return True

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        md = event.mimeData()
        if md is not None and md.hasUrls():
            event.acceptProposedAction()
            return
        event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        md = event.mimeData()
        if md is not None and md.hasUrls():
            event.acceptProposedAction()
            return
        event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802
        md = event.mimeData()
        if md is None or not md.hasUrls():
            event.ignore()
            return
        urls = md.urls()
        if not urls:
            event.ignore()
            return
        first = urls[0]
        if not first.isLocalFile():
            self.set_status_message(
                self._tr("file_analyzer.drop_invalid_remote", "Yalnızca yerel dosyalar kabul edilir; uzak bağlantılar reddedildi.")
            )
            event.ignore()
            return
        local_path = first.toLocalFile()
        if self.submit_file_path(local_path):
            event.acceptProposedAction()
        else:
            event.ignore()

    def set_busy(self, busy: bool, message: str = "") -> None:
        self._busy = bool(busy)
        self.browse_button.setEnabled(not self._busy)
        if self._busy:
            self.progress_bar.show()
            if message:
                self.status_label.setText(sanitize_ui_text(message, max_len=180))
        else:
            self.progress_bar.hide()

    def set_status_message(self, message: str) -> None:
        self.status_label.setText(sanitize_ui_text(message, max_len=240))

    def show_report(self, report: FileStaticAnalysisReport) -> None:
        """Render FileStaticAnalysisReport safely with PlainText, defanging, and live-state preservation."""
        self._last_report = report
        lang = self._i18n.language if self._i18n is not None else "tr"

        if not report.ok:
            safe_err = sanitize_ui_text(report.error, max_len=220)
            self.set_status_message(safe_err)
            self.identity_summary_label.setText(safe_err)
            self.eml_card.hide()
            for tbl in (self.rules_table, self.eml_attachments_table, self.ioc_table):
                tbl.setRowCount(0)
            return

        # 1. File Identity, Hashes, Magic vs Ext, Entropy
        name_safe = sanitize_ui_text(report.file_name, max_len=120)
        ext_disp = sanitize_ui_text(report.file_extension or "(yok)", max_len=24)
        magic_disp = sanitize_ui_text(report.magic_type, max_len=36)
        risk_disp = risk_level_label_tr(report.risk_level, lang=lang)

        if report.high_entropy:
            ent_note = (
                self._tr("file_analyzer.entropy_compressed", "Doğal sıkıştırılmış format")
                if report.naturally_compressed
                else self._tr("file_analyzer.entropy_high", "Yüksek entropi (paketlenmiş/gizlenmiş şüphesi)")
            )
        else:
            ent_note = self._tr("file_analyzer.entropy_normal", "Normal entropi")

        masq_suffix = (
            f" · [{self._tr('file_analyzer.masquerading_badge', 'UZANTI UYUŞMAZLIĞI (MASQUERADING)')}]"
            if report.extension_mismatch
            else ""
        )
        lines = [
            f"{self._tr('file_analyzer.label_file', 'Dosya')}: {name_safe} ({_format_size(report.size_bytes)}) · "
            f"{self._tr('file_analyzer.label_risk', 'Statik Risk')}: {risk_disp}",
            f"{self._tr('file_analyzer.label_magic', 'Tür (Magic vs Uzantı)')}: {magic_disp} vs {ext_disp}{masq_suffix}",
            f"{self._tr('file_analyzer.label_entropy', 'Shannon Entropisi')}: {report.shannon_entropy:.3f} / 8.0 ({ent_note})",
            f"SHA-256: {report.sha256}",
            f"SHA-1: {report.sha1} · MD5: {report.md5}",
        ]
        for w in report.warnings[:4]:
            lines.append(f"• {sanitize_ui_text(w, max_len=180, defang_all_dots=True)}")
        self.identity_summary_label.setText("\n".join(lines))

        # 2. Local Pattern Rule Matches
        self.rules_table.blockSignals(True)
        self.rules_table.setUpdatesEnabled(False)
        try:
            self.rules_table.setRowCount(len(report.rule_matches))
            for row, m in enumerate(report.rule_matches):
                self.rules_table.setItem(row, 0, QTableWidgetItem(sanitize_ui_text(m.rule_id, max_len=48)))
                self.rules_table.setItem(row, 1, QTableWidgetItem(risk_level_label_tr(m.severity, lang=lang)))
                self.rules_table.setItem(row, 2, QTableWidgetItem(sanitize_ui_text(m.mitre_id or "—", max_len=24)))
                name_item = QTableWidgetItem(sanitize_ui_text(m.name, max_len=64))
                desc = m.description_en if lang.startswith("en") else m.description_tr
                name_item.setToolTip(plain_tooltip_text(sanitize_ui_text(desc, max_len=240)))
                self.rules_table.setItem(row, 3, name_item)
                pats = sanitize_ui_text(", ".join(m.matched_patterns), max_len=120)
                self.rules_table.setItem(row, 4, QTableWidgetItem(pats))
        finally:
            self.rules_table.setUpdatesEnabled(True)
            self.rules_table.blockSignals(False)

        # 3. .eml Summary & Attachments
        if report.eml_details is not None:
            eml = report.eml_details
            eml_lines = [
                f"From: {sanitize_ui_text(eml.from_header, max_len=140, defang_all_dots=True) or '—'}",
                f"Reply-To: {sanitize_ui_text(eml.reply_to, max_len=140, defang_all_dots=True) or '—'}"
                + (" [UYUŞMAZLIK / MISMATCH]" if eml.reply_to_mismatch else ""),
                f"Return-Path: {sanitize_ui_text(eml.return_path, max_len=140, defang_all_dots=True) or '—'}",
                f"Subject: {sanitize_ui_text(eml.subject, max_len=160) or '—'}",
                f"Date: {sanitize_ui_text(eml.date, max_len=80) or '—'}",
                f"SPF: {eml.spf_status.upper()} · DKIM: {eml.dkim_status.upper()} · DMARC: {eml.dmarc_status.upper()}",
            ]
            self.eml_summary_label.setText("\n".join(eml_lines))

            self.eml_attachments_table.blockSignals(True)
            self.eml_attachments_table.setUpdatesEnabled(False)
            try:
                self.eml_attachments_table.setRowCount(len(eml.attachments))
                for row, att in enumerate(eml.attachments):
                    att_name = sanitize_ui_text(att.filename, max_len=64)
                    flags: list[str] = []
                    if att.dangerous:
                        flags.append("DANGEROUS")
                    if att.double_extension:
                        flags.append("DOUBLE_EXT")
                    if att.bidi_spoof:
                        flags.append("BIDI")
                    audit_str = ", ".join(flags) if flags else "OK"
                    rule_str = ", ".join(m.rule_id for m in att.rule_matches) or "—"
                    self.eml_attachments_table.setItem(row, 0, QTableWidgetItem(att_name))
                    self.eml_attachments_table.setItem(row, 1, QTableWidgetItem(_format_size(att.size_bytes)))
                    sha_item = QTableWidgetItem(elide_text(att.sha256, 20))
                    sha_item.setToolTip(plain_tooltip_text(att.sha256))
                    self.eml_attachments_table.setItem(row, 2, sha_item)
                    self.eml_attachments_table.setItem(row, 3, QTableWidgetItem(audit_str))
                    self.eml_attachments_table.setItem(row, 4, QTableWidgetItem(sanitize_ui_text(rule_str, max_len=64)))
            finally:
                self.eml_attachments_table.setUpdatesEnabled(True)
                self.eml_attachments_table.blockSignals(False)
            self.eml_card.show()
        else:
            self.eml_card.hide()
            self.eml_attachments_table.setRowCount(0)

        # 4. Extracted IOCs + File SHA-256 + Local Threat Intel Cross-Check
        intel_by_key = {(m.ioc_type, m.value_norm): m for m in report.local_intel_matches}
        rows_to_render: list[tuple[str, str, str]] = [("sha256", report.sha256, "file_hash")]
        seen_render: set[tuple[str, str]] = {("sha256", report.sha256)}
        for item in report.extracted_iocs:
            key = (item.ioc_type, item.value_norm)
            if key not in seen_render:
                seen_render.add(key)
                rows_to_render.append((item.ioc_type, item.value_norm, item.source))
        for m in report.local_intel_matches:
            key = (m.ioc_type, m.value_norm)
            if key not in seen_render:
                seen_render.add(key)
                rows_to_render.append((m.ioc_type, m.value_norm, "local_intel"))

        self.ioc_table.blockSignals(True)
        self.ioc_table.setUpdatesEnabled(False)
        try:
            self.ioc_table.setRowCount(len(rows_to_render))
            no_match_txt = self._tr("file_analyzer.ioc_no_match", "Yerel DB'de kayıt yok")
            for row, (itype, val_norm, src_tag) in enumerate(rows_to_render):
                val_safe = sanitize_ui_text(val_norm, defang_all_dots=(itype in {"domain", "url"}))
                match = intel_by_key.get((itype, val_norm))
                if match is not None:
                    parts = [f"DB({match.seen_count}x · {risk_level_label_tr(match.max_risk_level, lang=lang)})"]
                    if match.feed_verdicts:
                        fv = "/".join(threat_verdict_label_tr(v, lang=lang) for v in match.feed_verdicts)
                        parts.append(f"Feed({match.feed_count}): {fv}")
                    if match.enrichment_verdicts:
                        ev = "/".join(threat_verdict_label_tr(v, lang=lang) for v in match.enrichment_verdicts)
                        parts.append(f"Cache({match.enrichment_count}): {ev}")
                    intel_disp = " · ".join(parts)
                else:
                    intel_disp = no_match_txt

                self.ioc_table.setItem(row, 0, QTableWidgetItem(itype.upper()))
                val_item = QTableWidgetItem(elide_text(val_safe, 58))
                val_item.setToolTip(plain_tooltip_text(elide_text(val_safe, 300)))
                self.ioc_table.setItem(row, 1, val_item)
                self.ioc_table.setItem(row, 2, QTableWidgetItem(sanitize_ui_text(src_tag, max_len=24)))
                intel_item = QTableWidgetItem(sanitize_ui_text(intel_disp, max_len=96))
                intel_item.setToolTip(plain_tooltip_text(sanitize_ui_text(intel_disp, max_len=240)))
                self.ioc_table.setItem(row, 3, intel_item)
        finally:
            self.ioc_table.setUpdatesEnabled(True)
            self.ioc_table.blockSignals(False)

        self.set_status_message(
            f"{name_safe} · {risk_disp} · {len(report.rule_matches)} kural · {len(report.local_intel_matches)} yerel IOC eşleşmesi"
            if not lang.startswith("en")
            else f"{name_safe} · {risk_disp} · {len(report.rule_matches)} rules · {len(report.local_intel_matches)} local IOC matches"
        )

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate static labels and re-render any active report without losing screen state."""
        self._i18n = i18n
        self.drop_hint_label.setText(i18n.tr("file_analyzer.drop_hint"))
        self.browse_button.setText(escape_qt_mnemonic(i18n.tr("file_analyzer.browse_button")))
        self.identity_section_label.setText(i18n.tr("file_analyzer.identity_section"))
        self.rules_section_label.setText(i18n.tr("file_analyzer.rules_section"))
        self.eml_section_label.setText(i18n.tr("file_analyzer.eml_section"))
        self.ioc_section_label.setText(i18n.tr("file_analyzer.ioc_section"))

        self.rules_table.setHorizontalHeaderLabels([
            i18n.tr("file_analyzer.rule_col_id"),
            i18n.tr("file_analyzer.rule_col_severity"),
            i18n.tr("file_analyzer.rule_col_mitre"),
            i18n.tr("file_analyzer.rule_col_name"),
            i18n.tr("file_analyzer.rule_col_patterns"),
        ])
        self.eml_attachments_table.setHorizontalHeaderLabels([
            i18n.tr("file_analyzer.att_col_name"),
            i18n.tr("file_analyzer.att_col_size"),
            i18n.tr("file_analyzer.att_col_sha256"),
            i18n.tr("file_analyzer.att_col_audit"),
            i18n.tr("file_analyzer.att_col_rules"),
        ])
        self.ioc_table.setHorizontalHeaderLabels([
            i18n.tr("file_analyzer.ioc_col_type"),
            i18n.tr("file_analyzer.ioc_col_value"),
            i18n.tr("file_analyzer.ioc_col_source"),
            i18n.tr("file_analyzer.ioc_col_intel"),
        ])

        if self._last_report is not None:
            self.show_report(self._last_report)
        else:
            self.status_label.setText(i18n.tr("file_analyzer.status_ready"))

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        for card in (self.drop_card, self.identity_card, self.rules_card, self.eml_card, self.ioc_card):
            card.apply_theme(tokens)
        for tbl in (self.rules_table, self.eml_attachments_table, self.ioc_table):
            tbl.apply_theme(tokens)


__all__ = ["DropAnalyzerPanel"]
