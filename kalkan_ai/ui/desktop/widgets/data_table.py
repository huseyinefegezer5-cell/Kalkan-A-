"""Read-only styled table widget with pill badge delegate for risk and status columns."""
from __future__ import annotations

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QStyle,
    QStyledItemDelegate,
    QTableWidget,
    QWidget,
)

from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens, risk_style_for


class BadgeDelegate(QStyledItemDelegate):
    """Paints clean theme-aware rounded status/risk pills inside table cells."""

    def __init__(self, tokens: ThemeTokens = LIGHT_TOKENS, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = tokens

    def set_tokens(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens

    def _resolve_colors(self, text: str) -> tuple[str, str, str]:
        up = (text or "").strip().replace("i", "İ").replace("ı", "I").upper()
        if up in {
            "KRİTİK", "KRITIK", "CRITICAL", "TEHLİKELİ", "TEHLIKELI",
            "AKTİF SÖMÜRÜ", "AKTIF SÖMÜRÜ", "EVET", "YÜKSEK", "YUKSEK", "HIGH",
        }:
            critical_set = {
                "KRİTİK", "KRITIK", "CRITICAL", "TEHLİKELİ", "TEHLIKELI",
                "AKTİF SÖMÜRÜ", "AKTIF SÖMÜRÜ", "EVET",
            }
            st = risk_style_for("CRITICAL" if up in critical_set else "HIGH", self._tokens)
            return st.bg, st.fg, st.border
        if up in {"ŞÜPHELİ", "SUPHELI", "MEDIUM", "İNCELE", "INCELE", "YENİ", "YENI", "NEW", "İNCELENİYOR", "INVESTIGATING", "TAHMİNİ", "TAHMINI", "TARTIŞMALI", "TARTISMALI", "DISPUTED"}:
            st = risk_style_for("MEDIUM", self._tokens)
            return st.bg, st.fg, st.border
        if up in {"GÜVENLİ", "GUVENLI", "SAFE", "ÇÖZÜLDÜ", "RESOLVED", "İNCELENDİ", "BEYAZ LİSTE", "TOPLANDI", "COLLECTED", "KESİN SÜRÜM", "KESIN SÜRÜM"}:
            st = risk_style_for("SAFE", self._tokens)
            return st.bg, st.fg, st.border
        if up in {"DÜŞÜK", "LOW", "YANLIŞ ALARM", "FALSE_POSITIVE", "REDDEDİLDİ", "REDDEDILDI", "REJECTED"}:
            st = risk_style_for("LOW", self._tokens)
            return st.bg, st.fg, st.border
        # Numeric CVSS score pills (0.0 – 10.0), including versioned labels like "9.8 (v3.1)"
        try:
            lead_token = up.split()[0] if up else ""
            score = float(lead_token.replace(",", "."))
            if 0.0 <= score <= 10.0:
                lvl = "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM" if score >= 4.0 else "LOW"
                st = risk_style_for(lvl, self._tokens)
                return st.bg, st.fg, st.border
        except ValueError:
            pass
        return self._tokens.subtle_bg, self._tokens.text_secondary, self._tokens.border_hairline

    def sizeHint(self, option, index) -> QSize:  # noqa: N802
        base = super().sizeHint(option, index)
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "").strip()
        if not text:
            return base
        font = QFont(option.font)
        font.setPointSize(9)
        font.setWeight(QFont.Weight.DemiBold)
        fm = option.fontMetrics if hasattr(option, "fontMetrics") else None
        from PySide6.QtGui import QFontMetrics

        width = QFontMetrics(font).horizontalAdvance(text) + 36
        return QSize(max(base.width(), width, 82), max(base.height(), 32))

    def paint(self, painter: QPainter, option, index) -> None:  # noqa: N802
        text = str(index.data(Qt.ItemDataRole.DisplayRole) or "").strip()
        if not text:
            super().paint(painter, option, index)
            return

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        if bool(option.state & QStyle.StateFlag.State_Selected):
            painter.fillRect(option.rect, QColor(self._tokens.table_selected_bg))
        elif option.features & option.ViewItemFeature.Alternate:
            painter.fillRect(option.rect, QColor(self._tokens.table_alt_bg))

        bg_hex, fg_hex, border_hex = self._resolve_colors(text)
        font = QFont(option.font)
        font.setPointSize(9)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)

        fm = painter.fontMetrics()
        pill_w = min(option.rect.width() - 12, fm.horizontalAdvance(text) + 22)
        pill_h = min(option.rect.height() - 8, 24)
        x = option.rect.x() + 8
        y = option.rect.y() + (option.rect.height() - pill_h) // 2
        rect = QRect(x, y, max(44, pill_w), max(18, pill_h))

        painter.setBrush(QBrush(QColor(bg_hex)))
        painter.setPen(QPen(QColor(border_hex), 1))
        painter.drawRoundedRect(rect, pill_h / 2.0, pill_h / 2.0)

        painter.setPen(QColor(fg_hex))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


class KalkanTableWidget(QTableWidget):
    """Non-editable, full-row-selectable table with clean header sizing and optional badge columns."""

    def __init__(
        self,
        headers: list[str],
        *,
        badge_columns: tuple[int, ...] = (),
        parent: QWidget | None = None,
    ):
        super().__init__(0, len(headers), parent)
        self.setHorizontalHeaderLabels(headers)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(38)
        self.horizontalHeader().setStretchLastSection(True)
        self.horizontalHeader().setHighlightSections(False)
        self.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)

        self._badge_delegate = BadgeDelegate(parent=self)
        for col in badge_columns:
            self.setItemDelegateForColumn(col, self._badge_delegate)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._badge_delegate.set_tokens(tokens)
        self.viewport().update()


__all__ = ["BadgeDelegate", "KalkanTableWidget"]
