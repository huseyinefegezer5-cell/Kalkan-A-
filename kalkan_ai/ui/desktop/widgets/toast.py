"""Non-blocking frosted Toast notification overlay (never overwrites LM Studio model status)."""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QLabel, QPushButton, QWidget

from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens


class ToastNotificationOverlay(QFrame):
    """Floating auto-dismissing frosted notification pill anchored to bottom-right of parent window."""

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("ToastOverlay")
        self._tokens = LIGHT_TOKENS
        self._level = "info"
        self.hide()

        self._shadow = QGraphicsDropShadowEffect(self)
        self._shadow.setBlurRadius(24)
        self._shadow.setOffset(0, 6)
        self._shadow.setColor(QColor(15, 23, 42, 42))
        self.setGraphicsEffect(self._shadow)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 10, 10)
        layout.setSpacing(10)

        self._dot = QLabel()
        self._dot.setFixedSize(9, 9)
        layout.addWidget(self._dot)

        self._label = QLabel("")
        self._label.setTextFormat(Qt.TextFormat.PlainText)
        self._label.setWordWrap(True)
        self._label.setMaximumWidth(420)
        layout.addWidget(self._label, 1)

        self._close_btn = QPushButton("×")
        self._close_btn.setProperty("variant", "ghost")
        self._close_btn.setFixedSize(24, 24)
        self._close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._close_btn.clicked.connect(self.hide)
        layout.addWidget(self._close_btn)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._refresh_style()

    def _refresh_style(self) -> None:
        t = self._tokens
        palette = {
            "success": (t.success_bg, t.success_fg, t.success_border, t.status_online),
            "warning": (t.warning_bg, t.warning_fg, t.warning_border, t.status_checking),
            "error": (t.danger_bg, t.danger_fg, t.danger_border, t.status_offline),
            "info": (t.info_bg, t.info_fg, t.info_border, t.accent_primary),
        }
        bg, fg, border, dot = palette.get(self._level, palette["info"])
        self.setStyleSheet(
            f"QFrame#ToastOverlay {{ background-color: {bg}; border: 1px solid {border}; border-radius: 13px; }}"
        )
        self._label.setStyleSheet(f"color: {fg}; font-weight: 600; font-size: 13px; background: transparent;")
        self._dot.setStyleSheet(f"background-color: {dot}; border-radius: 4px;")

    def show_toast(self, message: str, *, level: str = "info", duration_ms: int = 4200) -> None:
        self._level = level
        self._label.setText(message)
        self._refresh_style()
        self.adjustSize()
        self.reposition()
        self.show()
        self.raise_()
        self._timer.start(max(1500, int(duration_ms)))

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        self.adjustSize()
        margin = 20
        x = max(margin, parent.width() - self.width() - margin)
        y = max(margin, parent.height() - self.height() - margin)
        self.move(x, y)


__all__ = ["ToastNotificationOverlay"]
