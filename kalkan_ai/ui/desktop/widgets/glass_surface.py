"""Frosted glass surface primitives, ambient macOS gradient canvas, and zero-click SafeTextView."""
from __future__ import annotations

from PySide6.QtCore import QPointF, Qt, Signal
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QRadialGradient
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens


class GlassCanvasWidget(QWidget):
    """Ambient macOS-inspired soft blue & lavender gradient root surface (adapts to Light/Dark)."""

    def __init__(self, tokens: ThemeTokens = LIGHT_TOKENS, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = tokens

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        if w <= 0 or h <= 0:
            return

        grad = QLinearGradient(0.0, 0.0, w, h)
        grad.setColorAt(0.0, QColor(self._tokens.canvas_start))
        grad.setColorAt(0.52, QColor(self._tokens.canvas_mid))
        grad.setColorAt(1.0, QColor(self._tokens.canvas_end))
        painter.fillRect(self.rect(), grad)

        # Soft ambient top-right sky glow
        glow1 = QRadialGradient(QPointF(w * 0.84, h * 0.14), max(w, h) * 0.48)
        c1 = QColor(96, 165, 250, 52 if self._tokens.mode.value == "light" else 34)
        c1_end = QColor(96, 165, 250, 0)
        glow1.setColorAt(0.0, c1)
        glow1.setColorAt(1.0, c1_end)
        painter.fillRect(self.rect(), glow1)

        # Soft ambient bottom-right lavender glow
        glow2 = QRadialGradient(QPointF(w * 0.72, h * 0.88), max(w, h) * 0.50)
        c2 = QColor(167, 139, 250, 48 if self._tokens.mode.value == "light" else 32)
        c2_end = QColor(167, 139, 250, 0)
        glow2.setColorAt(0.0, c2)
        glow2.setColorAt(1.0, c2_end)
        painter.fillRect(self.rect(), glow2)
        painter.end()


class GlassCard(QFrame):
    """Frosted translucent card with hairline border and optional subtle drop shadow."""

    def __init__(
        self,
        *,
        elevated: bool = True,
        glass_role: str = "card",
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setObjectName("GlassCard")
        self.setProperty("glass", glass_role)
        self._elevated = elevated
        self._shadow: QGraphicsDropShadowEffect | None = None
        if elevated:
            self._shadow = QGraphicsDropShadowEffect(self)
            self._shadow.setBlurRadius(22)
            self._shadow.setOffset(0, 6)
            self._shadow.setColor(QColor(30, 58, 138, 22))
            self.setGraphicsEffect(self._shadow)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        if self._shadow is not None:
            r, g, b, a = tokens.shadow_rgba
            self._shadow.setColor(QColor(r, g, b, a))
        self.style().unpolish(self)
        self.style().polish(self)


class ClickableBentoCard(GlassCard):
    """Interactive summary bento card displaying real SQLite metrics and navigating on click."""

    clicked = Signal()

    def __init__(
        self,
        title: str,
        subtitle: str,
        icon_name: str,
        accent_color: str,
        parent: QWidget | None = None,
    ):
        super().__init__(elevated=True, glass_role="bento", parent=parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._icon_name = icon_name
        self._accent_color = accent_color

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(6)

        top = QHBoxLayout()
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(34, 34)
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        top.addWidget(self.icon_label)
        top.addStretch(1)
        self.metric_label = QLabel("0")
        self.metric_label.setStyleSheet("font-size: 22px; font-weight: 700; background: transparent;")
        top.addWidget(self.metric_label)
        layout.addLayout(top)

        self.title_label = QLabel(title)
        self.title_label.setProperty("role", "card-title")
        layout.addWidget(self.title_label)

        bottom = QHBoxLayout()
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setProperty("role", "caption")
        self.subtitle_label.setWordWrap(True)
        bottom.addWidget(self.subtitle_label, 1)
        self.arrow_label = QLabel("→")
        self.arrow_label.setProperty("role", "caption")
        bottom.addWidget(self.arrow_label)
        layout.addLayout(bottom)

    def set_metric(self, value_text: str, subtitle: str | None = None) -> None:
        self.metric_label.setText(value_text)
        if subtitle is not None:
            self.subtitle_label.setText(subtitle)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        from kalkan_ai.ui.desktop.theme.icons import IconRegistry

        super().apply_theme(tokens)
        self.icon_label.setPixmap(IconRegistry.pixmap(self._icon_name, color=self._accent_color, size=20))
        self.icon_label.setStyleSheet(
            f"background-color: {tokens.subtle_bg}; border-radius: 10px;"
        )
        self.metric_label.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {tokens.text_primary}; background: transparent;"
        )

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class SafeTextView(QTextBrowser):
    """Zero-click safe rich text browser: blocks link navigation AND external resource loads."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setOpenExternalLinks(False)
        self.setOpenLinks(False)
        self.setReadOnly(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

    def setSource(self, url, *args, **kwargs) -> None:  # noqa: N802
        # Hard structural lock: never navigate or load external resources.
        return

    def loadResource(self, res_type, url):  # noqa: N802
        # Hard structural lock ("Render = Dış İstek" protection): block all external/remote URLs.
        scheme = ""
        try:
            scheme = str(url.scheme() or "").strip().lower()
        except Exception:
            scheme = "blocked"
        if scheme in {"http", "https", "ftp", "ftps", "file", "javascript", "vbscript", "data", "blocked"}:
            return None
        return super().loadResource(res_type, url)


__all__ = ["GlassCanvasWidget", "GlassCard", "ClickableBentoCard", "SafeTextView"]
