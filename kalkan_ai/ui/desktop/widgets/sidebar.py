"""Narrow Apple macOS-style frosted left navigation sidebar with unread badge and live status card."""
from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from kalkan_ai.core.config import resolve_asset_path
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.ui.desktop.controllers.ui_state import ModelConnectionState
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens


@dataclass(frozen=True)
class NavItemSpec:
    page_id: str
    label: str
    icon_name: str


DEFAULT_NAV_ITEMS: tuple[NavItemSpec, ...] = (
    NavItemSpec("phishing", "Mesaj Analizi", "shield-check"),
    NavItemSpec("email", "E-posta Tarama", "mail"),
    NavItemSpec("alerts", "Uyarı Merkezi", "bell"),
    NavItemSpec("cve", "CVE İstihbaratı", "radar"),
    NavItemSpec("logs", "SOC Günlüğü", "scroll"),
    NavItemSpec("assistant", "SOC Asistanı", "sparkles"),
    NavItemSpec("endpoint", "Sistem ve Güvenlik", "cpu"),
)


class SidebarNav(QFrame):
    """Frosted sidebar supporting full (216px) and compact (70px) responsive modes."""

    page_selected = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("glass", "sidebar")
        self._tokens = LIGHT_TOKENS
        self._i18n: I18nManager | None = None
        self._version_str: str = "1.1.0"
        self._active_page = "phishing"
        self._compact = False
        self._unread_alerts = 0
        self._new_alerts: int | None = None
        self._investigating_alerts: int | None = None
        self._imap_auto_active = False
        self._model_state = ModelConnectionState(state="checking")
        self._buttons: dict[str, QPushButton] = {}
        self._badges: dict[str, QLabel] = {}

        self.setFixedWidth(218)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 18, 14, 16)
        layout.setSpacing(6)

        # Brand Header
        brand_box = QVBoxLayout()
        brand_box.setSpacing(4)
        brand_box.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.logo_label = QLabel()
        self.logo_label.setFixedSize(46, 46)
        self.logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_path = resolve_asset_path("kalkan-logo.webp")
        if logo_path.exists():
            raw_pm = QPixmap(str(logo_path)).scaled(
                44,
                44,
                Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                Qt.TransformationMode.SmoothTransformation,
            )
            rounded = QPixmap(44, 44)
            rounded.fill(Qt.GlobalColor.transparent)
            painter = QPainter(rounded)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            clip = QPainterPath()
            clip.addRoundedRect(QRectF(0, 0, 44, 44), 11.0, 11.0)
            painter.setClipPath(clip)
            painter.drawPixmap(0, 0, raw_pm)
            painter.end()
            self.logo_label.setPixmap(rounded)
        brand_box.addWidget(self.logo_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.brand_title = QLabel("Kalkan AI")
        self.brand_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.brand_title.setStyleSheet("font-size: 16px; font-weight: 700; background: transparent;")
        brand_box.addWidget(self.brand_title)

        self.brand_sub = QLabel("Yerel SOC · v1.1.0")
        self.brand_sub.setProperty("role", "caption")
        self.brand_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_box.addWidget(self.brand_sub)

        layout.addLayout(brand_box)
        layout.addSpacing(12)

        # Navigation Buttons
        for spec in DEFAULT_NAV_ITEMS:
            row = QHBoxLayout()
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(0)

            btn = QPushButton(f"  {spec.label}")
            btn.setProperty("nav", "true")
            btn.setProperty("active", "true" if spec.page_id == self._active_page else "false")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIconSize(QSize(18, 18))
            btn.setToolTip(spec.label)
            btn.clicked.connect(lambda _checked=False, pid=spec.page_id: self._select(pid))
            self._buttons[spec.page_id] = btn

            if spec.page_id == "alerts":
                btn_layout = QHBoxLayout(btn)
                btn_layout.setContentsMargins(0, 0, 8, 0)
                btn_layout.addStretch(1)
                badge = QLabel("")
                badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
                badge.setMinimumWidth(20)
                badge.setFixedHeight(19)
                badge.hide()
                btn_layout.addWidget(badge)
                self._badges[spec.page_id] = badge

            layout.addWidget(btn)

        layout.addStretch(1)

        # Bottom System Status Card
        self.status_card = QFrame()
        self.status_card.setProperty("glass", "card")
        sc_layout = QVBoxLayout(self.status_card)
        sc_layout.setContentsMargins(12, 10, 12, 10)
        sc_layout.setSpacing(3)

        top_status = QHBoxLayout()
        top_status.setSpacing(7)
        self.status_dot = QLabel()
        self.status_dot.setFixedSize(9, 9)
        top_status.addWidget(self.status_dot)
        self.status_headline = QLabel("Kontrol ediliyor")
        self.status_headline.setStyleSheet("font-size: 12.5px; font-weight: 700; background: transparent;")
        top_status.addWidget(self.status_headline, 1)
        sc_layout.addLayout(top_status)

        self.status_sub = QLabel("Yerel motor hazır")
        self.status_sub.setProperty("role", "caption")
        self.status_sub.setWordWrap(True)
        sc_layout.addWidget(self.status_sub)

        layout.addWidget(self.status_card)

    def _select(self, page_id: str) -> None:
        self.set_active_page(page_id)
        self.page_selected.emit(page_id)

    def set_active_page(self, page_id: str) -> None:
        self._active_page = page_id
        for spec in DEFAULT_NAV_ITEMS:
            btn = self._buttons[spec.page_id]
            active = spec.page_id == page_id
            btn.setProperty("active", "true" if active else "false")
            icon_color = self._tokens.accent_primary if active else self._tokens.text_secondary
            btn.setIcon(IconRegistry.get(spec.icon_name, color=icon_color, size=18))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _tr(self, key: str, default: str, **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else default

    def _nav_label(self, spec: NavItemSpec) -> str:
        return self._tr(f"nav.{spec.page_id}", spec.label)

    def set_unread_alerts(
        self,
        count: int,
        *,
        new_count: int | None = None,
        investigating_count: int | None = None,
    ) -> None:
        self._unread_alerts = max(0, int(count))
        self._new_alerts = new_count
        self._investigating_alerts = investigating_count
        badge = self._badges.get("alerts")
        if badge is not None:
            if self._unread_alerts > 0 and not self._compact:
                badge.setText("99+" if self._unread_alerts > 99 else str(self._unread_alerts))
                badge.show()
            else:
                badge.hide()
        alert_btn = self._buttons.get("alerts")
        if alert_btn is not None:
            if new_count is not None and investigating_count is not None:
                alert_btn.setToolTip(
                    self._tr(
                        "nav.alerts_tooltip_detailed",
                        "Uyarı Merkezi · {new_count} yeni · {investigating_count} inceleniyor ({open_count} açık olay)",
                        new_count=new_count,
                        investigating_count=investigating_count,
                        open_count=self._unread_alerts,
                    )
                )
            elif self._unread_alerts:
                alert_btn.setToolTip(
                    self._tr("nav.alerts_tooltip_open", "Uyarı Merkezi ({open_count} açık olay)", open_count=self._unread_alerts)
                )
            else:
                alert_btn.setToolTip(self._tr("nav.alerts", "Uyarı Merkezi"))

    def set_imap_auto_active(self, active: bool) -> None:
        self._imap_auto_active = bool(active)
        self._refresh_status_card()

    def update_model_state(self, state: ModelConnectionState) -> None:
        self._model_state = state
        self._refresh_status_card()

    def _refresh_status_card(self) -> None:
        t = self._tokens
        dot_color = (
            t.status_online
            if self._model_state.state == "online"
            else t.status_checking
            if self._model_state.state == "checking"
            else t.status_offline
        )
        self.status_dot.setStyleSheet(f"background-color: {dot_color}; border-radius: 4px;")
        backend = getattr(self._model_state, "backend_label", "") or "LM Studio"
        host_port = (
            (self._model_state.base_url or "127.0.0.1:1234")
            .replace("http://", "")
            .replace("https://", "")
            .split("/")[0]
        )
        if self._model_state.state == "online":
            headline = self._tr("nav.status_online_headline", "Sistem Hazır")
            sub = self._tr("nav.status_online_sub_backend", "Yerel {backend} bağlı", backend=backend)
        elif self._model_state.state == "checking":
            headline = self._tr("nav.status_checking_headline", "Model Kontrol Ediliyor")
            sub = self._tr("nav.status_checking_sub_backend", "{endpoint} deneniyor", endpoint=host_port)
        else:
            headline = self._tr("nav.status_offline_headline", "Yalnızca Ön Tarama")
            sub = self._tr(
                "nav.status_offline_sub_backend",
                "{backend} çevrimdışı · Yerel motor aktif",
                backend=backend,
            )
        self.status_headline.setText(headline)
        if self._imap_auto_active:
            sub += self._tr("nav.imap_auto_suffix", " · IMAP Oto: Açık")
        self.status_sub.setText(sub)

    def set_compact(self, compact: bool) -> None:
        if self._compact == compact:
            return
        self._compact = compact
        self._apply_compact_visibility()

    def _apply_compact_visibility(self) -> None:
        compact = self._compact
        self.setFixedWidth(70 if compact else 218)
        self.brand_title.setVisible(not compact)
        self.brand_sub.setVisible(not compact)
        self.status_card.setVisible(not compact)
        for spec in DEFAULT_NAV_ITEMS:
            btn = self._buttons[spec.page_id]
            label = self._nav_label(spec)
            btn.setText("" if compact else f"  {escape_qt_mnemonic(label)}")
        self.set_unread_alerts(
            self._unread_alerts,
            new_count=self._new_alerts,
            investigating_count=self._investigating_alerts,
        )

    def retranslate_ui(self, i18n: I18nManager, *, version: str | None = None) -> None:
        """Retranslate navigation items, tooltips, and status card while preserving compact mode, badge, and status."""
        self._i18n = i18n
        if version:
            self._version_str = version
        self.brand_title.setText(i18n.tr("app.brand_title"))
        self.brand_sub.setText(i18n.tr("app.brand_sub", version=self._version_str))
        for spec in DEFAULT_NAV_ITEMS:
            if spec.page_id != "alerts":
                self._buttons[spec.page_id].setToolTip(self._nav_label(spec))
        self._apply_compact_visibility()
        self._refresh_status_card()
        self.set_active_page(self._active_page)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.logo_label.setStyleSheet(
            f"background-color: {tokens.subtle_bg}; border: 1px solid {tokens.border_hairline}; border-radius: 13px;"
        )
        badge = self._badges.get("alerts")
        if badge is not None:
            badge.setStyleSheet(
                f"background-color: {tokens.danger_fg}; color: #FFFFFF; border-radius: 9px; "
                f"font-size: 11px; font-weight: 700; padding: 0 5px;"
            )
        self.set_active_page(self._active_page)
        self._refresh_status_card()


__all__ = ["NavItemSpec", "DEFAULT_NAV_ITEMS", "SidebarNav"]
