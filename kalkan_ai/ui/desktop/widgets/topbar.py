"""Slim top status bar with Alert Bell badge, LM Studio status pill, Settings button, and Demo Mode banner."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.ui.desktop.controllers.ui_state import ModelConnectionState
from kalkan_ai.ui.desktop.helpers import elide_text, escape_qt_mnemonic, plain_tooltip_text
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens


class TopStatusBar(QWidget):
    """Spacious top toolbar with live operational controls (Alerts, LM Studio status, Settings) and Demo banner."""

    refresh_requested = Signal()
    alerts_requested = Signal()
    settings_requested = Signal()
    demo_exit_requested = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n: I18nManager | None = None
        self._state = ModelConnectionState(state="checking")
        self._unread_count = 0
        self._new_count: int | None = None
        self._investigating_count: int | None = None
        self._demo_active = False

        self.setFixedHeight(54)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(4)

        # Primary top bar row (strictly live operational items)
        toolbar_row = QWidget(self)
        toolbar_row.setFixedHeight(54)
        layout = QHBoxLayout(toolbar_row)
        layout.setContentsMargins(24, 10, 24, 4)
        layout.setSpacing(10)

        self.context_label = QLabel("Kalkan AI · Yerel SOC")
        self.context_label.setTextFormat(Qt.TextFormat.PlainText)
        self.context_label.setProperty("role", "caption")
        self.context_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.context_label.setMinimumWidth(120)
        layout.addWidget(self.context_label, 1)

        # Alert bell pill button
        self.alert_button = QPushButton("Uyarılar")
        self.alert_button.setProperty("variant", "pill")
        self.alert_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.alert_button.setIconSize(QSize(15, 15))
        self.alert_button.clicked.connect(self.alerts_requested.emit)
        layout.addWidget(self.alert_button)

        # Persistent LM Studio model status pill (NEVER overwritten by transient toasts)
        self.model_pill = QFrame()
        self.model_pill.setProperty("glass", "pill")
        pill_layout = QHBoxLayout(self.model_pill)
        pill_layout.setContentsMargins(12, 5, 8, 5)
        pill_layout.setSpacing(8)

        self.model_dot = QLabel()
        self.model_dot.setFixedSize(9, 9)
        pill_layout.addWidget(self.model_dot)

        self.model_label = QLabel("Kontrol ediliyor…")
        self.model_label.setTextFormat(Qt.TextFormat.PlainText)
        self.model_label.setMaximumWidth(230)
        self.model_label.setStyleSheet("font-size: 12.5px; font-weight: 600; background: transparent;")
        pill_layout.addWidget(self.model_label)

        self.refresh_button = QPushButton()
        self.refresh_button.setProperty("variant", "ghost")
        self.refresh_button.setFixedSize(24, 24)
        self.refresh_button.setIconSize(QSize(14, 14))
        self.refresh_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.refresh_button.setToolTip("LM Studio bağlantısını yenile")
        self.refresh_button.clicked.connect(self.refresh_requested.emit)
        pill_layout.addWidget(self.refresh_button)

        layout.addWidget(self.model_pill)

        # Consolidated Settings pill button (Language, Theme, Demo Mode)
        self.settings_button = QPushButton("⚙ Ayarlar")
        self.settings_button.setProperty("variant", "pill")
        self.settings_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.settings_button.setToolTip("Dil, tema ve Demo Modu ayarlarını aç")
        self.settings_button.clicked.connect(self.settings_requested.emit)
        layout.addWidget(self.settings_button)

        outer.addWidget(toolbar_row)

        # Prominent isolated Demo Mode warning strip (hidden unless Demo Mode is active)
        self.demo_banner = QFrame(self)
        self.demo_banner.setProperty("glass", "warning-strip")
        banner_layout = QHBoxLayout(self.demo_banner)
        banner_layout.setContentsMargins(14, 5, 10, 5)
        banner_layout.setSpacing(10)

        self.demo_banner_label = QLabel("DEMO MODU — İzole Örnek Veri (Gerçek Veritabanı Korunuyor)")
        self.demo_banner_label.setTextFormat(Qt.TextFormat.PlainText)
        banner_layout.addWidget(self.demo_banner_label, 1)

        self.demo_exit_button = QPushButton("Demo'dan Çık")
        self.demo_exit_button.setProperty("variant", "danger")
        self.demo_exit_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.demo_exit_button.clicked.connect(self.demo_exit_requested.emit)
        banner_layout.addWidget(self.demo_exit_button)

        banner_wrap = QWidget(self)
        wrap_l = QHBoxLayout(banner_wrap)
        wrap_l.setContentsMargins(24, 0, 24, 4)
        wrap_l.setSpacing(0)
        wrap_l.addWidget(self.demo_banner)
        self._demo_banner_wrap = banner_wrap
        self.demo_banner.hide()
        self._demo_banner_wrap.hide()
        outer.addWidget(self._demo_banner_wrap)

        self._refresh_demo_styles()

    @property
    def is_demo_active(self) -> bool:
        return self._demo_active

    def _tr(self, key: str, default: str, **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else default

    def _localized_model_pill_text(self, state: ModelConnectionState) -> str:
        backend = state.backend_label or "LM Studio"
        if state.state == "online":
            model_label = elide_text(state.model_name or backend, 22)
            return self._tr("topbar.model_online", "Çevrimiçi · {model}", model=model_label)
        if state.state == "checking":
            return self._tr("topbar.model_checking", "Kontrol ediliyor…")
        return self._tr("topbar.model_offline", "Kapalı · {model}", model=elide_text(backend, 22))

    def set_demo_mode(self, active: bool) -> None:
        """Toggle Demo Mode banner while preserving theme and i18n state."""
        self._demo_active = bool(active)
        if self._demo_active:
            self.demo_banner_label.setText(
                self._tr("demo.banner_text", "DEMO MODU — İzole Örnek Veri (Gerçek Veritabanı Korunuyor)")
            )
            self.demo_exit_button.setText(escape_qt_mnemonic(self._tr("demo.button_exit", "Demo'dan Çık")))
            self.demo_banner.show()
            self._demo_banner_wrap.show()
            self.setFixedHeight(98)
        else:
            self.demo_banner.hide()
            self._demo_banner_wrap.hide()
            self.setFixedHeight(54)
        self._refresh_demo_styles()

    def _refresh_demo_styles(self) -> None:
        t = self._tokens
        self.demo_banner_label.setStyleSheet(
            f"color: {t.warning_fg}; font-size: 12.5px; font-weight: 700; background: transparent;"
        )
        self.demo_exit_button.setStyleSheet(
            f"QPushButton {{ background-color: {t.card_bg}; color: {t.warning_fg}; "
            f"border: 1px solid {t.warning_border}; border-radius: 8px; padding: 4px 12px; font-weight: 600; }}"
            f"QPushButton:hover {{ background-color: {t.warning_bg}; }}"
        )

    def set_unread_alerts(
        self,
        count: int,
        *,
        new_count: int | None = None,
        investigating_count: int | None = None,
    ) -> None:
        self._unread_count = max(0, int(count))
        self._new_count = new_count
        self._investigating_count = investigating_count
        if self._unread_count > 0:
            self.alert_button.setText(
                escape_qt_mnemonic(self._tr("topbar.alerts_count", "Uyarılar ({count})", count=self._unread_count))
            )
            if new_count is not None and investigating_count is not None:
                self.alert_button.setToolTip(
                    self._tr(
                        "topbar.alerts_tooltip_detailed",
                        "{new_count} yeni · {investigating_count} inceleniyor ({open_count} açık olay)",
                        new_count=new_count,
                        investigating_count=investigating_count,
                        open_count=self._unread_count,
                    )
                )
            else:
                self.alert_button.setToolTip(
                    self._tr("topbar.alerts_tooltip_open", "{open_count} açık olay", open_count=self._unread_count)
                )
        else:
            self.alert_button.setText(escape_qt_mnemonic(self._tr("topbar.alerts", "Uyarılar")))
            self.alert_button.setToolTip(self._tr("topbar.alerts_tooltip_empty", "Açık olay bulunmuyor"))
        self._refresh_icons()

    def update_model_state(self, state: ModelConnectionState) -> None:
        self._state = state
        backend = state.backend_label or "LM Studio"
        pill_text = self._localized_model_pill_text(state)
        self.model_label.setText(pill_text)
        full_model = state.model_name or backend
        full_status = (
            self._tr("topbar.model_online", "Çevrimiçi · {model}", model=full_model)
            if state.state == "online"
            else self._tr("topbar.model_checking", "Kontrol ediliyor…")
            if state.state == "checking"
            else self._tr("topbar.model_offline", "Kapalı · {model}", model=full_model)
        )
        tip = self._tr(
            "topbar.model_tooltip_header_backend",
            "Yerel {backend}: {base_url}\nDurum: {status}",
            backend=backend,
            base_url=state.base_url,
            status=full_status,
        )
        if state.error_detail:
            tip += self._tr(
                "topbar.model_tooltip_detail",
                "\nAyrıntı: {detail}",
                detail=state.error_detail[:220],
            )
        self.model_pill.setToolTip(plain_tooltip_text(tip))
        self.refresh_button.setToolTip(
            self._tr(
                "topbar.model_refresh_tooltip_backend",
                "{backend} bağlantısını yenile",
                backend=backend,
            )
        )
        self._refresh_dot()

    def _refresh_dot(self) -> None:
        t = self._tokens
        color = (
            t.status_online
            if self._state.state == "online"
            else t.status_checking
            if self._state.state == "checking"
            else t.status_offline
        )
        self.model_dot.setStyleSheet(f"background-color: {color}; border-radius: 4px;")

    def _refresh_icons(self) -> None:
        t = self._tokens
        bell_color = t.danger_fg if self._unread_count > 0 else t.text_secondary
        self.alert_button.setIcon(IconRegistry.get("bell", color=bell_color, size=15))
        self.refresh_button.setIcon(IconRegistry.get("refresh", color=t.text_secondary, size=14))

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate static and live dynamic topbar elements without resetting current state."""
        self._i18n = i18n
        self.context_label.setText(i18n.tr("topbar.context"))
        self.settings_button.setText(escape_qt_mnemonic(i18n.tr("topbar.settings_button")))
        self.settings_button.setToolTip(i18n.tr("topbar.settings_tooltip"))
        self.refresh_button.setToolTip(i18n.tr("topbar.model_refresh_tooltip"))
        self.set_demo_mode(self._demo_active)
        self.set_unread_alerts(
            self._unread_count,
            new_count=self._new_count,
            investigating_count=self._investigating_count,
        )
        self.update_model_state(self._state)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self._refresh_dot()
        self._refresh_icons()
        self._refresh_demo_styles()


__all__ = ["TopStatusBar"]
