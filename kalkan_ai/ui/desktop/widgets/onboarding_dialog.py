"""3-Step Opt-In Onboarding Wizard for Kalkan AI (PAKET 5D).

Security invariants:
- Strictly offline / opt-in: never triggers network calls or downloads automatically.
- Steps:
  0. Hardware Profile (Light / Medium / Strong from HardwareProfileService)
  1. Local LLM Backend selection (`llama_server` / `lm_studio` / `ollama`)
  2. Basic Notifications & Scheduled Intel Sync preferences (opt-in defaults)
"""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.config import (
    LLM_BACKEND_LLAMA_SERVER,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
)
from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.services.hardware_profile import HardwareProfile, HardwareProfileService
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


class OnboardingWizardDialog(QDialog):
    """3-step local-first onboarding wizard re-openable from Settings/Help."""

    onboarding_completed = Signal(dict)  # {"llm_backend", "smart_notifications_enabled", "minimize_to_tray_on_close", "intel_sync_enabled"}

    def __init__(
        self,
        *,
        hardware_profile: HardwareProfile | None = None,
        hardware_service: HardwareProfileService | None = None,
        current_backend: str = LLM_BACKEND_LM_STUDIO,
        smart_notifications_enabled: bool = True,
        minimize_to_tray_on_close: bool = False,
        intel_sync_enabled: bool = False,
        i18n: I18nManager | None = None,
        tokens: ThemeTokens = LIGHT_TOKENS,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._i18n = i18n or I18nManager()
        self._tokens = tokens
        self._hardware_profile = (
            hardware_profile
            if hardware_profile is not None
            else (hardware_service or HardwareProfileService()).detect()
        )

        self.setModal(True)
        self.setMinimumSize(580, 380)
        self.resize(620, 400)

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 18)
        root.setSpacing(12)

        self.step_indicator_label = QLabel()
        self.step_indicator_label.setTextFormat(Qt.TextFormat.PlainText)
        self.step_indicator_label.setProperty("role", "caption")
        self.step_indicator_label.setWordWrap(True)
        root.addWidget(self.step_indicator_label)

        self.step_stack = QStackedWidget()
        root.addWidget(self.step_stack, 1)

        # Step 0: Hardware Profile
        step0 = GlassCard(elevated=True)
        s0_l = QVBoxLayout(step0)
        s0_l.setContentsMargins(16, 14, 16, 14)
        s0_l.setSpacing(8)
        self.step0_title = QLabel()
        self.step0_title.setTextFormat(Qt.TextFormat.PlainText)
        self.step0_title.setProperty("role", "section-title")
        self.step0_title.setWordWrap(True)
        s0_l.addWidget(self.step0_title)
        self.step0_summary = QLabel()
        self.step0_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.step0_summary.setWordWrap(True)
        s0_l.addWidget(self.step0_summary)
        self.step0_note = QLabel()
        self.step0_note.setTextFormat(Qt.TextFormat.PlainText)
        self.step0_note.setProperty("role", "caption")
        self.step0_note.setWordWrap(True)
        s0_l.addWidget(self.step0_note)
        s0_l.addStretch(1)
        self.step_stack.addWidget(step0)

        # Step 1: Local LLM Backend Selection
        step1 = GlassCard(elevated=True)
        s1_l = QVBoxLayout(step1)
        s1_l.setContentsMargins(16, 14, 16, 14)
        s1_l.setSpacing(10)
        self.step1_title = QLabel()
        self.step1_title.setTextFormat(Qt.TextFormat.PlainText)
        self.step1_title.setProperty("role", "section-title")
        self.step1_title.setWordWrap(True)
        s1_l.addWidget(self.step1_title)
        self.step1_desc = QLabel()
        self.step1_desc.setTextFormat(Qt.TextFormat.PlainText)
        self.step1_desc.setProperty("role", "subtitle")
        self.step1_desc.setWordWrap(True)
        s1_l.addWidget(self.step1_desc)
        self.backend_combo = QComboBox()
        self.backend_combo.setMinimumHeight(34)
        self.backend_combo.addItem("LM Studio", LLM_BACKEND_LM_STUDIO)
        self.backend_combo.addItem("Ollama", LLM_BACKEND_OLLAMA)
        self.backend_combo.addItem("llama-server", LLM_BACKEND_LLAMA_SERVER)
        idx = self.backend_combo.findData(str(current_backend or LLM_BACKEND_LM_STUDIO).strip().lower())
        if idx >= 0:
            self.backend_combo.setCurrentIndex(idx)
        s1_l.addWidget(self.backend_combo)
        s1_l.addStretch(1)
        self.step_stack.addWidget(step1)

        # Step 2: Notifications & Watchlist/Sync Opt-In
        step2 = GlassCard(elevated=True)
        s2_l = QVBoxLayout(step2)
        s2_l.setContentsMargins(16, 14, 16, 14)
        s2_l.setSpacing(10)
        self.step2_title = QLabel()
        self.step2_title.setTextFormat(Qt.TextFormat.PlainText)
        self.step2_title.setProperty("role", "section-title")
        self.step2_title.setWordWrap(True)
        s2_l.addWidget(self.step2_title)
        self.smart_notifications_check = QCheckBox()
        self.smart_notifications_check.setChecked(bool(smart_notifications_enabled))
        s2_l.addWidget(self.smart_notifications_check)
        self.minimize_to_tray_check = QCheckBox()
        self.minimize_to_tray_check.setChecked(bool(minimize_to_tray_on_close))
        s2_l.addWidget(self.minimize_to_tray_check)
        self.intel_sync_check = QCheckBox()
        self.intel_sync_check.setChecked(bool(intel_sync_enabled))
        s2_l.addWidget(self.intel_sync_check)
        s2_l.addStretch(1)
        self.step_stack.addWidget(step2)

        # Footer Navigation
        nav = QHBoxLayout()
        nav.setSpacing(8)
        self.back_button = QPushButton()
        self.back_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_button.clicked.connect(self.go_back)
        nav.addWidget(self.back_button)
        nav.addStretch(1)
        self.next_button = QPushButton()
        self.next_button.setProperty("variant", "primary")
        self.next_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.next_button.clicked.connect(self.go_next)
        nav.addWidget(self.next_button)
        self.finish_button = QPushButton()
        self.finish_button.setProperty("variant", "primary")
        self.finish_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.finish_button.clicked.connect(self.finish_wizard)
        nav.addWidget(self.finish_button)
        root.addLayout(nav)

        self._step_cards = (step0, step1, step2)
        self.step_stack.setCurrentIndex(0)
        self.retranslate_ui(self._i18n)
        self.apply_theme(self._tokens)

    @property
    def current_step(self) -> int:
        return int(self.step_stack.currentIndex())

    def selected_preferences(self) -> dict[str, Any]:
        return {
            "llm_backend": str(self.backend_combo.currentData() or LLM_BACKEND_LM_STUDIO),
            "smart_notifications_enabled": bool(self.smart_notifications_check.isChecked()),
            "minimize_to_tray_on_close": bool(self.minimize_to_tray_check.isChecked()),
            "intel_sync_enabled": bool(self.intel_sync_check.isChecked()),
        }

    def go_back(self) -> None:
        idx = self.step_stack.currentIndex()
        if idx > 0:
            self.step_stack.setCurrentIndex(idx - 1)
            self._update_nav_state()

    def go_next(self) -> None:
        idx = self.step_stack.currentIndex()
        if idx < self.step_stack.count() - 1:
            self.step_stack.setCurrentIndex(idx + 1)
            self._update_nav_state()

    def finish_wizard(self) -> dict[str, Any]:
        prefs = self.selected_preferences()
        self.onboarding_completed.emit(prefs)
        self.accept()
        return prefs

    def _update_nav_state(self) -> None:
        idx = self.step_stack.currentIndex()
        total = self.step_stack.count()
        self.step_indicator_label.setText(
            self._i18n.tr("onboarding.step_indicator", current=idx + 1, total=total)
        )
        self.back_button.setEnabled(idx > 0)
        is_last = idx >= total - 1
        self.next_button.setVisible(not is_last)
        self.finish_button.setVisible(is_last)

    def retranslate_ui(self, i18n: I18nManager) -> None:
        self._i18n = i18n
        self.setWindowTitle(i18n.tr("onboarding.title"))
        self.step0_title.setText(i18n.tr("onboarding.step0_title"))
        summary = self._hardware_profile.summary_en if i18n.language == "en" else self._hardware_profile.summary_tr
        self.step0_summary.setText(sanitize_ui_text(summary, max_len=280))
        self.step0_note.setText(i18n.tr("onboarding.step0_note"))

        self.step1_title.setText(i18n.tr("onboarding.step1_title"))
        self.step1_desc.setText(i18n.tr("onboarding.step1_desc"))
        self.backend_combo.blockSignals(True)
        try:
            for code, key in (
                (LLM_BACKEND_LM_STUDIO, "settings.privacy_backend_lm_studio"),
                (LLM_BACKEND_OLLAMA, "settings.privacy_backend_ollama"),
                (LLM_BACKEND_LLAMA_SERVER, "settings.privacy_backend_llama_server"),
            ):
                i = self.backend_combo.findData(code)
                if i >= 0:
                    self.backend_combo.setItemText(i, i18n.tr(key))
        finally:
            self.backend_combo.blockSignals(False)

        self.step2_title.setText(i18n.tr("onboarding.step2_title"))
        self.smart_notifications_check.setText(escape_qt_mnemonic(i18n.tr("tray.smart_notifications")))
        self.minimize_to_tray_check.setText(escape_qt_mnemonic(i18n.tr("tray.minimize_on_close")))
        self.intel_sync_check.setText(escape_qt_mnemonic(i18n.tr("watchlist.sync_check")))

        self.back_button.setText(escape_qt_mnemonic(i18n.tr("onboarding.btn_back")))
        self.next_button.setText(escape_qt_mnemonic(i18n.tr("onboarding.btn_next")))
        self.finish_button.setText(escape_qt_mnemonic(i18n.tr("onboarding.btn_finish")))
        self._update_nav_state()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        for card in self._step_cards:
            card.apply_theme(tokens)


__all__ = ["OnboardingWizardDialog"]
