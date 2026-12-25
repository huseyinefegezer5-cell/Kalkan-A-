"""Coordinator for offline Homograph/Punycode inspection and consent-gated SSRF-safe URL unshortening (PAKET 3C)."""
from __future__ import annotations

import warnings
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QDialog, QWidget

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.core.schemas import IocType
from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.engines.file_static_analyzer import FileStaticAnalysisReport, FileStaticAnalyzer
from kalkan_ai.engines.homograph_detector import HomographDetector, HomographReport
from kalkan_ai.engines.local_rule_engine import LocalRuleEngine
from kalkan_ai.engines.url_analyzer import UrlAnalyzer
from kalkan_ai.intelligence.url_unshortener import (
    SafeUrlUnshortener,
    UnshortenResult,
    UrlUnshortenError,
    validate_target_url,
)
from kalkan_ai.ui.desktop.helpers import sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.dialogs import ExternalLookupConsentDialog
from kalkan_ai.ui.desktop.widgets.url_inspector_dialog import UrlInspectorDialog

URL_UNSHORTENER_CONSENT_ID = 1
URL_UNSHORTENER_SOURCE_KEY = "url_unshortener"


def _qt_is_valid(obj: Any) -> bool:
    if obj is None:
        return False
    try:
        from shiboken6 import isValid

        return bool(isValid(obj))
    except Exception:
        return True


class AnalysisToolsController(QObject):
    """Coordinates offline Homograph analysis and broker-consented async URL unshortening."""

    homograph_completed = Signal(object)  # HomographReport
    unshorten_completed = Signal(object)  # UnshortenResult
    unshorten_failed = Signal(str)
    file_analysis_completed = Signal(object)  # FileStaticAnalysisReport
    file_analysis_failed = Signal(str)

    def __init__(
        self,
        window: Any,
        *,
        unshortener: SafeUrlUnshortener | None = None,
        rule_engine: LocalRuleEngine | None = None,
        consent_dialog_factory: Callable[..., QDialog] | None = None,
        offline_mode: bool = False,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._window = window
        self._unshortener = unshortener or SafeUrlUnshortener()
        self._rule_engine = rule_engine or LocalRuleEngine()
        self._ioc_repo: IocRepository | None = getattr(window, "ioc_repo", None)
        self._threat_intel_repo: ThreatIntelRepository | None = getattr(window, "threat_intel_repo", None)
        self._consent_dialog_factory = consent_dialog_factory or ExternalLookupConsentDialog
        self._offline_mode = bool(offline_mode)
        self._unshorten_generation = 0
        self._file_analysis_generation = 0
        self._dialog: UrlInspectorDialog | None = None

    def rebind_repositories(
        self,
        *,
        ioc_repo: IocRepository | None,
        threat_intel_repo: ThreatIntelRepository | None,
    ) -> None:
        """Rebind read-only threat intel repositories (e.g. Demo Mode enter/exit)."""
        self._ioc_repo = ioc_repo
        self._threat_intel_repo = threat_intel_repo

    @property
    def offline_mode(self) -> bool:
        return self._offline_mode

    def set_offline_mode(self, enabled: bool) -> None:
        self._offline_mode = bool(enabled)

    @property
    def dialog(self) -> UrlInspectorDialog | None:
        return self._dialog if _qt_is_valid(self._dialog) else None

    def _i18n(self) -> I18nManager | None:
        ctrl = getattr(self._window, "i18n_controller", None)
        return ctrl.i18n if ctrl is not None else None

    def _tr(self, key: str, default: str = "") -> str:
        i18n = self._i18n()
        if i18n is not None:
            return i18n.tr(key)
        return default or key

    def _tokens(self) -> ThemeTokens:
        tm = getattr(self._window, "theme_manager", None)
        return tm.tokens if tm is not None else LIGHT_TOKENS

    def _is_demo_active(self) -> bool:
        dc = getattr(self._window, "demo_controller", None)
        return bool(dc is not None and dc.is_demo_active)

    def _notify_status(self, message: str, *, level: str = "info") -> None:
        dlg = self.dialog
        if dlg is not None:
            dlg.set_status_message(message)
        if hasattr(self._window, "show_toast"):
            self._window.show_toast(sanitize_ui_text(message, max_len=160), level=level)

    def open_url_inspector(self, initial_url: str = "") -> UrlInspectorDialog:
        """Open (or focus) the UrlInspectorDialog, optionally pre-populated with a URL from PhishingPage."""
        dlg = self.dialog
        if dlg is None:
            dlg = UrlInspectorDialog(
                tokens=self._tokens(),
                i18n=self._i18n(),
                parent=self._window if isinstance(self._window, QWidget) else None,
            )
            dlg.homograph_requested.connect(self.analyze_homograph)
            dlg.unshorten_requested.connect(
                lambda url, off: self.request_url_unshorten(url, offline_only=off, dialog_parent=dlg)
            )
            self._dialog = dlg
        else:
            dlg.apply_theme(self._tokens())
            if self._i18n() is not None:
                dlg.retranslate_ui(self._i18n())

        candidate = (initial_url or "").strip()
        if not candidate and hasattr(self._window, "phishing_page"):
            raw_msg = self._window.phishing_page.message_input.toPlainText()
            extracted = UrlAnalyzer.analyze_text(raw_msg)
            if extracted.urls:
                candidate = extracted.urls[0]
        if candidate:
            dlg.set_url(candidate)
            self.analyze_homograph(candidate)

        dlg.show()
        dlg.raise_()
        dlg.activateWindow()
        return dlg

    def analyze_homograph(self, raw_url: str) -> HomographReport | None:
        """Run 100% offline Homograph/Punycode inspection (always available in Demo & Offline modes)."""
        cleaned = (raw_url or "").strip()
        if not cleaned:
            self._notify_status(
                self._tr("url_inspector.empty_url", "İncelemek için bir URL veya alan adı girin."),
                level="info",
            )
            return None

        report = HomographDetector.analyze(cleaned)
        dlg = self.dialog
        if dlg is not None:
            dlg.show_homograph_report(report)
        self.homograph_completed.emit(report)
        return report

    def request_url_unshorten(
        self,
        raw_url: str,
        *,
        offline_only: bool = False,
        dialog_parent: QWidget | None = None,
    ) -> bool:
        """Consent-gated, Demo/Offline-aware async SSRF-safe URL unshortening."""
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("url_unshorten"):
            return False

        cleaned = (raw_url or "").strip()
        if not cleaned:
            self._notify_status(
                self._tr("url_inspector.empty_url", "İncelemek için bir URL veya alan adı girin."),
                level="info",
            )
            return False

        # Always run offline Homograph inspection immediately even if network is blocked.
        self.analyze_homograph(cleaned)

        if self._is_demo_active():
            self._notify_status(
                self._tr(
                    "url_inspector.demo_blocked",
                    "Demo Modunda canlı harici link çözme kapalıdır; çevrimdışı Homograph/Punycode analizi çalışmaya devam eder.",
                ),
                level="warning",
            )
            return False

        if self._offline_mode or offline_only:
            self._notify_status(
                self._tr(
                    "url_inspector.offline_blocked",
                    "Çevrimdışı mod aktif; dış ağ bağlantısı engellendi. Çevrimdışı Homograph analizi kullanılabilir.",
                ),
                level="warning",
            )
            return False

        # Offline URL / scheme / port / local-IP pre-validation BEFORE prompting for consent.
        try:
            _scheme, target_host, _port, _target = validate_target_url(cleaned)
        except UrlUnshortenError as exc:
            err_msg = sanitize_ui_text(str(exc), max_len=200)
            self._notify_status(err_msg, level="warning")
            self.unshorten_failed.emit(err_msg)
            return False

        # Explicit user consent gate (zero network calls if declined)
        consent_parent = dialog_parent or self.dialog or (self._window if isinstance(self._window, QWidget) else None)
        consent_dlg = self._consent_dialog_factory(
            ioc_type="url",
            value_norm=cleaned,
            provider_name=self._tr("url_inspector.consent_provider", "Güvenli Link Çözücü (SSRF Korumalı)"),
            target_host=target_host,
            has_fresh_cache=False,
            parent=consent_parent,
        )
        if consent_dlg.exec() != QDialog.DialogCode.Accepted or not bool(getattr(consent_dlg, "user_consented", False)):
            return False

        broker = getattr(self._window, "consent_broker", None)
        if broker is None:
            return False
        grant = broker.issue_consent(
            indicator_id=URL_UNSHORTENER_CONSENT_ID,
            ioc_type=IocType.URL,
            value_norm=cleaned,
            source_key=URL_UNSHORTENER_SOURCE_KEY,
        )

        self._unshorten_generation += 1
        req_gen = self._unshorten_generation
        busy_msg = self._tr("url_inspector.busy_running", "Güvenli link çözülüyor (SSRF korumalı)…")
        if busy_reg is not None:
            busy_reg.set_busy("url_unshorten", True, busy_msg)
        dlg = self.dialog
        if dlg is not None:
            dlg.set_busy(True, busy_msg)

        def worker_task() -> UnshortenResult:
            broker.consume_consent(
                grant=grant,
                indicator_id=URL_UNSHORTENER_CONSENT_ID,
                ioc_type=IocType.URL,
                value_norm=cleaned,
                source_key=URL_UNSHORTENER_SOURCE_KEY,
            )
            return self._unshortener.unshorten(cleaned)

        def done(result: UnshortenResult) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("url_unshorten", False)
            cur_dlg = self.dialog
            if cur_dlg is not None:
                cur_dlg.set_busy(False)
            if req_gen != self._unshorten_generation:
                return
            if cur_dlg is not None:
                cur_dlg.show_unshorten_result(result)
            self.unshorten_completed.emit(result)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("url_unshorten", False)
            cur_dlg = self.dialog
            if cur_dlg is not None:
                cur_dlg.set_busy(False)
            if req_gen != self._unshorten_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            self._notify_status(safe_err, level="warning")
            self.unshorten_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None:
            if busy_reg is not None:
                busy_reg.set_busy("url_unshorten", False)
            return False
        if runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("url_unshorten", False)
            if dlg is not None:
                dlg.set_busy(False)
            return False
        return True

    def analyze_file_static(self, file_path: str) -> bool:
        """Run 100% offline, strictly read-only file & .eml static analysis asynchronously."""
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("file_static_analyze"):
            return False

        cleaned = str(file_path or "").strip()
        if not cleaned:
            return False

        self._file_analysis_generation += 1
        req_gen = self._file_analysis_generation
        busy_msg = self._tr("file_analyzer.busy_running", "Dosya salt okunur olarak statik analiz ediliyor…")
        if busy_reg is not None:
            busy_reg.set_busy("file_static_analyze", True, busy_msg)

        ioc_repo = self._ioc_repo
        threat_intel_repo = self._threat_intel_repo
        rule_engine = self._rule_engine

        ep_soc = getattr(self._window, "endpoint_soc", None)
        custom_rule_engine = ep_soc.get_rule_engine() if (ep_soc is not None and hasattr(ep_soc, "get_rule_engine")) else None

        def worker_task() -> FileStaticAnalysisReport:
            analyzer = FileStaticAnalyzer(
                rule_engine=rule_engine,
                custom_rule_engine=custom_rule_engine,
                ioc_repo=ioc_repo,
                threat_intel_repo=threat_intel_repo,
            )
            return analyzer.analyze(cleaned)

        def done(report: FileStaticAnalysisReport) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("file_static_analyze", False)
            if req_gen != self._file_analysis_generation:
                return
            phish = getattr(self._window, "phishing_page", None)
            if phish is not None and hasattr(phish, "drop_analyzer_panel"):
                phish.drop_analyzer_panel.show_report(report)
            self.file_analysis_completed.emit(report)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("file_static_analyze", False)
            if req_gen != self._file_analysis_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            phish = getattr(self._window, "phishing_page", None)
            if phish is not None and hasattr(phish, "drop_analyzer_panel"):
                phish.drop_analyzer_panel.set_status_message(safe_err)
            self.file_analysis_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("file_static_analyze", False)
            return False
        return True

    def set_busy(self, busy: bool, message: str = "") -> None:
        dlg = self.dialog
        if dlg is not None:
            dlg.set_busy(busy, message)

    def apply_theme(self, tokens: ThemeTokens) -> None:
        dlg = self.dialog
        if dlg is not None:
            dlg.apply_theme(tokens)

    def retranslate_ui(self, i18n: I18nManager) -> None:
        dlg = self.dialog
        if dlg is not None:
            dlg.retranslate_ui(i18n)

    def close_dialogs(self) -> None:
        dlg = self.dialog
        self._dialog = None
        if dlg is not None:
            try:
                dlg.close()
                dlg.deleteLater()
            except RuntimeError:
                pass

    def disconnect_all(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for sig in (
                self.homograph_completed,
                self.unshorten_completed,
                self.unshorten_failed,
                self.file_analysis_completed,
                self.file_analysis_failed,
            ):
                try:
                    sig.disconnect()
                except (RuntimeError, TypeError):
                    pass


__all__ = [
    "AnalysisToolsController",
    "URL_UNSHORTENER_CONSENT_ID",
    "URL_UNSHORTENER_SOURCE_KEY",
]
