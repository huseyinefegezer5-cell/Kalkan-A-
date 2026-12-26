"""Async coordinator for read-only Windows Endpoint SOC tools (PAKET 3E & PAKET 3F)."""
from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal

from kalkan_ai.database.repositories.ioc_repo import IocRepository
from kalkan_ai.database.repositories.threat_intel_repo import ThreatIntelRepository
from kalkan_ai.endpoint.event_log_summarizer import (
    EventLogLlmSummary,
    EventLogSummaryReport,
    WindowsEventLogSummarizer,
    summarize_event_log_with_llm,
)
from kalkan_ai.endpoint.exposure_persistence_hunter import (
    ExposurePersistenceHunter,
    ExposurePersistenceReport,
)
from kalkan_ai.endpoint.network_process_hunter import NetworkHuntReport, NetworkProcessHunter
from kalkan_ai.rules.custom_rule_engine import CustomRuleEngine
from kalkan_ai.ui.desktop.helpers import sanitize_ui_text


def _qt_is_valid(obj: Any) -> bool:
    if obj is None:
        return False
    try:
        from shiboken6 import isValid

        return bool(isValid(obj))
    except Exception:
        return True


class EndpointSocController(QObject):
    """Coordinates read-only Endpoint SOC tools (Network Hunter + 24h Event Log) with BusyStateRegistry."""

    hunt_completed = Signal(object)  # NetworkHuntReport
    hunt_failed = Signal(str)
    event_log_completed = Signal(object)  # EventLogSummaryReport
    event_log_failed = Signal(str)
    event_log_llm_completed = Signal(object)  # EventLogLlmSummary
    event_log_llm_failed = Signal(str)
    exposure_hunt_completed = Signal(object)  # ExposurePersistenceReport
    exposure_hunt_failed = Signal(str)

    def __init__(
        self,
        window: Any,
        *,
        hunter_factory: Callable[..., NetworkProcessHunter] | None = None,
        event_log_summarizer_factory: Callable[[], WindowsEventLogSummarizer] | None = None,
        exposure_hunter_factory: Callable[[], ExposurePersistenceHunter] | None = None,
        parent: QObject | None = None,
    ):
        super().__init__(parent)
        self._window = window
        self._ioc_repo: IocRepository | None = getattr(window, "ioc_repo", None)
        self._threat_intel_repo: ThreatIntelRepository | None = getattr(window, "threat_intel_repo", None)
        self._hunter_factory = hunter_factory
        self._event_log_summarizer_factory = event_log_summarizer_factory
        self._exposure_hunter_factory = exposure_hunter_factory
        self._hunt_generation = 0
        self._event_log_generation = 0
        self._event_log_llm_generation = 0
        self._exposure_hunt_generation = 0
        self._demo_mode: bool = False
        self._demo_rule_engine: CustomRuleEngine | None = None
        self._live_rule_engine: CustomRuleEngine | None = None

    def set_demo_mode(self, active: bool) -> None:
        """Switch Sigma-Lite rule engine between isolated in-memory Demo Mode and live profile."""
        self._demo_mode = bool(active)
        if self._demo_mode:
            self._demo_rule_engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
        else:
            self._demo_rule_engine = None

    def get_rule_engine(self) -> CustomRuleEngine:
        """Return active Sigma-Lite CustomRuleEngine (strictly in-memory in Demo Mode, data_dir JSON in live mode)."""
        if self._demo_mode:
            if self._demo_rule_engine is None:
                self._demo_rule_engine = CustomRuleEngine(rules_path=None, demo_mode=True, load_existing=False)
            return self._demo_rule_engine
        db_path = getattr(self._window, "db_path", None)
        rules_path = (Path(db_path).parent / "custom_rules.json") if db_path else None
        if self._live_rule_engine is None or self._live_rule_engine.rules_path != rules_path:
            self._live_rule_engine = CustomRuleEngine(rules_path=rules_path, demo_mode=False)
        return self._live_rule_engine

    def rebind_services(
        self,
        *,
        ioc_repo: IocRepository | None,
        threat_intel_repo: ThreatIntelRepository | None,
    ) -> None:
        """Rebind local read-only threat intelligence repositories (e.g. Demo Mode enter/exit)."""
        self._ioc_repo = ioc_repo
        self._threat_intel_repo = threat_intel_repo

    def _tr(self, key: str, default: str) -> str:
        ctrl = getattr(self._window, "i18n_controller", None)
        if ctrl is not None:
            return str(ctrl.tr(key))
        return default

    def run_network_hunt(self) -> bool:
        """Execute a strictly read-only live TCP connection + process scan on a background QThread."""
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("net_hunter"):
            return False

        self._hunt_generation += 1
        req_gen = self._hunt_generation
        busy_msg = self._tr(
            "net_hunter.busy_running",
            "Aktif bağlantılar ve süreçler salt okunur taranıyor…",
        )
        if busy_reg is not None:
            busy_reg.set_busy("net_hunter", True, busy_msg)

        ioc_repo = self._ioc_repo
        threat_intel_repo = self._threat_intel_repo
        hunter_factory = self._hunter_factory
        rule_engine = self.get_rule_engine()

        def worker_task() -> NetworkHuntReport:
            if hunter_factory is not None:
                hunter = hunter_factory(ioc_repo=ioc_repo, threat_intel_repo=threat_intel_repo)
            else:
                hunter = NetworkProcessHunter(
                    ioc_repo=ioc_repo,
                    threat_intel_repo=threat_intel_repo,
                    rule_engine=rule_engine,
                )
            return hunter.hunt()

        def done(report: NetworkHuntReport) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("net_hunter", False)
            if req_gen != self._hunt_generation:
                return
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "show_network_hunt_report"):
                ep.show_network_hunt_report(report)
            self.hunt_completed.emit(report)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("net_hunter", False)
            if req_gen != self._hunt_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "set_net_hunt_error"):
                ep.set_net_hunt_error(safe_err)
            if hasattr(self._window, "show_toast"):
                self._window.show_toast(safe_err, level="warning")
            self.hunt_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("net_hunter", False)
            return False
        return True

    def run_event_log_scan(self) -> bool:
        """Execute a strictly read-only last-24h Windows Event Log scan on a background QThread."""
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("event_log_24h"):
            return False

        self._event_log_generation += 1
        req_gen = self._event_log_generation
        busy_msg = self._tr(
            "event_log.busy_scan",
            "Son 24 saatlik Windows olay günlükleri salt okunur taranıyor…",
        )
        if busy_reg is not None:
            busy_reg.set_busy("event_log_24h", True, busy_msg)

        factory = self._event_log_summarizer_factory
        rule_engine = self.get_rule_engine()

        def worker_task() -> EventLogSummaryReport:
            summarizer = factory() if factory is not None else WindowsEventLogSummarizer(rule_engine=rule_engine)
            return summarizer.collect_and_summarize()

        def done(report: EventLogSummaryReport) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("event_log_24h", False)
            if req_gen != self._event_log_generation:
                return
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "show_event_log_report"):
                ep.show_event_log_report(report)
            self.event_log_completed.emit(report)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("event_log_24h", False)
            if req_gen != self._event_log_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "set_event_log_error"):
                ep.set_event_log_error(safe_err)
            if hasattr(self._window, "show_toast"):
                self._window.show_toast(safe_err, level="warning")
            self.event_log_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("event_log_24h", False)
            return False
        return True

    def run_event_log_llm_summary(self, report: EventLogSummaryReport | None) -> bool:
        """Optionally summarize an already collected EventLogSummaryReport via local LM Studio only."""
        if report is None:
            return False
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("event_log_llm"):
            return False

        self._event_log_llm_generation += 1
        req_gen = self._event_log_llm_generation
        busy_msg = self._tr(
            "event_log.busy_llm",
            "Yerel LM Studio ile son 24 saat olay özeti üretiliyor…",
        )
        if busy_reg is not None:
            busy_reg.set_busy("event_log_llm", True, busy_msg)

        llm_client = getattr(self._window, "llm_client", None)
        i18n_ctrl = getattr(self._window, "i18n_controller", None)
        lang = str(getattr(i18n_ctrl, "language", "tr") or "tr")

        def worker_task() -> EventLogLlmSummary:
            return summarize_event_log_with_llm(report, llm_client, lang=lang)

        def done(summary: EventLogLlmSummary) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("event_log_llm", False)
            if req_gen != self._event_log_llm_generation:
                return
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "show_event_log_llm_summary"):
                ep.show_event_log_llm_summary(summary)
            self.event_log_llm_completed.emit(summary)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("event_log_llm", False)
            if req_gen != self._event_log_llm_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "set_event_log_llm_error"):
                ep.set_event_log_llm_error(safe_err)
            self.event_log_llm_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("event_log_llm", False)
            return False
        return True

    def run_exposure_persistence_hunt(self) -> bool:
        """Execute strictly read-only exposed AI port, infostealer & persistence hunt on a background QThread."""
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.is_busy("exposure_hunter"):
            return False

        self._exposure_hunt_generation += 1
        req_gen = self._exposure_hunt_generation
        busy_msg = self._tr(
            "exposure_hunter.busy_running",
            "Açık AI portları, infostealer ve kalıcılık kayıtları salt okunur taranıyor…",
        )
        if busy_reg is not None:
            busy_reg.set_busy("exposure_hunter", True, busy_msg)

        factory = self._exposure_hunter_factory

        def worker_task() -> ExposurePersistenceReport:
            hunter = factory() if factory is not None else ExposurePersistenceHunter()
            return hunter.hunt()

        def done(report: ExposurePersistenceReport) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("exposure_hunter", False)
            if req_gen != self._exposure_hunt_generation:
                return
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "show_exposure_hunt_report"):
                ep.show_exposure_hunt_report(report)
            self.exposure_hunt_completed.emit(report)

        def failed(err: str) -> None:
            if not _qt_is_valid(self):
                return
            if busy_reg is not None:
                busy_reg.set_busy("exposure_hunter", False)
            if req_gen != self._exposure_hunt_generation:
                return
            safe_err = sanitize_ui_text(str(err), max_len=200)
            ep = getattr(self._window, "endpoint_page", None)
            if ep is not None and hasattr(ep, "set_exposure_hunt_error"):
                ep.set_exposure_hunt_error(safe_err)
            if hasattr(self._window, "show_toast"):
                self._window.show_toast(safe_err, level="warning")
            self.exposure_hunt_failed.emit(safe_err)

        runner = getattr(self._window, "async_runner", None)
        if runner is None or runner.run(worker_task, done, failed) is None:
            if busy_reg is not None:
                busy_reg.set_busy("exposure_hunter", False)
            return False
        return True

    def disconnect_all(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            for sig in (
                self.hunt_completed,
                self.hunt_failed,
                self.event_log_completed,
                self.event_log_failed,
                self.event_log_llm_completed,
                self.event_log_llm_failed,
                self.exposure_hunt_completed,
                self.exposure_hunt_failed,
            ):
                try:
                    sig.disconnect()
                except (RuntimeError, TypeError):
                    pass


__all__ = ["EndpointSocController"]
