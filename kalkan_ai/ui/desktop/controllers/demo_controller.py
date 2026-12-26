"""Isolated Demo Mode coordinator (PAKET 3B): temp SQLite lifecycle, service rebinding, and Windows-safe cleanup."""
from __future__ import annotations

import atexit
import gc
import shutil
import tempfile
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import warnings
from PySide6.QtCore import QObject, Signal

from kalkan_ai.ai import SocAssistant, SocReadOnlyToolbox
from kalkan_ai.core.logging import get_logger
from kalkan_ai.database import DatabaseManager, MigrationRunner
from kalkan_ai.database.migrations import DEFAULT_MIGRATIONS
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    EmailRepository,
    IncidentRepository,
    InventoryRepository,
    IocRepository,
    SettingsRepository,
    ThreatIntelRepository,
)
from kalkan_ai.endpoint import EndpointHealthAnalyzer, SystemInventoryCollector, WindowsSecurityCollector
from kalkan_ai.engines.fp_calibration import FalsePositiveCalibrator
from kalkan_ai.incidents import IncidentManager
from kalkan_ai.intelligence import (
    CisaKevClient,
    CveAnalyzer,
    IocEnrichmentService,
    NvdClient,
    OfflineFeedImporter,
    ThreatIntelCredentialStore,
)
from kalkan_ai.services import AnalysisService, DemoSeedService, LocalRagIndex, ReportingService

_logger = get_logger("kalkan_ai.ui.desktop.controllers.demo_controller")


def _qt_is_valid(obj: Any) -> bool:
    if obj is None:
        return False
    try:
        from shiboken6 import isValid

        return bool(isValid(obj))
    except Exception:
        return True


def _remove_demo_dir_windows_safe(
    temp_dir: tempfile.TemporaryDirectory[str] | None,
    demo_dir: Path | None,
    *,
    retries: int = 5,
    delay_s: float = 0.05,
) -> bool:
    """Remove the temporary demo directory safely on Windows, triggering GC/retry only on lock contention."""
    last_exc: Exception | None = None
    for attempt in range(max(1, retries)):
        try:
            if temp_dir is not None:
                temp_dir.cleanup()
            if demo_dir is not None and demo_dir.exists():
                shutil.rmtree(demo_dir)
            if demo_dir is None or not demo_dir.exists():
                return True
        except OSError as exc:
            last_exc = exc
            gc.collect()
            if attempt + 1 < retries:
                time.sleep(delay_s)
    if demo_dir is not None and demo_dir.exists():
        _logger.warning("Geçici demo dizini temizlenemedi (%s): %s", demo_dir, last_exc)
        return False
    return True


def _atexit_cleanup_ref(controller_ref: "weakref.ReferenceType[DemoModeController]") -> None:
    controller = controller_ref()
    if controller is not None:
        try:
            controller.exit_demo(reload_views=False)
        except Exception:
            pass


@dataclass
class ServiceBundle:
    """Complete set of SQLite-bound database, repository, and service instances for KalkanWindow."""

    db_path: Path
    db: DatabaseManager
    analysis_repo: AnalysisRepository
    incident_repo: IncidentRepository
    ioc_repo: IocRepository
    cve_repo: CveRepository
    inventory_repo: InventoryRepository
    email_repo: EmailRepository
    settings_repo: SettingsRepository
    threat_intel_repo: ThreatIntelRepository
    incident_manager: IncidentManager
    analysis_service: AnalysisService
    reporting_service: ReportingService
    cve_analyzer: CveAnalyzer
    offline_feed_importer: OfflineFeedImporter
    threat_credential_store: ThreatIntelCredentialStore
    ioc_enrichment_service: IocEnrichmentService
    soc_toolbox: SocReadOnlyToolbox
    rag_index: LocalRagIndex
    soc_assistant: SocAssistant
    endpoint_analyzer: EndpointHealthAnalyzer


class DemoModeController(QObject):
    """Coordinates one-click isolated Demo Mode without ever mutating the live user SQLite database."""

    demo_mode_changed = Signal(bool)

    def __init__(self, window: Any, *, parent: QObject | None = None):
        super().__init__(parent)
        self._window = window
        self._is_demo_active: bool = False
        self._live_bundle: ServiceBundle | None = None
        self._demo_bundle: ServiceBundle | None = None
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._demo_dir_path: Path | None = None
        self._prev_email_timer_active: bool = False
        self._atexit_registered: bool = False

    @property
    def is_demo_active(self) -> bool:
        return self._is_demo_active

    @property
    def demo_dir_path(self) -> Path | None:
        return self._demo_dir_path

    def _tr(self, key: str, default: str) -> str:
        ctrl = getattr(self._window, "i18n_controller", None)
        if ctrl is not None:
            return str(ctrl.tr(key))
        return default

    def _has_active_background_work(self) -> bool:
        busy_reg = getattr(self._window, "busy_registry", None)
        if busy_reg is not None and busy_reg.any_busy():
            return True
        runner = getattr(self._window, "async_runner", None)
        if runner is not None:
            status_only = bool(getattr(self._window, "_status_check_in_progress", False))
            allowed = 1 if status_only else 0
            if int(getattr(runner, "active_count", 0)) > allowed:
                return True
        return False

    @staticmethod
    def capture_bundle(window: Any) -> ServiceBundle:
        """Snapshot every DB, repository, and service attribute from KalkanWindow."""
        return ServiceBundle(
            db_path=window.db_path,
            db=window.db,
            analysis_repo=window.analysis_repo,
            incident_repo=window.incident_repo,
            ioc_repo=window.ioc_repo,
            cve_repo=window.cve_repo,
            inventory_repo=window.inventory_repo,
            email_repo=window.email_repo,
            settings_repo=window.settings_repo,
            threat_intel_repo=window.threat_intel_repo,
            incident_manager=window.incident_manager,
            analysis_service=window.analysis_service,
            reporting_service=window.reporting_service,
            cve_analyzer=window.cve_analyzer,
            offline_feed_importer=window.offline_feed_importer,
            threat_credential_store=window.threat_credential_store,
            ioc_enrichment_service=window.ioc_enrichment_service,
            soc_toolbox=window.soc_toolbox,
            rag_index=window.rag_index,
            soc_assistant=window.soc_assistant,
            endpoint_analyzer=window.endpoint_analyzer,
        )

    def _build_demo_bundle(self, demo_db: DatabaseManager, demo_db_path: Path) -> ServiceBundle:
        w = self._window
        analysis_repo = AnalysisRepository(demo_db)
        incident_repo = IncidentRepository(demo_db)
        ioc_repo = IocRepository(demo_db)
        cve_repo = CveRepository(demo_db)
        inventory_repo = InventoryRepository(demo_db)
        email_repo = EmailRepository(demo_db)
        settings_repo = SettingsRepository(demo_db)
        threat_intel_repo = ThreatIntelRepository(demo_db)

        incident_manager = IncidentManager(incident_repo, analysis_repo)
        demo_calibrator = FalsePositiveCalibrator(settings_repo)
        analysis_service = AnalysisService(
            analysis_repo=analysis_repo,
            incident_repo=incident_repo,
            ioc_repo=ioc_repo,
            cve_repo=cve_repo,
            email_repo=email_repo,
            phishing_engine=w.phishing_engine,
            risk_engine=w.risk_engine,
            llm_client=w.llm_client,
            incident_manager=incident_manager,
            notification_service=w.notification_service,
            fp_calibrator=demo_calibrator,
        )
        reporting_service = ReportingService(
            analysis_repo=analysis_repo,
            incident_repo=incident_repo,
            ioc_repo=ioc_repo,
            email_repo=email_repo,
        )
        cve_analyzer = CveAnalyzer(
            cve_repo=cve_repo,
            settings_repo=settings_repo,
            nvd_client=NvdClient(base_url=w.config.nvd_url, timeout=w.config.http_timeout),
            kev_client=CisaKevClient(feed_url=w.config.kev_url, timeout=w.config.http_timeout),
            llm_client=w.llm_client,
            threat_intel_repo=threat_intel_repo,
        )
        offline_feed_importer = OfflineFeedImporter(
            db=demo_db,
            ioc_repo=ioc_repo,
            threat_intel_repo=threat_intel_repo,
            analysis_repo=analysis_repo,
        )
        threat_credential_store = ThreatIntelCredentialStore(
            service_name=w.config.threat_intel_keyring_service,
            analysis_repo=analysis_repo,
        )
        ioc_enrichment_service = IocEnrichmentService(
            db=demo_db,
            ioc_repo=ioc_repo,
            threat_intel_repo=threat_intel_repo,
            analysis_repo=analysis_repo,
            credential_store=threat_credential_store,
            reputation_client=w.external_reputation_client,
        )
        soc_toolbox = SocReadOnlyToolbox(
            analysis_repo=analysis_repo,
            incident_repo=incident_repo,
            ioc_repo=ioc_repo,
            cve_repo=cve_repo,
            threat_intel_repo=threat_intel_repo,
        )
        rag_index = LocalRagIndex(
            demo_db,
            incident_repo=incident_repo,
            cve_repo=cve_repo,
            rule_engine_provider=lambda: w.endpoint_soc.get_rule_engine() if hasattr(w, "endpoint_soc") else None,
        )
        rag_index.rebuild_index()
        soc_assistant = SocAssistant(toolbox=soc_toolbox, llm_client=w.llm_client, rag_index=rag_index)
        endpoint_analyzer = EndpointHealthAnalyzer(
            inventory_collector=SystemInventoryCollector(inventory_repo=inventory_repo),
            security_collector=WindowsSecurityCollector(),
            cve_repo=cve_repo,
            inventory_repo=inventory_repo,
        )
        return ServiceBundle(
            db_path=demo_db_path,
            db=demo_db,
            analysis_repo=analysis_repo,
            incident_repo=incident_repo,
            ioc_repo=ioc_repo,
            cve_repo=cve_repo,
            inventory_repo=inventory_repo,
            email_repo=email_repo,
            settings_repo=settings_repo,
            threat_intel_repo=threat_intel_repo,
            incident_manager=incident_manager,
            analysis_service=analysis_service,
            reporting_service=reporting_service,
            cve_analyzer=cve_analyzer,
            offline_feed_importer=offline_feed_importer,
            threat_credential_store=threat_credential_store,
            ioc_enrichment_service=ioc_enrichment_service,
            soc_toolbox=soc_toolbox,
            rag_index=rag_index,
            soc_assistant=soc_assistant,
            endpoint_analyzer=endpoint_analyzer,
        )

    def rebind_services(self, bundle: ServiceBundle, *, is_demo: bool) -> None:
        """Atomically rebind all window, controller, and page references to the target ServiceBundle."""
        w = self._window
        w.db_path = bundle.db_path
        w.db = bundle.db
        w.analysis_repo = bundle.analysis_repo
        w.incident_repo = bundle.incident_repo
        w.ioc_repo = bundle.ioc_repo
        w.cve_repo = bundle.cve_repo
        w.inventory_repo = bundle.inventory_repo
        w.email_repo = bundle.email_repo
        w.settings_repo = bundle.settings_repo
        w.threat_intel_repo = bundle.threat_intel_repo
        w.incident_manager = bundle.incident_manager
        w.analysis_service = bundle.analysis_service
        w.reporting_service = bundle.reporting_service
        w.cve_analyzer = bundle.cve_analyzer
        w.offline_feed_importer = bundle.offline_feed_importer
        w.threat_credential_store = bundle.threat_credential_store
        w.ioc_enrichment_service = bundle.ioc_enrichment_service
        w.soc_toolbox = bundle.soc_toolbox
        w.rag_index = bundle.rag_index
        w.soc_assistant = bundle.soc_assistant
        w.endpoint_analyzer = bundle.endpoint_analyzer

        # Prevent ThemeManager / I18nController from writing preferences to live SQLite during demo mode.
        if hasattr(w, "theme_manager") and hasattr(w.theme_manager, "rebind_settings_repo"):
            w.theme_manager.rebind_settings_repo(bundle.settings_repo)
        if hasattr(w, "i18n_controller") and hasattr(w.i18n_controller, "rebind_settings_repo"):
            w.i18n_controller.rebind_settings_repo(bundle.settings_repo)
        if hasattr(w, "tray_prefs") and hasattr(w.tray_prefs, "rebind_settings_repo"):
            w.tray_prefs.rebind_settings_repo(bundle.settings_repo, is_demo=is_demo)
        if hasattr(w, "analysis_tools") and hasattr(w.analysis_tools, "rebind_repositories"):
            w.analysis_tools.rebind_repositories(
                ioc_repo=bundle.ioc_repo,
                threat_intel_repo=bundle.threat_intel_repo,
            )
        if hasattr(w, "endpoint_soc") and hasattr(w.endpoint_soc, "rebind_services"):
            w.endpoint_soc.rebind_services(
                ioc_repo=bundle.ioc_repo,
                threat_intel_repo=bundle.threat_intel_repo,
            )
        if hasattr(w, "sentinel_controller"):
            if hasattr(w.sentinel_controller, "rebind_services"):
                w.sentinel_controller.rebind_services(
                    ioc_repo=bundle.ioc_repo,
                    threat_intel_repo=bundle.threat_intel_repo,
                )
            if hasattr(w.sentinel_controller, "set_demo_mode"):
                w.sentinel_controller.set_demo_mode(is_demo)

        # Update pages holding DB path or transient selection state so zero stale refs leak across modes.
        if hasattr(w, "logs_page") and hasattr(w.logs_page, "set_db_path_text"):
            label = f"DEMO (izole geçici SQLite): {bundle.db_path}" if is_demo else str(bundle.db_path)
            w.logs_page.set_db_path_text(label)
        if hasattr(w, "alerts_page") and hasattr(w.alerts_page, "clear_incident_evidence"):
            w.alerts_page.clear_incident_evidence()
        if hasattr(w, "cve_page") and hasattr(w.cve_page, "reset_ioc_search"):
            w.cve_page.reset_ioc_search()
        w._cve_records = []

    def _refresh_cve_table_from_cache(self, *, is_demo: bool) -> None:
        w = self._window
        if not hasattr(w, "cve_page") or not hasattr(w, "cve_analyzer"):
            return
        try:
            query_res = w.cve_analyzer.search_cves(keyword="", limit=50, latest=False, offline_only=True)
            records = list(query_res.records)
        except Exception:
            records = []
        w._cve_records = records
        if is_demo or records:
            w.cve_page.set_cves(records, warning="", source_mode="cache")
        else:
            w.cve_page.set_cves([], warning="", source_mode="")

    def enter_demo(self) -> bool:
        """Enter isolated Demo Mode backed by a fresh temporary SQLite database."""
        if self._is_demo_active:
            return True

        if self._has_active_background_work():
            if hasattr(self._window, "show_toast"):
                self._window.show_toast(
                    self._tr(
                        "demo.busy_blocked",
                        "Aktif arka plan işlemi sürerken Demo Moduna geçilemez. Lütfen işlemin bitmesini bekleyin.",
                    ),
                    level="warning",
                )
            return False

        # Pause periodic timers before switching bundles
        timer = getattr(self._window, "email_timer", None)
        self._prev_email_timer_active = bool(timer is not None and timer.isActive())
        if timer is not None:
            timer.stop()

        live_bundle = self.capture_bundle(self._window)
        temp_dir: tempfile.TemporaryDirectory[str] | None = None
        demo_dir: Path | None = None
        demo_db: DatabaseManager | None = None
        try:
            temp_dir = tempfile.TemporaryDirectory(prefix="kalkan_demo_")
            demo_dir = Path(temp_dir.name)
            demo_db_path = demo_dir / "kalkan_demo.sqlite3"
            demo_db = DatabaseManager(demo_db_path)
            MigrationRunner(demo_db, DEFAULT_MIGRATIONS).migrate(create_backup=False)
            DemoSeedService(demo_db).seed()
            demo_bundle = self._build_demo_bundle(demo_db, demo_db_path)

            self._live_bundle = live_bundle
            self._demo_bundle = demo_bundle
            self._temp_dir = temp_dir
            self._demo_dir_path = demo_dir
            self._is_demo_active = True

            if not self._atexit_registered:
                atexit.register(_atexit_cleanup_ref, weakref.ref(self))
                self._atexit_registered = True

            self.rebind_services(demo_bundle, is_demo=True)
            self._window._reload_all_views()
            self._refresh_cve_table_from_cache(is_demo=True)
            self.demo_mode_changed.emit(True)
            return True
        except Exception as exc:
            _logger.error("Demo Modu başlatılamadı: %s", exc)
            self._is_demo_active = False
            self._demo_bundle = None
            self._live_bundle = None
            self._temp_dir = None
            self._demo_dir_path = None
            try:
                self.rebind_services(live_bundle, is_demo=False)
            except Exception:
                pass
            if demo_db is not None:
                try:
                    demo_db.close()
                except Exception:
                    pass
            _remove_demo_dir_windows_safe(temp_dir, demo_dir)
            if self._prev_email_timer_active and timer is not None:
                timer.start()
            self._prev_email_timer_active = False
            raise

    def exit_demo(self, *, reload_views: bool = True) -> bool:
        """Idempotently restore the live bundle, close demo SQLite handles, and remove the temp directory."""
        if not self._is_demo_active and self._temp_dir is None and self._demo_bundle is None:
            return False

        was_active = self._is_demo_active
        live_bundle = self._live_bundle
        demo_bundle = self._demo_bundle
        temp_dir = self._temp_dir
        demo_dir = self._demo_dir_path
        restore_timer = self._prev_email_timer_active

        self._is_demo_active = False
        self._live_bundle = None
        self._demo_bundle = None
        self._temp_dir = None
        self._prev_email_timer_active = False

        window_alive = _qt_is_valid(self._window)
        if live_bundle is not None and window_alive:
            try:
                self.rebind_services(live_bundle, is_demo=False)
                if reload_views:
                    self._window._reload_all_views()
                    self._refresh_cve_table_from_cache(is_demo=False)
                    timer = getattr(self._window, "email_timer", None)
                    if restore_timer and timer is not None:
                        timer.start()
            except RuntimeError:
                pass

        # Explicitly close demo SQLite connections and WAL/SHM before deleting temp dir on Windows.
        if demo_bundle is not None:
            try:
                demo_bundle.db.close()
            except Exception as exc:
                _logger.warning("Demo SQLite kapatma uyarısı: %s", exc)
            demo_bundle = None

        _remove_demo_dir_windows_safe(temp_dir, demo_dir)
        self._demo_dir_path = None

        if was_active and reload_views and _qt_is_valid(self):
            try:
                self.demo_mode_changed.emit(False)
            except RuntimeError:
                pass
        return was_active

    def toggle_demo(self) -> bool:
        """Toggle Demo Mode on or off."""
        if self._is_demo_active:
            self.exit_demo(reload_views=True)
            return False
        return self.enter_demo()

    def disconnect_all(self) -> None:
        """Safely disconnect all receivers from demo_mode_changed during window teardown."""
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                self.demo_mode_changed.disconnect()
        except (RuntimeError, TypeError):
            pass


__all__ = ["DemoModeController", "ServiceBundle"]
