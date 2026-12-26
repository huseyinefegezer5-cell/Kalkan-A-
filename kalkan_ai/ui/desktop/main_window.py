"""Main PySide6 desktop shell (KalkanWindow) connecting all PHASE 1–7 services to the PHASE 8 UI."""
from __future__ import annotations

import hashlib
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ai import LocalLMStudioClient, LocalModelOrchestrator, SocAssistant, SocReadOnlyToolbox
from kalkan_ai.ai.llama_server_manager import LlamaServerManager
from kalkan_ai.core.config import (
    LLM_BACKEND_LLAMA_SERVER,
    LLM_BACKEND_LM_STUDIO,
    LLM_BACKEND_OLLAMA,
    LLM_BACKEND_SETTINGS_KEY,
    AppConfig,
    resolve_asset_path,
)
from kalkan_ai.core.logging import get_logger
from kalkan_ai.core.sanitization import redact_credentials
from kalkan_ai.engines.prompt_rag_shield import sanitize_exception_for_log
from kalkan_ai.core.schemas import IncidentStatus, IocType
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
    WatchlistRepository,
)
from kalkan_ai.email.email_connector import (
    delete_imap_profile,
    fetch_recent_emails,
    load_imap_profile,
    save_imap_profile,
    test_imap_connection,
)
from kalkan_ai.email.message_ingestion import extract_message
from kalkan_ai.endpoint import EndpointHealthAnalyzer, SystemInventoryCollector, WindowsSecurityCollector
from kalkan_ai.engines import PhishingEngine, RiskScoringEngine
from kalkan_ai.engines.fp_calibration import FalsePositiveCalibrator
from kalkan_ai.incidents import IncidentManager
from kalkan_ai.intelligence import (
    PROVIDER_HOSTS,
    PROVIDER_SUPPORTED_IOC_TYPES,
    CisaKevClient,
    CveAnalyzer,
    ExternalReputationClient,
    IocEnrichmentService,
    LookupConsentBroker,
    NvdClient,
    OfflineFeedImporter,
    ThreatIntelCredentialStore,
)
from kalkan_ai.intelligence.scheduled_intel_sync import (
    ScheduledIntelSyncConfig,
    ScheduledIntelSyncService,
)
from kalkan_ai.services import (
    AnalysisService,
    HardwareProfileService,
    LocalRagIndex,
    NotificationPayload,
    NotificationService,
    ReportingService,
    SocMetricsService,
    TimelineCorrelator,
    WatchlistService,
    extract_sender_address,
)
from kalkan_ai.single_instance import (
    DEFAULT_WINDOW_TITLE,
    SingleInstanceGuard,
    bring_existing_window_to_front,
)
from kalkan_ai.ui.desktop.controllers import (
    ActiveSentinelController,
    AnalysisToolsController,
    AsyncRunner,
    BusyStateRegistry,
    DemoModeController,
    EndpointSocController,
    I18nController,
    ModelStatusController,
    TrayPreferencesController,
)
from kalkan_ai.ui.tray_manager import TrayManager
from kalkan_ai.ui.desktop.helpers import defang_text, format_timestamp_tr, sanitize_ui_text, threat_verdict_label_tr
from kalkan_ai.ui.desktop.pages import (
    AlertsPage,
    AssistantPage,
    CveIntelPage,
    EmailScanPage,
    EndpointPage,
    PhishingPage,
    SocLogsPage,
)
from kalkan_ai.ui.desktop.theme import ThemeManager, ThemeTokens
from kalkan_ai.ui.desktop.widgets import (
    AllowlistManagerDialog,
    GlassCanvasWidget,
    MarkSafeAllowlistDialog,
    SettingsDialog,
    SidebarNav,
    ToastNotificationOverlay,
    TopStatusBar,
    ask_yes_no_dialog,
    show_info_dialog,
    show_warning_dialog,
)
from kalkan_ai.ui.desktop.widgets.dialogs import (
    ConfirmSystemImpactDialog,
    ExternalLookupConsentDialog,
    ThreatSourceApiKeyDialog,
)

_logger = get_logger("kalkan_ai.ui.desktop.main_window")
_RAW_EXC_PREFIX_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning)):\s*")

APP_USER_MODEL_ID = "KalkanAI.LocalSOC.Desktop"
APP_VERSION = "1.6.0"


def _configure_windows_app_id(app_id: str = APP_USER_MODEL_ID) -> bool:
    """Register explicit Windows AppUserModelID for native Windows 11 taskbar grouping and icon pinning."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
        return True
    except Exception:
        return False


def _load_app_icon() -> QIcon:
    """Resolve the multi-resolution Kalkan AI icon safely across source and PyInstaller runs."""
    ico_path = resolve_asset_path("kalkan-logo.ico")
    if ico_path.exists():
        return QIcon(str(ico_path))
    logo_path = resolve_asset_path("kalkan-logo.webp")
    if logo_path.exists():
        return QIcon(str(logo_path))
    return QIcon()


def _format_user_error(raw_message: str, secret: str = "") -> str:
    """Redact credentials and strip raw Python exception prefixes for clean Turkish UI error dialogs."""
    safe = redact_credentials(str(raw_message or ""), secret).strip()
    while _RAW_EXC_PREFIX_RE.match(safe):
        stripped = _RAW_EXC_PREFIX_RE.sub("", safe, count=1).strip()
        if not stripped or stripped == safe:
            break
        safe = stripped
    return safe or "İşlem sırasında beklenmedik bir hata oluştu."


class KalkanWindow(QMainWindow):
    """Commercial-grade native Windows 11 DWM desktop application for Kalkan AI Local SOC."""

    _assistant_stream_token = Signal(str)

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        auto_check_status: bool = True,
        enable_tray: bool = True,
    ):
        super().__init__()
        # Native Windows 11 DWM window chrome — FramelessWindowHint is strictly NOT used.
        self.config = config or AppConfig()
        self._auto_check_status = bool(auto_check_status)
        self._onboarding_dialog: Any | None = None
        self.config.ensure_data_dir()
        self.data_dir = self.config.data_dir
        self.db_path = self.config.db_path
        self.imap_profile_path = self.config.imap_profile_path

        self.setWindowTitle("Kalkan AI | Yerel SOC")
        self.setMinimumSize(980, 660)
        self.resize(1240, 820)

        self.logo_path = resolve_asset_path("kalkan-logo.webp")
        app_icon = _load_app_icon()
        if not app_icon.isNull():
            self.setWindowIcon(app_icon)

        # 1. Database & Idempotent WAL-Verified Migration (v1 -> v2 preserving existing user data)
        self.db = DatabaseManager(self.db_path)
        MigrationRunner(self.db, DEFAULT_MIGRATIONS).migrate(create_backup=self.db_path.exists())
        self.analysis_repo = AnalysisRepository(self.db)
        self.incident_repo = IncidentRepository(self.db)
        self.ioc_repo = IocRepository(self.db)
        self.cve_repo = CveRepository(self.db)
        self.inventory_repo = InventoryRepository(self.db)
        self.email_repo = EmailRepository(self.db)
        self.settings_repo = SettingsRepository(self.db)
        self.threat_intel_repo = ThreatIntelRepository(self.db)
        self.analysis_repo.purge_older_than(self.config.retention_days)
        try:
            self.threat_intel_repo.purge_stale_external_reputation(max_age_days=self.config.retention_days)
        except Exception as exc:
            _logger.warning("Süresi dolmuş harici itibar önbelleği temizlenemedi: %s", exc)

        # 2. Core Backend Services (PHASE 2–7 — untouched business logic)
        self.risk_engine = RiskScoringEngine()
        self.phishing_engine = PhishingEngine(risk_engine=self.risk_engine)
        saved_backend = str(self.settings_repo.get(LLM_BACKEND_SETTINGS_KEY) or self.config.llm_backend or LLM_BACKEND_LM_STUDIO).strip().lower()
        active_backend = saved_backend if saved_backend in {LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA} else LLM_BACKEND_LM_STUDIO
        active_base_url = self.config.ollama_base_url if active_backend == LLM_BACKEND_OLLAMA else self.config.lm_studio_base_url
        self.llm_client = LocalLMStudioClient(
            backend=active_backend,
            base_url=active_base_url,
            model=self.config.default_model,
            llm_timeout=self.config.llm_timeout,
        )
        self.incident_manager = IncidentManager(self.incident_repo, self.analysis_repo)
        self.notification_service = NotificationService()
        self.notification_service.register_listener(self._on_service_notification)
        self.fp_calibrator = FalsePositiveCalibrator(self.settings_repo)
        self.analysis_service = AnalysisService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
            email_repo=self.email_repo,
            phishing_engine=self.phishing_engine,
            risk_engine=self.risk_engine,
            llm_client=self.llm_client,
            incident_manager=self.incident_manager,
            notification_service=self.notification_service,
            fp_calibrator=self.fp_calibrator,
        )
        self.reporting_service = ReportingService(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            email_repo=self.email_repo,
        )
        self.cve_analyzer = CveAnalyzer(
            cve_repo=self.cve_repo,
            settings_repo=self.settings_repo,
            nvd_client=NvdClient(base_url=self.config.nvd_url, timeout=self.config.http_timeout),
            kev_client=CisaKevClient(feed_url=self.config.kev_url, timeout=self.config.http_timeout),
            llm_client=self.llm_client,
            threat_intel_repo=self.threat_intel_repo,
        )
        self.offline_feed_importer = OfflineFeedImporter(
            db=self.db,
            ioc_repo=self.ioc_repo,
            threat_intel_repo=self.threat_intel_repo,
            analysis_repo=self.analysis_repo,
        )
        # PAKET 2B: Strictly UI-gated external reputation enrichment (NEVER injected into LLM/AnalysisService)
        self.consent_broker = LookupConsentBroker()
        self.threat_credential_store = ThreatIntelCredentialStore(
            service_name=self.config.threat_intel_keyring_service,
            analysis_repo=self.analysis_repo,
        )
        self.external_reputation_client = ExternalReputationClient(
            consent_broker=self.consent_broker,
            timeout=self.config.http_timeout,
        )
        self.ioc_enrichment_service = IocEnrichmentService(
            db=self.db,
            ioc_repo=self.ioc_repo,
            threat_intel_repo=self.threat_intel_repo,
            analysis_repo=self.analysis_repo,
            credential_store=self.threat_credential_store,
            reputation_client=self.external_reputation_client,
        )
        self.soc_toolbox = SocReadOnlyToolbox(
            analysis_repo=self.analysis_repo,
            incident_repo=self.incident_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
            threat_intel_repo=self.threat_intel_repo,
        )
        self.rag_index = LocalRagIndex(
            self.db,
            incident_repo=self.incident_repo,
            cve_repo=self.cve_repo,
            rule_engine_provider=lambda: getattr(self, "endpoint_soc", None).get_rule_engine()
            if hasattr(self, "endpoint_soc")
            else None,
        )
        # PAKET 5A & 8C: Opt-in hardware profile, VRAM context budget orchestrator & managed local llama-server
        self.hardware_profile_service = HardwareProfileService()
        self.model_orchestrator = LocalModelOrchestrator()
        self.llama_server_manager = LlamaServerManager(models_dir=self.config.models_dir)
        self.soc_assistant = SocAssistant(
            toolbox=self.soc_toolbox,
            llm_client=self.llm_client,
            rag_index=self.rag_index,
            orchestrator=self.model_orchestrator,
        )
        # PAKET 5C: Live IOC Watchlist & Opt-in Scheduled NVD/KEV Intel Sync (disabled by default)
        self.watchlist_repo = WatchlistRepository(self.db)
        self.watchlist_service = WatchlistService(self.watchlist_repo)
        self.intel_sync_service = ScheduledIntelSyncService(
            cve_analyzer=self.cve_analyzer,
            nvd_url=self.config.nvd_url,
            kev_url=self.config.kev_url,
        )
        self.intel_sync_timer = QTimer(self)
        self.intel_sync_timer.timeout.connect(self._on_scheduled_intel_sync_tick)
        # PAKET 5D: Read-only SOC Metrics Service
        self.soc_metrics_service = SocMetricsService(
            self.db,
            incident_repo=self.incident_repo,
            cve_repo=self.cve_repo,
        )
        self.endpoint_analyzer = EndpointHealthAnalyzer(
            inventory_collector=SystemInventoryCollector(inventory_repo=self.inventory_repo),
            security_collector=WindowsSecurityCollector(),
            cve_repo=self.cve_repo,
            inventory_repo=self.inventory_repo,
        )

        # 3. Centralized UI State & Theme Controllers
        self.async_runner = AsyncRunner(self)
        self.model_status = ModelStatusController(
            base_url=self.llm_client.base_url,
            default_model=self.config.default_model,
            backend_label="Ollama" if self.llm_client.backend == LLM_BACKEND_OLLAMA else "LM Studio",
            parent=self,
        )
        self.busy_registry = BusyStateRegistry(self)
        self.theme_manager = ThemeManager(settings_repo=self.settings_repo, parent=self)
        self.theme_manager.attach_window(self)
        self.theme_manager.theme_changed.connect(self._on_theme_changed)
        self.i18n_controller = I18nController(settings_repo=self.settings_repo, parent=self)
        self.i18n_controller.language_changed.connect(self._on_language_changed)
        self.demo_controller = DemoModeController(self, parent=self)
        self.demo_controller.demo_mode_changed.connect(self._on_demo_mode_changed)
        self.analysis_tools = AnalysisToolsController(self, parent=self)
        self.endpoint_soc = EndpointSocController(self, parent=self)
        self.analysis_service.custom_rule_engine = self.endpoint_soc.get_rule_engine()
        self.sentinel_controller = ActiveSentinelController(self, parent=self)
        self.tray_prefs = TrayPreferencesController(settings_repo=self.settings_repo, parent=self)
        self._force_quit = False
        self._assistant_stream_token.connect(self._on_assistant_stream_token)

        self._status_check_in_progress = False
        self._ioc_search_inflight_count = 0
        self._ioc_detail_inflight_count = 0
        self._cve_records: list[dict[str, Any]] = []
        self._analysis_logs_cache: list[dict[str, Any]] = []
        self._alert_records_cache: list[dict[str, Any]] = []
        self._settings_dialog: SettingsDialog | None = None
        self.tray_icon: QSystemTrayIcon | None = None
        self.tray_manager = TrayManager(
            icon=self.windowIcon(),
            i18n=self.i18n_controller.i18n,
            preferences=self.tray_prefs.current,
            enable_tray=enable_tray,
            parent=self,
        )
        self.tray_icon = self.tray_manager.tray_icon
        self.tray_manager.set_sentinel_status(self.sentinel_controller.status_code)
        self.tray_manager.toggle_window_requested.connect(self.toggle_window_visibility)
        self.tray_manager.open_alerts_requested.connect(self._open_alerts_from_tray)
        self.tray_manager.quit_requested.connect(self.request_full_quit)
        self.tray_prefs.preferences_changed.connect(self.tray_manager.update_preferences)
        self.sentinel_controller.status_changed.connect(self.tray_manager.set_sentinel_status)

        self.email_timer = QTimer(self)
        self.email_timer.setInterval(300_000)
        self.email_timer.timeout.connect(self.scan_imap_inbox)

        # 4. Build Modern Apple macOS Frosted Glass Shell
        self._build_shell()
        self._connect_signals()
        self._load_saved_imap()

        # Apply active Light/Dark theme, active language, and hydrate real SQLite state
        self.theme_manager.apply()
        self._on_language_changed(self.i18n_controller.language)
        self._reload_all_views()

        if auto_check_status:
            self.refresh_status()

    # ------------------------------------------------------------------
    # Shell Construction
    # ------------------------------------------------------------------
    def _build_shell(self) -> None:
        self.canvas = GlassCanvasWidget(self.theme_manager.tokens, self)
        self.setCentralWidget(self.canvas)

        shell_layout = QHBoxLayout(self.canvas)
        shell_layout.setContentsMargins(0, 0, 0, 0)
        shell_layout.setSpacing(0)

        self.sidebar = SidebarNav(self.canvas)
        shell_layout.addWidget(self.sidebar)

        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        self.topbar = TopStatusBar(self.canvas)
        right_col.addWidget(self.topbar)

        self.pages = QStackedWidget(self.canvas)
        self.phishing_page = PhishingPage(self.pages)
        self.email_page = EmailScanPage(self.pages)
        self.alerts_page = AlertsPage(self.pages)
        self.cve_page = CveIntelPage(self.pages)
        self.logs_page = SocLogsPage(str(self.db_path), self.pages)
        self.assistant_page = AssistantPage(self.pages)
        self.endpoint_page = EndpointPage(self.pages)

        self._page_map: dict[str, QWidget] = {
            "phishing": self.phishing_page,
            "email": self.email_page,
            "alerts": self.alerts_page,
            "cve": self.cve_page,
            "logs": self.logs_page,
            "assistant": self.assistant_page,
            "endpoint": self.endpoint_page,
        }
        for widget in self._page_map.values():
            self.pages.addWidget(widget)
        right_col.addWidget(self.pages, 1)

        shell_layout.addLayout(right_col, 1)

        # Floating non-blocking Toast notification overlay
        self.toast = ToastNotificationOverlay(self.canvas)

    def _connect_signals(self) -> None:
        self.sidebar.page_selected.connect(self.navigate_to)
        self.topbar.refresh_requested.connect(self.refresh_status)
        self.topbar.settings_requested.connect(self.open_settings_dialog)
        self.topbar.demo_exit_requested.connect(self.demo_controller.exit_demo)
        self.topbar.alerts_requested.connect(lambda: self.navigate_to("alerts"))

        self.model_status.status_changed.connect(self.topbar.update_model_state)
        self.model_status.status_changed.connect(self.sidebar.update_model_state)
        self.busy_registry.scope_changed.connect(self._on_busy_changed)

        # Phishing Page
        self.phishing_page.analyze_requested.connect(self.analyze_message)
        self.phishing_page.import_eml_requested.connect(self.import_eml)
        self.phishing_page.defang_requested.connect(self.defang_message_input)
        self.phishing_page.url_inspector_requested.connect(self.analysis_tools.open_url_inspector)
        self.phishing_page.file_static_analyze_requested.connect(self.analysis_tools.analyze_file_static)
        self.phishing_page.navigate_requested.connect(self.navigate_to)

        # Email Scan Page
        self.email_page.test_requested.connect(self.test_imap)
        self.email_page.scan_requested.connect(self.scan_imap_inbox)
        self.email_page.forget_requested.connect(self.forget_imap_profile)
        self.email_page.auto_scan_toggled.connect(self._toggle_auto_email_scan)

        # Alerts Page
        self.alerts_page.acknowledge_requested.connect(self.acknowledge_incident)
        self.alerts_page.resolve_requested.connect(self.resolve_incident)
        self.alerts_page.acknowledge_all_requested.connect(self.acknowledge_all_incidents)
        self.alerts_page.mark_safe_requested.connect(self.mark_incident_safe_and_allowlist)
        self.alerts_page.manage_allowlist_requested.connect(self.open_allowlist_manager)
        self.alerts_page.incident_selected.connect(self._load_incident_evidence_and_audit)
        self.alerts_page.review_evidence_requested.connect(self.review_incident_evidence)
        self.alerts_page.confirm_cve_impact_requested.connect(self.open_confirm_system_impact_dialog)
        self.alerts_page.add_note_requested.connect(self.add_incident_note)
        self.alerts_page.delete_note_requested.connect(self.delete_incident_note)
        self.alerts_page.case_update_requested.connect(self.update_incident_case)
        self.alerts_page.add_tag_requested.connect(self.add_incident_tag)
        self.alerts_page.remove_tag_requested.connect(self.remove_incident_tag)
        self.alerts_page.add_task_requested.connect(self.add_incident_task)
        self.alerts_page.toggle_task_requested.connect(self.toggle_incident_task)
        self.alerts_page.ioc_intel_requested.connect(self.load_indicator_intel)
        self.alerts_page.external_enrichment_requested.connect(self.request_external_ioc_enrichment)
        self.alerts_page.playbook_step_toggled.connect(self.toggle_incident_playbook_step)
        self.alerts_page.export_feedback.connect(lambda msg, lvl: self.show_toast(msg, level=lvl))

        # CVE & Threat Intelligence Page
        self.cve_page.search_requested.connect(self.search_cves)
        self.cve_page.refresh_requested.connect(
            lambda kw, lat: self.search_cves(kw, lat, False, force_refresh=True)
        )
        self.cve_page.summarize_requested.connect(self.summarize_selected_cve)
        self.cve_page.feed_validate_requested.connect(self.validate_offline_feed)
        self.cve_page.feed_import_requested.connect(self.import_offline_feed)
        self.cve_page.feed_import_selected.connect(self.load_feed_import_entries)
        self.cve_page.toggle_source_requested.connect(self.toggle_threat_source)
        self.cve_page.manage_api_key_requested.connect(self.open_threat_source_api_key_dialog)
        self.cve_page.ioc_search_requested.connect(self.search_ioc_intelligence)
        self.cve_page.ioc_result_selected.connect(self.load_ioc_search_detail)
        self.cve_page.ioc_external_enrichment_requested.connect(self.request_external_ioc_enrichment)
        self.cve_page.ioc_incident_navigation_requested.connect(self.navigate_to_incident)

        # Logs Page
        self.logs_page.export_requested.connect(self.export_logs)
        self.logs_page.clear_requested.connect(self.clear_logs)

        # SOC Assistant Page (PHASE 6 + PAKET 4E Local FTS5 RAG)
        self.assistant_page.ask_requested.connect(self.ask_soc_assistant)
        self.assistant_page.rag_rebuild_requested.connect(self.rebuild_rag_index)
        self.assistant_page.rag_source_clicked.connect(self._on_rag_source_clicked)

        # Endpoint Health Page (PHASE 7 + PAKET 3E + PAKET 3F)
        self.endpoint_page.scan_requested.connect(self.run_endpoint_scan)
        self.endpoint_page.net_hunt_requested.connect(self.endpoint_soc.run_network_hunt)
        self.endpoint_page.event_log_scan_requested.connect(self.endpoint_soc.run_event_log_scan)
        self.endpoint_page.exposure_hunt_requested.connect(self.endpoint_soc.run_exposure_persistence_hunt)
        self.endpoint_page.event_log_llm_requested.connect(self.endpoint_soc.run_event_log_llm_summary)

    def _on_theme_changed(self, tokens: ThemeTokens) -> None:
        self.canvas.apply_theme(tokens)
        self.sidebar.apply_theme(tokens)
        self.topbar.apply_theme(tokens)
        self.toast.apply_theme(tokens)
        self.analysis_tools.apply_theme(tokens)
        if self._settings_dialog is not None:
            self._settings_dialog.apply_theme(tokens)
        if self._onboarding_dialog is not None:
            self._onboarding_dialog.apply_theme(tokens)
        for page in self._page_map.values():
            if hasattr(page, "apply_theme"):
                page.apply_theme(tokens)

    def _on_language_changed(self, _lang: str) -> None:
        i18n = self.i18n_controller.i18n
        self.setWindowTitle(i18n.tr("app.title"))
        self.topbar.retranslate_ui(i18n)
        self.sidebar.retranslate_ui(i18n, version=APP_VERSION)
        if hasattr(self, "tray_manager") and self.tray_manager is not None:
            self.tray_manager.retranslate_ui(i18n)
        for page in self._page_map.values():
            if hasattr(page, "retranslate_ui"):
                page.retranslate_ui(i18n)
        self.analysis_tools.retranslate_ui(i18n)
        if self._settings_dialog is not None:
            self._settings_dialog.retranslate_ui(i18n)
        if self._onboarding_dialog is not None:
            self._onboarding_dialog.retranslate_ui(i18n)

    def _on_assistant_stream_token(self, token: str) -> None:
        if hasattr(self, "assistant_page") and self.busy_registry.is_busy("assistant"):
            self.assistant_page.append_stream_token(token)

    def _apply_llm_backend(self, backend: str) -> None:
        norm = str(backend or LLM_BACKEND_LM_STUDIO).strip().lower()
        if norm not in {LLM_BACKEND_LM_STUDIO, LLM_BACKEND_OLLAMA, LLM_BACKEND_LLAMA_SERVER}:
            norm = LLM_BACKEND_LM_STUDIO
        api_key: str | None = None
        if norm == LLM_BACKEND_OLLAMA:
            base_url = self.config.ollama_base_url
            label = "Ollama"
        elif norm == LLM_BACKEND_LLAMA_SERVER:
            base_url = (
                self.llama_server_manager.base_url
                if hasattr(self, "llama_server_manager") and self.llama_server_manager.is_running()
                else self.config.llama_server_base_url
            )
            api_key = (
                self.llama_server_manager.api_key
                if hasattr(self, "llama_server_manager") and self.llama_server_manager.api_key
                else "llama-server"
            )
            label = "llama-server"
        else:
            base_url = self.config.lm_studio_base_url
            label = "LM Studio"
        self.llm_client = LocalLMStudioClient(
            backend=norm,
            base_url=base_url,
            api_key=api_key,
            model=self.config.default_model,
            llm_timeout=self.config.llm_timeout,
        )
        self.analysis_service.llm_client = self.llm_client
        self.cve_analyzer.llm_client = self.llm_client
        self.soc_assistant.llm_client = self.llm_client
        self.model_status.set_backend(base_url, label, default_model=self.config.default_model)
        self.refresh_status()

    def _on_demo_mode_changed(self, active: bool) -> None:
        self.topbar.set_demo_mode(active)
        self.alerts_page.set_demo_mode(active)
        self.endpoint_soc.set_demo_mode(active)
        self.analysis_service.custom_rule_engine = self.endpoint_soc.get_rule_engine()
        self.sentinel_controller.set_demo_mode(active)
        if self._settings_dialog is not None:
            self._settings_dialog.sync_state(
                demo_active=active,
                sentinel_status=self.sentinel_controller.status_code,
                db_path_text=str(self.db_path),
                rule_engine=self.endpoint_soc.get_rule_engine(),
            )
        key = "demo.entered_toast" if active else "demo.exited_toast"
        self.show_toast(self.i18n_controller.tr(key), level="warning" if active else "info")

    def open_settings_dialog(self) -> SettingsDialog:
        if self._settings_dialog is None:
            dlg = SettingsDialog(
                tokens=self.theme_manager.tokens,
                i18n=self.i18n_controller.i18n,
                demo_active=self.demo_controller.is_demo_active,
                sentinel_config=self.sentinel_controller.config,
                sentinel_status=self.sentinel_controller.status_code,
                tray_preferences=self.tray_prefs.current,
                llm_backend=self.llm_client.backend,
                lm_endpoint=self.llm_client.base_url,
                db_path_text=str(self.db_path),
                rule_engine=self.endpoint_soc.get_rule_engine(),
                settings_repo=self.settings_repo,
                parent=self,
            )
            dlg.language_selected.connect(self.i18n_controller.set_language)
            dlg.theme_selected.connect(self.theme_manager.set_mode)
            dlg.demo_toggle_requested.connect(self.demo_controller.toggle_demo)
            dlg.sentinel_config_changed.connect(self.sentinel_controller.update_config)
            dlg.tray_preferences_changed.connect(self.tray_prefs.update)
            dlg.intel_sync_config_changed.connect(self._apply_intel_sync_config)
            dlg.watchlist_add_requested.connect(self._add_watchlist_ioc_from_ui)
            dlg.onboarding_requested.connect(self.open_onboarding_wizard)
            dlg.llm_backend_selected.connect(self._apply_llm_backend)
            self.sentinel_controller.status_changed.connect(
                lambda st: self._settings_dialog.sync_state(sentinel_status=st) if self._settings_dialog is not None else None
            )
            self._settings_dialog = dlg
            try:
                hw_prof = self.hardware_profile_service.detect()
                self.model_orchestrator.set_hardware_profile(hw_prof)
                self._settings_dialog.sync_state(
                    hardware_profile=hw_prof,
                    model_orchestrator=self.model_orchestrator,
                )
            except Exception:
                self._settings_dialog.sync_state(
                    hardware_profile="—",
                    model_orchestrator=self.model_orchestrator,
                )
        else:
            self._settings_dialog.apply_theme(self.theme_manager.tokens)
            self._settings_dialog.retranslate_ui(self.i18n_controller.i18n)
            hw_prof = None
            try:
                hw_prof = self.hardware_profile_service.detect()
                self.model_orchestrator.set_hardware_profile(hw_prof)
            except Exception:
                hw_prof = "—"
            self._settings_dialog.sync_state(
                language=self.i18n_controller.language,
                theme_mode=self.theme_manager.mode,
                demo_active=self.demo_controller.is_demo_active,
                sentinel_config=self.sentinel_controller.config,
                sentinel_status=self.sentinel_controller.status_code,
                tray_preferences=self.tray_prefs.current,
                llm_backend=self.llm_client.backend,
                lm_endpoint=self.llm_client.base_url,
                db_path_text=str(self.db_path),
                rule_engine=self.endpoint_soc.get_rule_engine(),
                hardware_profile=hw_prof,
                model_orchestrator=self.model_orchestrator,
            )
        self._settings_dialog.show()
        self._settings_dialog.raise_()
        self._settings_dialog.activateWindow()
        return self._settings_dialog

    def _demo_network_blocked(self) -> bool:
        if self.demo_controller.is_demo_active:
            self.show_toast(self.i18n_controller.tr("demo.network_disabled"), level="warning")
            return True
        return False

    def _on_busy_changed(self, scope: str, busy: bool, message: str) -> None:
        if scope in {"phishing", "eml_import"}:
            self.phishing_page.set_busy(busy, message)
        elif scope in {"imap_test", "imap_scan"}:
            self.email_page.set_busy(busy, message)
        elif scope in {"cve_search", "cve_summary"}:
            self.cve_page.set_busy(busy)
        elif scope == "feed_import":
            self.cve_page.set_feed_busy(busy)
        elif scope == "ioc_search":
            self.cve_page.set_ioc_search_busy(busy)
        elif scope == "ioc_detail":
            self.cve_page.set_ioc_detail_busy(busy)
        elif scope == "ioc_enrichment":
            self.alerts_page.set_enrichment_busy(busy)
            self.cve_page.set_ioc_enrichment_busy(busy)
        elif scope == "assistant":
            self.assistant_page.set_busy(busy)
        elif scope == "endpoint_scan":
            self.endpoint_page.set_busy(busy, message)
        elif scope == "net_hunter":
            self.endpoint_page.set_net_hunt_busy(busy, message)
        elif scope == "event_log_24h":
            self.endpoint_page.set_event_log_busy(busy, message)
        elif scope == "event_log_llm":
            self.endpoint_page.set_event_log_llm_busy(busy, message)
        elif scope == "url_unshorten":
            self.analysis_tools.set_busy(busy, message)
        elif scope == "file_static_analyze":
            self.phishing_page.drop_analyzer_panel.set_busy(busy, message)

    def navigate_to(self, page_id: str) -> None:
        widget = self._page_map.get(page_id)
        if widget is None:
            return
        self.pages.setCurrentWidget(widget)
        self.sidebar.set_active_page(page_id)

    def show_toast(self, message: str, *, level: str = "info", duration_ms: int = 4200) -> None:
        self.toast.show_toast(message, level=level, duration_ms=duration_ms)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.sidebar.set_compact(self.width() < 1080)
        self.toast.reposition()

    def toggle_window_visibility(self) -> None:
        """Toggle main window between visible/focused and hidden-in-tray states."""
        if self.isVisible() and not self.isMinimized():
            self.hide()
        else:
            self.showNormal()
            self.raise_()
            self.activateWindow()

    def _open_alerts_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.navigate_to("alerts")

    def request_full_quit(self) -> None:
        """Bypass minimize-to-tray and perform a complete, clean application exit."""
        self._force_quit = True
        self.close()
        app = QApplication.instance()
        if app is not None and not self.isVisible():
            app.quit()

    def closeEvent(self, event) -> None:  # noqa: N802
        """Minimize to tray if explicitly enabled and tray is active; otherwise cleanly shut down all resources."""
        if (
            not self._force_quit
            and hasattr(self, "tray_prefs")
            and self.tray_prefs.current.minimize_to_tray_on_close
            and hasattr(self, "tray_manager")
            and self.tray_manager is not None
            and self.tray_manager.is_active
        ):
            event.ignore()
            self.hide()
            return

        self.email_timer.stop()
        if hasattr(self, "intel_sync_timer"):
            self.intel_sync_timer.stop()
        if hasattr(self, "alerts_page"):
            self.alerts_page.stop_timers()
        if hasattr(self, "i18n_controller"):
            self.i18n_controller.disconnect_all()
        if hasattr(self, "sentinel_controller"):
            self.sentinel_controller.shutdown()
        if hasattr(self, "llama_server_manager"):
            self.llama_server_manager.stop(timeout=3.0)
        self.async_runner.shutdown(wait_ms=2000)
        if hasattr(self, "demo_controller"):
            self.demo_controller.exit_demo(reload_views=False)
            self.demo_controller.disconnect_all()
        if hasattr(self, "analysis_tools"):
            self.analysis_tools.close_dialogs()
            self.analysis_tools.disconnect_all()
        if hasattr(self, "endpoint_soc"):
            self.endpoint_soc.disconnect_all()
        if self._settings_dialog is not None:
            self._settings_dialog.close()
            self._settings_dialog.deleteLater()
            self._settings_dialog = None
        if self._onboarding_dialog is not None:
            self._onboarding_dialog.close()
            self._onboarding_dialog.deleteLater()
            self._onboarding_dialog = None
        if hasattr(self, "tray_manager") and self.tray_manager is not None:
            self.tray_manager.shutdown()
            self.tray_icon = None
        elif self.tray_icon is not None:
            self.tray_icon.hide()
        super().closeEvent(event)

    def _on_service_notification(self, payload: NotificationPayload) -> None:
        if hasattr(self, "tray_manager") and self.tray_manager is not None:
            if payload.incident_id:
                event_key = f"incident:{payload.incident_id}"
            elif payload.analysis_id:
                event_key = f"analysis:{payload.analysis_id}"
            else:
                msg_sig = hashlib.sha256(
                    f"{payload.source}|{payload.title}|{payload.message}".encode("utf-8", errors="ignore")
                ).hexdigest()[:12]
                event_key = f"notif:{payload.source}:{msg_sig}"
            self.tray_manager.notify(
                payload.title,
                payload.message,
                severity=payload.level,
                event_key=event_key,
            )

    def _apply_intel_sync_config(self, cfg: ScheduledIntelSyncConfig) -> None:
        updated = self.intel_sync_service.update_config(cfg)
        if updated.enabled and not self.demo_controller.is_demo_active:
            self.intel_sync_timer.start(int(updated.interval_minutes) * 60 * 1000)
        else:
            self.intel_sync_timer.stop()

    def _on_scheduled_intel_sync_tick(self) -> None:
        if self.demo_controller.is_demo_active or not self.intel_sync_service.config.enabled:
            return
        self.async_runner.run(
            self.intel_sync_service.run_once,
            lambda _st: None,
            lambda err: _logger.warning("Zamanlanmış istihbarat senkronizasyonu hatası: %s", redact_credentials(str(err))),
        )

    def _add_watchlist_ioc_from_ui(self, raw_value: str) -> None:
        try:
            entry = self.watchlist_service.add_ioc(raw_value)
            self.show_toast(
                self.i18n_controller.tr("watchlist.toast_added", value=entry["value_norm"]),
                level="success",
            )
        except ValueError as exc:
            self.show_toast(str(exc), level="warning")

    def open_onboarding_wizard(self, *, show: bool = True):
        """Open the 3-step opt-in onboarding wizard and sync selected preferences with SettingsDialog."""
        from kalkan_ai.ui.desktop.widgets.onboarding_dialog import OnboardingWizardDialog
        from kalkan_ai.ui.desktop.controllers.ui_state import TrayPreferencesState

        if self._onboarding_dialog is not None:
            self._onboarding_dialog.close()
            self._onboarding_dialog.deleteLater()
            self._onboarding_dialog = None

        dlg = OnboardingWizardDialog(
            hardware_service=self.hardware_profile_service,
            current_backend=self.llm_client.backend,
            smart_notifications_enabled=self.tray_prefs.current.smart_notifications_enabled,
            minimize_to_tray_on_close=self.tray_prefs.current.minimize_to_tray_on_close,
            intel_sync_enabled=self.intel_sync_service.config.enabled,
            i18n=self.i18n_controller.i18n,
            tokens=self.theme_manager.tokens,
            parent=self,
        )

        def _apply_onboarding(prefs: dict[str, Any]) -> None:
            self._apply_llm_backend(str(prefs.get("llm_backend") or LLM_BACKEND_LM_STUDIO))
            self.tray_prefs.update(
                TrayPreferencesState(
                    minimize_to_tray_on_close=bool(prefs.get("minimize_to_tray_on_close", False)),
                    smart_notifications_enabled=bool(prefs.get("smart_notifications_enabled", True)),
                    notification_cooldown_seconds=self.tray_prefs.current.notification_cooldown_seconds,
                )
            )
            self._apply_intel_sync_config(
                ScheduledIntelSyncConfig(
                    enabled=bool(prefs.get("intel_sync_enabled", False)),
                    interval_minutes=self.intel_sync_service.config.interval_minutes,
                )
            )
            if self._settings_dialog is not None:
                self._settings_dialog.sync_state(
                    llm_backend=self.llm_client.backend,
                    lm_endpoint=self.llm_client.base_url,
                    tray_preferences=self.tray_prefs.current,
                    hardware_profile=dlg._hardware_profile,
                )

        def _sync_hw_on_close(_res: int) -> None:
            if self._settings_dialog is not None:
                self._settings_dialog.sync_state(hardware_profile=dlg._hardware_profile)

        dlg.onboarding_completed.connect(_apply_onboarding)
        dlg.finished.connect(_sync_hw_on_close)
        self._onboarding_dialog = dlg
        if show:
            dlg.show()
            dlg.raise_()
            dlg.activateWindow()
        return dlg

    # ------------------------------------------------------------------
    # Data Hydration (Strictly Real SQLite Data)
    # ------------------------------------------------------------------
    def _reload_all_views(self) -> None:
        analyses = self.analysis_repo.list_recent(limit=300)
        incidents = self.incident_repo.list_incidents(limit=300)
        allowlist = self.email_repo.list_allowlist()
        cached_cve_count = self.cve_repo.count_cached()

        # Build Logs view list
        self._analysis_logs_cache = []
        for rec in analyses:
            f = rec.findings or {}
            result_dict = {
                "durum": rec.legacy_status.value,
                "risk_skoru": rec.risk_score,
                "risk_level": rec.risk_level.value,
                "saldiri_kategorisi": f.get("saldiri_kategorisi", rec.source_type),
                "tespit_edilen_taktikler": f.get("tespit_edilen_taktikler", []),
                "teknik_analiz": f.get("teknik_analiz", rec.redacted_preview),
                "onerilen_aksiyon": f.get("onerilen_aksiyon", ""),
                "analiz_yontemi": rec.analysis_method,
                "risk_breakdown": f.get("risk_breakdown", []),
                "beyaz_liste": f.get("beyaz_liste", False),
                "beyaz_liste_eslesmesi": f.get("beyaz_liste_eslesmesi", ""),
                "beyaz_liste_engellendi_gerekce": f.get("beyaz_liste_engellendi_gerekce", ""),
                "on_tarama": f.get("on_tarama", {}),
            }
            self._analysis_logs_cache.append({
                "id": rec.id,
                "zaman": rec.created_at,
                "modül": rec.source_label or rec.source_type,
                "özet": rec.redacted_preview,
                "durum": rec.legacy_status.value,
                "risk_level": rec.risk_level.value,
                "sonuç": result_dict,
            })
        self.logs_page.set_logs(self._analysis_logs_cache)
        if hasattr(self, "logs_page") and hasattr(self.logs_page, "set_metrics"):
            try:
                metrics_svc = SocMetricsService(
                    self.db,
                    incident_repo=self.incident_repo,
                    cve_repo=self.cve_repo,
                )
                self.logs_page.set_metrics(metrics_svc.compute_snapshot())
            except Exception as exc:
                self.logger.debug("SOC metrics refresh failed: %s", sanitize_exception_for_log(exc))

        # Build Alerts/Incidents view list using canonical SQL status counts
        analysis_by_id = {a["id"]: a["sonuç"] for a in self._analysis_logs_cache}
        self._alert_records_cache = []
        inc_counts = self.incident_repo.get_status_counts()
        total_analyses = self.analysis_repo.count_total()
        for inc in incidents:
            linked_result = analysis_by_id.get(inc.analysis_id or "", {
                "durum": inc.risk_level.value,
                "risk_skoru": inc.risk_score,
                "risk_level": inc.risk_level.value,
                "saldiri_kategorisi": inc.source,
                "teknik_analiz": inc.summary,
                "onerilen_aksiyon": "Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.",
            })
            self._alert_records_cache.append({
                "id": inc.id,
                "created_at": inc.created_at,
                "risk_level": inc.risk_level.value,
                "risk_score": inc.risk_score,
                "source": inc.source,
                "summary": inc.summary,
                "status_code": inc.status.value,
                "case_status": inc.case_status,
                "case_priority": inc.case_priority,
                "case_tags": list(inc.case_tags),
                "case_updated_at": inc.case_updated_at,
                "related_ids": list(inc.related_ids),
                "analyst_notes": inc.analyst_notes,
                "result": linked_result,
            })

        self.alerts_page.set_records(self._alert_records_cache)
        self.sidebar.set_unread_alerts(
            inc_counts["open"],
            new_count=inc_counts["new"],
            investigating_count=inc_counts["investigating"],
        )
        self.topbar.set_unread_alerts(
            inc_counts["open"],
            new_count=inc_counts["new"],
            investigating_count=inc_counts["investigating"],
        )

        # Update main screen real-data Bento cards & Recent Activities
        self.phishing_page.update_overview_metrics(
            total_analyses=total_analyses,
            open_alerts=inc_counts["open"],
            new_alerts=inc_counts["new"],
            investigating_alerts=inc_counts["investigating"],
            cached_cves=cached_cve_count,
            allowlist_count=len(allowlist),
            recent_rows=self._analysis_logs_cache[:3],
        )

        sync_st = self.cve_analyzer.get_sync_status()
        stale_note = " (güncelleme önerilir)" if sync_st.is_stale and sync_st.cached_count > 0 else ""
        last_sync_note = f" · Son NVD: {format_timestamp_tr(sync_st.last_nvd_sync_at)}" if sync_st.last_nvd_sync_at else ""
        self.cve_page.set_cache_summary(
            f"Yerel önbellek: {sync_st.cached_count} CVE{last_sync_note}{stale_note}"
        )
        self.cve_page.set_threat_sources(self._list_threat_sources_with_key_status())
        self.cve_page.set_feed_imports(self.threat_intel_repo.list_feed_imports(limit=100))
        if hasattr(self, "rag_index") and hasattr(self, "assistant_page"):
            try:
                self.assistant_page.set_rag_stats(self.rag_index.get_stats().to_dict())
            except Exception as exc:
                self.logger.debug("RAG stats refresh failed: %s", sanitize_exception_for_log(exc))

    # ------------------------------------------------------------------
    # LM Studio Status (Isolated from Toasts)
    # ------------------------------------------------------------------
    def refresh_status(self) -> None:
        if self._status_check_in_progress:
            return
        self._status_check_in_progress = True
        self.model_status.set_checking()

        def check() -> tuple[bool, str, str]:
            online, model = self.llm_client.connection_status()
            return online, model, self.llm_client.connection_error

        def done(info: tuple[bool, str, str]) -> None:
            self._status_check_in_progress = False
            online, model, err = info
            self.model_status.set_result(online, model, err)

        def failed(err: str) -> None:
            self._status_check_in_progress = False
            self.model_status.set_result(False, self.config.default_model, err)

        self.async_runner.run(check, done, failed)

    # ------------------------------------------------------------------
    # Phishing & Message Analysis
    # ------------------------------------------------------------------
    def defang_message_input(self) -> None:
        raw = self.phishing_page.message_input.toPlainText()
        if not raw.strip():
            self.show_toast("Etkisizleştirilecek bağlantı içeren bir mesaj yapıştırın.", level="info")
            return
        defanged = defang_text(raw)
        self.phishing_page.message_input.setPlainText(defanged)
        if defanged != raw:
            self.show_toast("Bağlantılar etkisizleştirildi (hxxp / [.] · sıfır tıklama riski).", level="success")
        else:
            self.show_toast("Metinde etkisizleştirilecek aktif bağlantı bulunmadı.", level="info")

    def analyze_message(self, text: str | None = None) -> None:
        raw_text = (text if text is not None else self.phishing_page.message_input.toPlainText()).strip()
        if not raw_text:
            show_info_dialog(self, "Mesaj gerekli", "Analiz için bir mesaj girin.")
            return
        if self.busy_registry.is_busy("phishing"):
            return

        self.busy_registry.set_busy("phishing", True, "Yerel analiz yürütülüyor…")

        def worker_task():
            return self.analysis_service.analyze_message(
                raw_text,
                source_type="manual",
                source_label="Manuel mesaj",
                use_llm=True,
                actor="desktop_user",
            )

        def done(outcome) -> None:
            self.busy_registry.set_busy("phishing", False)
            self.phishing_page.show_result(outcome.result)
            self._reload_all_views()
            if outcome.incident_decision is not None:
                tag = "tekilleştirildi" if outcome.incident_decision.deduplicated else "oluşturuldu"
                self.show_toast(
                    f"Analiz tamamlandı · Olay {outcome.incident_decision.incident.id} ({tag}).",
                    level="warning",
                )
            else:
                self.show_toast("Mesaj analizi tamamlandı.", level="success")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("phishing", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    def import_eml(self) -> None:
        if self.busy_registry.is_busy("eml_import"):
            return
        paths, _ = QFileDialog.getOpenFileNames(self, "Yerel e-posta dosyalarını seç", "", "E-posta/metin (*.eml *.txt)")
        if not paths:
            return
        extracted_items: list[tuple[str, str]] = []
        for path in paths[:25]:
            try:
                ext = extract_message(path)
            except (OSError, ValueError) as exc:
                show_warning_dialog(self, "Dosya alınamadı", f"{Path(path).name}: {exc}")
                return
            if ext["content"]:
                extracted_items.append((ext["source"], ext["content"][:12000]))
        if not extracted_items:
            show_info_dialog(self, "İçerik bulunamadı", "Seçilen dosyalarda taranabilir metin yok.")
            return

        self.busy_registry.set_busy("eml_import", True, f"{len(extracted_items)} yerel dosya taranıyor…")

        def worker_task():
            outcomes = []
            for source, content in extracted_items:
                out = self.analysis_service.analyze_message(
                    content,
                    source_type="eml",
                    source_label=f"Yerel .eml/.txt ({source})",
                    use_llm=True,
                    actor="desktop_user",
                )
                outcomes.append(out)
            return outcomes

        def done(outcomes) -> None:
            self.busy_registry.set_busy("eml_import", False)
            self._reload_all_views()
            incidents_opened = sum(1 for o in outcomes if o.incident_decision is not None)
            if outcomes:
                self.phishing_page.show_result(outcomes[-1].result)
            if incidents_opened:
                self.navigate_to("alerts")
                self.show_toast(f"{len(outcomes)} dosya tarandı · {incidents_opened} olay kaydedildi.", level="warning")
            else:
                self.show_toast(f"{len(outcomes)} yerel dosya tarandı · Riskli uyarı oluşmadı.", level="success")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("eml_import", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    # ------------------------------------------------------------------
    # IMAP Read-Only Email Scanning
    # ------------------------------------------------------------------
    def _load_saved_imap(self) -> None:
        try:
            saved = load_imap_profile(self.imap_profile_path, service_name=self.config.keyring_service)
            if not saved:
                return
            self.email_page.imap_host.setText(str(saved.get("host", "imap.gmail.com")))
            self.email_page.imap_port.setValue(max(1, min(65535, int(saved.get("port", 993)))))
            self.email_page.imap_user.setText(str(saved.get("username", "")))
            self.email_page.imap_password.setText(str(saved.get("password", "")))
            self.email_page.imap_folder.setText(str(saved.get("folder", "INBOX")))
            self.email_page.imap_limit.setValue(max(1, min(25, int(saved.get("limit", 10)))))
            self.email_page.imap_save_check.setChecked(True)
        except Exception:
            self.email_page.imap_save_check.setChecked(False)

    def _maybe_save_imap(self, config) -> None:
        if self.email_page.imap_save_check.isChecked():
            try:
                save_imap_profile(
                    self.imap_profile_path,
                    config,
                    config.password,
                    service_name=self.config.keyring_service,
                )
            except Exception as exc:
                safe_err = redact_credentials(str(exc), config.password)
                self.email_page.append_line(f"[{datetime.now().strftime('%H:%M:%S')}] Profil kaydedilemedi: {safe_err}")

    def _toggle_auto_email_scan(self, enabled: bool) -> None:
        if enabled and self._demo_network_blocked():
            return
        self.sidebar.set_imap_auto_active(enabled)
        if enabled:
            self.email_timer.start()
            self.show_toast("Otomatik e-posta taraması aktif (5 dk).", level="info")
        else:
            self.email_timer.stop()
            self.show_toast("Otomatik e-posta taraması durduruldu.", level="info")

    def forget_imap_profile(self) -> None:
        try:
            delete_imap_profile(
                self.imap_profile_path,
                self.email_page.imap_user.text(),
                service_name=self.config.keyring_service,
            )
        except Exception as exc:
            self.logger.debug("IMAP profile delete cleanup failed: %s", sanitize_exception_for_log(exc))
        self.email_page.imap_password.clear()
        self.email_page.imap_save_check.setChecked(False)
        self.email_page.append_line(f"[{datetime.now().strftime('%H:%M:%S')}] Kayıtlı IMAP bilgileri ve şifre silindi.")
        self.show_toast("Kayıtlı IMAP profili ve şifre temizlendi.", level="info")

    def test_imap(self) -> None:
        if self._demo_network_blocked():
            return
        try:
            cfg = self.email_page.build_config()
        except ValueError as exc:
            self._show_error(redact_credentials(str(exc), self.email_page.imap_password.text()))
            return
        self._maybe_save_imap(cfg)
        self.busy_registry.set_busy("imap_test", True, "Salt okunur IMAP bağlantısı test ediliyor…")

        def done(summary: str) -> None:
            self.busy_registry.set_busy("imap_test", False)
            self.email_page.append_line(f"[{datetime.now().strftime('%H:%M:%S')}] {summary}")
            self.show_toast(summary, level="success")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("imap_test", False)
            self._show_error(redact_credentials(err, cfg.password))

        self.async_runner.run(lambda: test_imap_connection(cfg), done, failed)

    def scan_imap_inbox(self) -> None:
        if self._demo_network_blocked() or self.busy_registry.is_busy("imap_scan"):
            return
        try:
            cfg = self.email_page.build_config()
        except ValueError as exc:
            self._show_error(redact_credentials(str(exc), self.email_page.imap_password.text()))
            return
        self._maybe_save_imap(cfg)
        self.busy_registry.set_busy("imap_scan", True, "IMAP klasörleri salt okunur taranıyor…")

        def worker_task():
            warnings: list[str] = []
            seen_uids = self.email_repo.get_scanned_uid_keys()
            emails = fetch_recent_emails(cfg, seen_uids=seen_uids, warnings=warnings)
            outcomes = []
            for mail in emails:
                out = self.analysis_service.analyze_email_message(mail, use_llm=True, actor="imap_scanner")
                if out is not None:
                    outcomes.append((mail, out))
            return outcomes, warnings

        def done(payload) -> None:
            self.busy_registry.set_busy("imap_scan", False)
            outcomes, warnings = payload
            ts = datetime.now().strftime("%H:%M:%S")
            for w in warnings:
                self.email_page.append_line(f"[{ts}] Uyarı: {w}")
            if not outcomes:
                self.email_page.append_line(f"[{ts}] Yeni/taranmamış e-posta bulunamadı.")
                self.show_toast("Yeni e-posta bulunamadı.", level="info")
                return
            flagged = 0
            for mail, out in outcomes:
                res = out.result
                status = res.get("durum", "GUVENLI")
                score = res.get("risk_skoru", 0)
                folder = mail.get("folder", cfg.folder)
                if res.get("beyaz_liste"):
                    self.email_page.append_line(
                        f"[{ts}] [BEYAZ LİSTE] [{folder}] {status} ({score}/100) · {mail.get('sender','')} · {mail.get('subject','')}"
                    )
                else:
                    if status in {"TEHLIKELI", "SUPHELI"}:
                        flagged += 1
                    self.email_page.append_line(
                        f"[{ts}] [{folder}] {status} ({score}/100) · {mail.get('sender','')} · {mail.get('subject','')}"
                    )
            self._reload_all_views()
            self.show_toast(
                f"{len(outcomes)} e-posta tarandı · {flagged} şüpheli/tehlikeli tespit.",
                level="warning" if flagged else "success",
            )

        def failed(err: str) -> None:
            self.busy_registry.set_busy("imap_scan", False)
            self._show_error(redact_credentials(err, cfg.password))

        self.async_runner.run(worker_task, done, failed)

    # ------------------------------------------------------------------
    # Alerts & Allowlist Management
    # ------------------------------------------------------------------
    def acknowledge_incident(self, incident_id: str) -> None:
        if not incident_id:
            show_info_dialog(self, "Uyarı seçin", "Önce listeden bir olay seçin.")
            return
        try:
            self.incident_manager.transition_status(incident_id, IncidentStatus.INVESTIGATING, actor="desktop_user")
            self._reload_all_views()
            self.show_toast(f"Olay {incident_id} 'İnceleniyor' durumuna alındı.", level="info")
        except (KeyError, ValueError) as exc:
            self.show_toast(str(exc), level="warning")

    def resolve_incident(self, incident_id: str) -> None:
        if not incident_id:
            show_info_dialog(self, "Uyarı seçin", "Önce listeden bir olay seçin.")
            return
        try:
            self.incident_manager.transition_status(incident_id, IncidentStatus.RESOLVED, actor="desktop_user")
            self._reload_all_views()
            self.show_toast(f"Olay {incident_id} çözüldü olarak kapatıldı.", level="success")
        except (KeyError, ValueError) as exc:
            self.show_toast(str(exc), level="warning")

    def acknowledge_all_incidents(self) -> None:
        moved = self.incident_manager.acknowledge_all_new(actor="desktop_user")
        if moved > 0:
            self._reload_all_views()
            self.show_toast(f"{moved} yeni olay inceleniyor durumuna alındı.", level="info")

    def mark_incident_safe_and_allowlist(self, incident_id: str) -> None:
        if not incident_id:
            show_info_dialog(self, "Uyarı seçin", "Önce listeden bir olay seçin.")
            return
        inc = self.incident_repo.get(incident_id)
        if inc is None:
            return
        suggested = extract_sender_address(inc.summary, inc.source)
        dlg = MarkSafeAllowlistDialog(source_label=f"{inc.id} ({inc.source})", suggested_sender=suggested, parent=self)
        if dlg.exec() != dlg.DialogCode.Accepted:
            return
        try:
            if dlg.should_mark_safe:
                if inc.status == IncidentStatus.RESOLVED:
                    self.incident_manager.transition_status(inc.id, IncidentStatus.INVESTIGATING, actor="desktop_user")
                _, added = self.incident_manager.mark_false_positive(
                    inc.id,
                    allowlist_entry=dlg.allowlist_entry or None,
                    email_repo=self.email_repo,
                    actor="desktop_user",
                )
                # PAKET 8A: Record clamped FP feedback on active DB's calibrator (Demo Mode stays isolated)
                active_cal = getattr(self.analysis_service, "fp_calibrator", None) or FalsePositiveCalibrator(self.settings_repo)
                cached_rec = next((r for r in self._alert_records_cache if r.get("id") == inc.id), None)
                breakdown = ((cached_rec or {}).get("result") or {}).get("risk_breakdown") or []
                factor_codes = [
                    str(b.get("code") or "")
                    for b in breakdown
                    if isinstance(b, dict) and int(b.get("points", 0) or 0) > 0
                ]
                if factor_codes:
                    active_cal.record_false_positive(factor_codes, actor="desktop_user", incident_id=inc.id)
                msg = f"Olay yanlış alarm işaretlendi ve '{added}' beyaz listeye eklendi." if added else "Olay yanlış alarm olarak kapatıldı."
            elif dlg.allowlist_entry:
                _, added = self.email_repo.add_allowlist_entry(dlg.allowlist_entry)
                msg = f"'{added}' beyaz listeye eklendi."
            else:
                return
            self._reload_all_views()
            self.show_toast(msg, level="success")
        except ValueError as exc:
            show_warning_dialog(self, "Geçersiz kayıt", str(exc))

    def open_allowlist_manager(self) -> None:
        dlg = AllowlistManagerDialog(
            list_fn=self.email_repo.list_allowlist,
            add_fn=self.email_repo.add_allowlist_entry,
            remove_fn=lambda eid: (self.email_repo.remove_allowlist_entry(eid), self._reload_all_views()),
            tokens=self.theme_manager.tokens,
            parent=self,
        )
        dlg.exec()
        self._reload_all_views()

    def _load_incident_evidence_and_audit(self, incident_id: str) -> None:
        """On-demand read-only hydration of IOC/CVE evidence, audit trail, tags, and tasks for the selected incident."""
        clean_id = (incident_id or "").strip()
        if not clean_id:
            self.alerts_page.clear_incident_evidence()
            return
        ioc_links = self.incident_repo.list_indicator_links_detailed(clean_id)
        cve_links = self.incident_repo.list_cve_links_detailed(clean_id)
        audit_logs = self.analysis_repo.list_audit_logs_for_target("incident", clean_id, limit=50)
        tags = self.incident_repo.list_tags(clean_id, limit=50)
        tasks = self.incident_repo.list_tasks(clean_id, limit=50)
        notes = self.incident_repo.list_incident_notes(clean_id, limit=200)
        case_audit_log = self.incident_repo.list_case_audit_log(clean_id, limit=100)
        playbook_progress = self.incident_repo.get_playbook_progress(clean_id)
        self.alerts_page.set_incident_evidence(
            clean_id,
            ioc_links=ioc_links,
            cve_links=cve_links,
            audit_logs=audit_logs,
            tags=tags,
            tasks=tasks,
            notes=notes,
            case_audit_log=case_audit_log,
            playbook_progress=playbook_progress,
        )
        correlator = TimelineCorrelator(
            incident_repo=self.incident_repo,
            analysis_repo=self.analysis_repo,
            ioc_repo=self.ioc_repo,
            cve_repo=self.cve_repo,
            inventory_repo=self.inventory_repo,
        )
        timeline = correlator.correlate_incident(clean_id)
        if timeline.entries:
            self.alerts_page.set_correlated_timeline(timeline)

    def toggle_incident_playbook_step(
        self, incident_id: str, technique_id: str, step_id: str, completed: bool
    ) -> None:
        """Persist a single SOC Playbook checklist toggle to the active (live or demo) SQLite repo."""
        try:
            self.incident_repo.set_playbook_step(incident_id, technique_id, step_id, completed)
        except ValueError as exc:
            self.show_toast(str(exc), level="warning")

    def review_incident_evidence(self, kind: str, link_id: int, approve: bool) -> None:
        """Execute explicit analyst approval/rejection strictly through IncidentManager atomic review methods."""
        clean_kind = (kind or "").strip().lower()
        if clean_kind not in {"ioc", "cve"}:
            return
        try:
            if clean_kind == "ioc":
                updated = self.incident_manager.review_indicator_link(
                    int(link_id),
                    approve=bool(approve),
                    actor="desktop_user",
                )
                label = "IOC kanıtı"
            else:
                updated = self.incident_manager.review_cve_link(
                    int(link_id),
                    approve=bool(approve),
                    actor="desktop_user",
                )
                label = "CVE kanıtı"
            self._load_incident_evidence_and_audit(updated.incident_id)
            action_tr = "onaylandı" if approve else "reddedildi"
            self.show_toast(f"{label} {action_tr}.", level="success" if approve else "info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def open_confirm_system_impact_dialog(self, incident_id: str, suggested_cve_id: str = "") -> None:
        """Open explicit analyst confirmation dialog for manual CVE system impact verification."""
        clean_id = (incident_id or "").strip()
        if not clean_id:
            return
        cached_cves = [c.cve_id for c in self.cve_repo.search_cached_filtered(limit=100)]
        dlg = ConfirmSystemImpactDialog(
            incident_id=clean_id,
            cve_choices=cached_cves,
            suggested_cve_id=suggested_cve_id,
            parent=self,
        )
        if dlg.exec() != dlg.DialogCode.Accepted:
            return
        self.confirm_incident_cve_impact(
            incident_id=clean_id,
            cve_id=dlg.selected_cve_id,
            evidence_summary=dlg.evidence_summary_text,
            evidence_source_category=dlg.selected_source_category,
            evidence_source_detail=dlg.source_detail_text,
            relation_type=dlg.selected_relation_type,
            analyst_confirmed=dlg.analyst_confirmed,
        )

    def confirm_incident_cve_impact(
        self,
        *,
        incident_id: str,
        cve_id: str,
        evidence_summary: str,
        evidence_source_category: str,
        evidence_source_detail: str = "",
        relation_type: str = "AFFECTED_SYSTEM",
        analyst_confirmed: bool = False,
    ) -> None:
        """Delegate manual CVE system impact confirmation strictly to IncidentManager."""
        try:
            link = self.incident_manager.record_confirmed_system_impact(
                incident_id=incident_id,
                cve_id=cve_id,
                evidence_summary=evidence_summary,
                evidence_source_category=evidence_source_category,
                evidence_source_detail=evidence_source_detail,
                relation_type=relation_type,
                actor="desktop_user",
                analyst_confirmed=analyst_confirmed,
            )
            self._load_incident_evidence_and_audit(link.incident_id)
            self.show_toast(f"{link.cve_id} için sistem etkisi doğrulandı.", level="success")
        except (KeyError, PermissionError, ValueError, RuntimeError, sqlite3.IntegrityError) as exc:
            self.show_toast(str(exc), level="warning")

    def update_incident_case(
        self,
        incident_id: str,
        case_status: str,
        case_priority: str,
        case_tags_csv: str,
    ) -> None:
        """Update case status, priority, and tags atomically via IncidentManager."""
        try:
            updated = self.incident_manager.update_case_metadata(
                incident_id,
                case_status=case_status,
                case_priority=case_priority,
                case_tags=case_tags_csv,
                actor="desktop_user",
            )
            if hasattr(self, "soc_assistant"):
                self.soc_assistant.clear_cache()
            if hasattr(self, "rag_index") and updated is not None:
                try:
                    tags_str = ", ".join(updated.case_tags) if updated.case_tags else ""
                    body = (
                        f"Olay ID: {updated.id} | Kaynak: {updated.source} | "
                        f"Risk: {updated.risk_level.value} ({updated.risk_score}/100) | "
                        f"Vaka Durumu: {updated.case_status} · Öncelik: {updated.case_priority} | "
                        f"Özet: {updated.summary}"
                        + (f" | Etiketler: {tags_str}" if tags_str else "")
                    )
                    self.rag_index.upsert_document(
                        source_type="incident",
                        source_id=updated.id,
                        title=f"{updated.id} · {updated.source} ({updated.risk_level.value})",
                        body=body,
                        snippet=f"[{updated.case_status}/{updated.case_priority}] {updated.summary}",
                        updated_at=updated.case_updated_at or updated.updated_at,
                    )
                except Exception as exc:
                    self.logger.debug("RAG incident upsert failed: %s", sanitize_exception_for_log(exc))
            self._reload_all_views()
            self._load_incident_evidence_and_audit(incident_id)
            self.show_toast(self.i18n_controller.tr("case.toast_updated"), level="success")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def add_incident_note(self, incident_id: str, note: str) -> None:
        try:
            self.incident_manager.add_note(incident_id, note, actor="desktop_user")
            if hasattr(self, "soc_assistant"):
                self.soc_assistant.clear_cache()
            if hasattr(self, "rag_index"):
                try:
                    latest_notes = self.incident_manager.list_case_notes(incident_id, limit=1)
                    if latest_notes:
                        n = latest_notes[0]
                        self.rag_index.upsert_document(
                            source_type="analyst_note",
                            source_id=f"{n['incident_id']}#NOTE-{n['id']}",
                            title=f"Analist Notu ({n['incident_id']} · {n['author']})",
                            body=f"Olay {n['incident_id']} analist notu ({n['author']}): {n['body']}",
                            snippet=f"{n['author']}: {n['body']}",
                            updated_at=str(n.get("updated_at") or n.get("created_at") or ""),
                        )
                except Exception as exc:
                    self.logger.debug("RAG note upsert failed: %s", sanitize_exception_for_log(exc))
            self._reload_all_views()
            self._load_incident_evidence_and_audit(incident_id)
            self.show_toast(self.i18n_controller.tr("case.toast_note_added"), level="success")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def delete_incident_note(self, incident_id: str, note_id: int) -> None:
        try:
            removed = self.incident_manager.delete_case_note(note_id, actor="desktop_user")
            if removed:
                if hasattr(self, "soc_assistant"):
                    self.soc_assistant.clear_cache()
                if hasattr(self, "rag_index"):
                    try:
                        self.rag_index.delete_document("analyst_note", f"{incident_id}#NOTE-{int(note_id)}")
                    except Exception as exc:
                        self.logger.debug("RAG note delete failed: %s", sanitize_exception_for_log(exc))
                self._reload_all_views()
                self._load_incident_evidence_and_audit(incident_id)
                self.show_toast(self.i18n_controller.tr("case.toast_note_deleted"), level="info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def add_incident_tag(self, incident_id: str, tag: str) -> None:
        try:
            _, created = self.incident_manager.add_tag(incident_id, tag, actor="desktop_user")
            self._load_incident_evidence_and_audit(incident_id)
            self.show_toast("Etiket eklendi." if created else "Etiket zaten mevcut.", level="info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def remove_incident_tag(self, incident_id: str, tag: str) -> None:
        try:
            removed = self.incident_manager.remove_tag(incident_id, tag, actor="desktop_user")
            if removed:
                self._load_incident_evidence_and_audit(incident_id)
                self.show_toast("Etiket kaldırıldı.", level="info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def add_incident_task(self, incident_id: str, title: str) -> None:
        try:
            self.incident_manager.add_task(incident_id, title, actor="desktop_user")
            self._load_incident_evidence_and_audit(incident_id)
            self.show_toast("Triyaj görevi eklendi.", level="success")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    def toggle_incident_task(self, task_id: int, completed: bool) -> None:
        try:
            updated = self.incident_manager.toggle_task(task_id, completed, actor="desktop_user")
            self._load_incident_evidence_and_audit(updated["incident_id"])
            self.show_toast("Triyaj görevi güncellendi.", level="info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(str(exc), level="warning")

    # ------------------------------------------------------------------
    # CVE Intelligence (PHASE 5 + PHASE 11 Exact Match & Cache Transparency)
    # ------------------------------------------------------------------
    def search_cves(self, keyword: str, latest: bool, offline_only: bool, *, force_refresh: bool = False) -> None:
        if self.busy_registry.is_busy("cve_search"):
            return
        if self.demo_controller.is_demo_active:
            offline_only, force_refresh = True, False
        self.busy_registry.set_busy("cve_search", True)

        def worker_task():
            return self.cve_analyzer.search_cves(
                keyword=keyword,
                limit=20,
                latest=latest,
                force_refresh=force_refresh,
                offline_only=offline_only,
            )

        def done(query_result) -> None:
            self.busy_registry.set_busy("cve_search", False)
            self._cve_records = list(query_result.records)
            self.cve_page.set_cves(
                self._cve_records,
                warning=query_result.warning_tr,
                queried_cve_id=query_result.queried_cve_id,
                exact_match_found=query_result.exact_match_found,
                source_mode=query_result.source_mode,
            )
            self._reload_all_views()
            mode = query_result.source_mode
            if mode == "live_not_found":
                self.show_toast("NVD veritabanında eşleşen CVE kaydı bulunamadı.", level="info")
            elif mode == "api_error_empty":
                self.show_toast("NVD API erişilemedi ve önbellekte eşleşen kayıt yok.", level="warning")
            elif mode == "offline_cache":
                self.show_toast(
                    f"NVD API erişilemedi · Önbellekten {len(self._cve_records)} kayıt gösteriliyor.",
                    level="warning",
                )
            elif mode == "cache":
                self.show_toast(f"{len(self._cve_records)} CVE kaydı yerel önbellekten yüklendi.", level="info")
            else:
                self.show_toast(f"{len(self._cve_records)} CVE kaydı NVD/CISA üzerinden yüklendi.", level="info")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("cve_search", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    def summarize_selected_cve(self, row: int) -> None:
        if row < 0 or row >= len(self._cve_records):
            show_info_dialog(self, "CVE seçin", "Önce listeden bir CVE kaydı seçin.")
            return
        if self.busy_registry.is_busy("cve_summary"):
            return
        cve = self._cve_records[row]
        expected_id = self.cve_page.queried_cve_id
        if expected_id and str(cve.get("id", "")).upper() != expected_id:
            show_warning_dialog(
                self,
                "Tam eşleşme doğrulanamadı",
                f"Seçili kayıt ({cve.get('id', '')}) aranan CVE kimliğiyle ({expected_id}) eşleşmediği için özet üretilmedi.",
            )
            return
        self.busy_registry.set_busy("cve_summary", True)

        def done(summary: dict[str, Any]) -> None:
            self.busy_registry.set_busy("cve_summary", False)
            self.cve_page.show_summary_for_row(row, summary)
            self.show_toast(f"{cve.get('id','')} için Türkçe risk özeti hazır.", level="success")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("cve_summary", False)
            self._show_error(err)

        self.async_runner.run(
            lambda: self.cve_analyzer.summarize_cve(cve, expected_cve_id=expected_id),
            done,
            failed,
        )

    # ------------------------------------------------------------------
    # PAKET 2A: Offline Threat Feeds & Threat Source Management
    # ------------------------------------------------------------------
    def validate_offline_feed(self, file_path: str) -> None:
        if self.busy_registry.is_busy("feed_import"):
            return
        self.busy_registry.set_busy("feed_import", True)

        def worker_task():
            return self.offline_feed_importer.validate_file(file_path).to_summary_dict()

        def done(summary: dict[str, Any]) -> None:
            self.busy_registry.set_busy("feed_import", False)
            self.cve_page.set_feed_validation_result(summary, file_path=file_path)

        def failed(err: str) -> None:
            self.busy_registry.set_busy("feed_import", False)
            self.cve_page.set_feed_validation_result(None, error=_format_user_error(err))

        self.async_runner.run(worker_task, done, failed)

    def import_offline_feed(self, file_path: str) -> None:
        if self.busy_registry.is_busy("feed_import"):
            return
        self.busy_registry.set_busy("feed_import", True)

        def worker_task():
            return self.offline_feed_importer.import_file(file_path, actor="desktop_user")

        def done(outcome) -> None:
            self.busy_registry.set_busy("feed_import", False)
            self._reload_all_views()
            feed_id = int(outcome.feed_import["id"])
            self.load_feed_import_entries(feed_id)
            self.cve_page.set_feed_validation_result(
                outcome.validation.to_summary_dict(),
                file_path="",
            )
            self.show_toast(
                f"Feed içe aktarıldı: {outcome.inserted_count} IOC eklendi ({outcome.validation.skipped_count} atlandı).",
                level="success",
            )

        def failed(err: str) -> None:
            self.busy_registry.set_busy("feed_import", False)
            self.show_toast(_format_user_error(err), level="warning")

        self.async_runner.run(worker_task, done, failed)

    def load_feed_import_entries(self, feed_import_id: int) -> None:
        entries = self.threat_intel_repo.list_feed_entries(int(feed_import_id), limit=500)
        self.cve_page.set_feed_entries(int(feed_import_id), entries)

    def _list_threat_sources_with_key_status(self) -> list[dict[str, Any]]:
        sources = self.threat_intel_repo.list_sources()
        enriched: list[dict[str, Any]] = []
        for src in sources:
            item = dict(src)
            if bool(item.get("requires_api_key", False)):
                try:
                    item["api_key_status"] = self.threat_credential_store.masked_key_hint(str(item["source_key"]))
                except ValueError:
                    item["api_key_status"] = "Ayarlanmamış"
            else:
                item["api_key_status"] = "Gerekmez"
            enriched.append(item)
        return enriched

    def toggle_threat_source(self, source_key: str, enabled: bool) -> None:
        try:
            with self.db.transaction():
                updated = self.threat_intel_repo.set_source_enabled(source_key, enabled)
                if updated is None:
                    raise KeyError(f"İstihbarat kaynağı bulunamadı: {source_key}")
                self.analysis_repo.log_audit(
                    action="threat_source_toggled",
                    actor="desktop_user",
                    target_type="threat_source",
                    target_id=source_key,
                    details={"enabled": bool(updated["enabled"])},
                )
            self.cve_page.set_threat_sources(self._list_threat_sources_with_key_status())
            state_tr = "etkinleştirildi" if updated["enabled"] else "devre dışı bırakıldı"
            self.show_toast(f"{updated['display_name']} kaynağı {state_tr}.", level="info")
        except (KeyError, ValueError, RuntimeError) as exc:
            self.show_toast(_format_user_error(str(exc)), level="warning")

    # ------------------------------------------------------------------
    # PAKET 2B: External Reputation API Keys & Consented IOC Enrichment
    # ------------------------------------------------------------------
    def open_threat_source_api_key_dialog(self, source_key: str) -> None:
        if self._demo_network_blocked():
            return
        src = self.threat_intel_repo.get_source(source_key)
        if src is None or not bool(src.get("requires_api_key", False)):
            return
        has_key = self.threat_credential_store.has_api_key(source_key)
        masked = self.threat_credential_store.masked_key_hint(source_key)
        dlg = ThreatSourceApiKeyDialog(
            source_key=source_key,
            display_name=str(src["display_name"]),
            masked_hint=masked,
            has_key=has_key,
            parent=self,
        )
        if dlg.exec() != dlg.DialogCode.Accepted:
            return
        try:
            if dlg.chosen_action == "save":
                self.threat_credential_store.set_api_key(source_key, dlg.api_key_text, actor="desktop_user")
                self.show_toast(f"{src['display_name']} API anahtarı güvenli biçimde kaydedildi.", level="success")
            elif dlg.chosen_action == "delete":
                self.threat_credential_store.delete_api_key(source_key, actor="desktop_user")
                self.show_toast(f"{src['display_name']} API anahtarı silindi.", level="info")
            self.cve_page.set_threat_sources(self._list_threat_sources_with_key_status())
        except (ValueError, RuntimeError) as exc:
            self.show_toast(_format_user_error(str(exc)), level="warning")

    def load_indicator_intel(
        self,
        indicator_id: int,
        *,
        request_generation: int | None = None,
    ) -> None:
        """Read-only hydration of local offline feed findings & external cache for the selected IOC."""
        summary = self.ioc_enrichment_service.get_indicator_intel_summary(int(indicator_id))
        if summary is None:
            return
        self.alerts_page.set_ioc_intel(
            int(indicator_id),
            offline_feed_entries=list(summary.offline_feed_entries),
            external_enrichments=list(summary.external_enrichments),
            request_generation=request_generation,
        )

    def request_external_ioc_enrichment(self, indicator_id: int, source_key: str) -> None:
        """Explicit user-initiated external IOC enrichment flow gated by ExternalLookupConsentDialog + Broker."""
        if self._demo_network_blocked() or self.busy_registry.is_busy("ioc_enrichment"):
            return
        clean_src = (source_key or "").strip().lower()
        src = self.threat_intel_repo.get_source(clean_src)
        if src is None:
            self.show_toast(f"İstihbarat kaynağı bulunamadı: {clean_src}", level="warning")
            return
        if not bool(src.get("enabled", False)):
            self.show_toast(
                f"{src['display_name']} kaynağı devre dışı. Önce İstihbarat Kaynakları sekmesinden etkinleştirin.",
                level="warning",
            )
            return

        ind = self.ioc_repo.get_by_id(int(indicator_id))
        if ind is None:
            return
        if ind.ioc_type not in PROVIDER_SUPPORTED_IOC_TYPES.get(clean_src, frozenset()):
            self.show_toast(
                f"{src['display_name']} sağlayıcısı '{ind.ioc_type.value}' IOC türünü desteklemiyor.",
                level="warning",
            )
            return

        if not self.threat_credential_store.has_api_key(clean_src):
            self.show_toast(
                f"{src['display_name']} için API anahtarı tanımlanmamış. İstihbarat Kaynakları sekmesinden ekleyin.",
                level="warning",
            )
            return

        _cached, is_fresh = self.ioc_enrichment_service.get_cached_enrichment(int(ind.id), clean_src)
        target_host = PROVIDER_HOSTS.get(clean_src, "")
        dlg = ExternalLookupConsentDialog(
            ioc_type=ind.ioc_type.value,
            value_norm=ind.value_norm,
            provider_name=str(src["display_name"]),
            target_host=target_host,
            has_fresh_cache=is_fresh,
            parent=self,
        )
        if dlg.exec() != dlg.DialogCode.Accepted or not dlg.user_consented:
            return

        req_generation = self.alerts_page.current_intel_generation
        cve_detail_generation = self.cve_page.current_ioc_search_detail_generation
        consent_grant = self.consent_broker.issue_consent(
            indicator_id=int(ind.id),
            ioc_type=ind.ioc_type,
            value_norm=ind.value_norm,
            source_key=clean_src,
        )
        self.run_external_ioc_enrichment(
            indicator_id=int(ind.id),
            source_key=clean_src,
            consent_grant=consent_grant,
            force_refresh=is_fresh,
            request_generation=req_generation,
            cve_detail_generation=cve_detail_generation,
        )

    def run_external_ioc_enrichment(
        self,
        *,
        indicator_id: int,
        source_key: str,
        consent_grant,
        force_refresh: bool = False,
        request_generation: int | None = None,
        cve_detail_generation: int | None = None,
    ) -> None:
        if self.busy_registry.is_busy("ioc_enrichment"):
            return
        self.busy_registry.set_busy("ioc_enrichment", True)

        def worker_task():
            return self.ioc_enrichment_service.enrich_indicator_external(
                indicator_id=int(indicator_id),
                source_key=source_key,
                consent_grant=consent_grant,
                force_refresh=force_refresh,
                actor="desktop_user",
            )

        def done(outcome) -> None:
            self.busy_registry.set_busy("ioc_enrichment", False)
            self.load_indicator_intel(int(indicator_id), request_generation=request_generation)
            if self.cve_page.selected_ioc_indicator_id == int(indicator_id):
                self.load_ioc_search_detail(int(indicator_id), request_generation=cve_detail_generation)
            self.cve_page.set_threat_sources(self._list_threat_sources_with_key_status())
            prefix = "Önbellekten yüklendi" if outcome.from_cache else "Harici sorgu tamamlandı"
            verdict_tr = threat_verdict_label_tr(str(outcome.enrichment.get("verdict") or ""))
            self.show_toast(
                f"{prefix}: {outcome.enrichment.get('display_name', source_key)} — {verdict_tr}",
                level="success",
            )

        def failed(err: str) -> None:
            self.busy_registry.set_busy("ioc_enrichment", False)
            self.cve_page.set_threat_sources(self._list_threat_sources_with_key_status())
            self.show_toast(_format_user_error(err), level="warning")

        self.async_runner.run(worker_task, done, failed)

    # ------------------------------------------------------------------
    # PAKET 2C-2: IOC Intelligence Search Tab Handlers
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_ioc_type_filter(ioc_type: str) -> IocType | None:
        clean = (ioc_type or "").strip().lower()
        if not clean:
            return None
        try:
            return IocType(clean)
        except ValueError:
            return None

    @staticmethod
    def _incident_to_linked_row(inc) -> dict[str, Any]:
        return {
            "id": inc.id,
            "risk_level": inc.risk_level.value,
            "status_code": inc.status.value,
            "source": inc.source,
            "summary": inc.summary,
            "created_at": inc.created_at,
        }

    def _list_linked_incidents_for_indicator(self, indicator_id: int) -> list[dict[str, Any]]:
        """Read-only union of incidents linked to an indicator via observations or evidence links (no N+1)."""
        by_id: dict[str, dict[str, Any]] = {}
        for inc in self.incident_repo.find_by_indicator_ids([int(indicator_id)], limit=50):
            by_id[inc.id] = self._incident_to_linked_row(inc)
        link_rows = self.incident_repo.list_incidents_for_indicator(int(indicator_id), limit=50)
        missing_ids = [lnk.incident_id for lnk in link_rows if lnk.incident_id not in by_id]
        if missing_ids:
            for inc in self.incident_repo.get_many_by_ids(missing_ids, limit=50):
                by_id[inc.id] = self._incident_to_linked_row(inc)
        return sorted(by_id.values(), key=lambda r: (r["created_at"], r["id"]), reverse=True)

    def search_ioc_intelligence(
        self,
        query: str,
        ioc_type: str = "",
        request_generation: int | None = None,
    ) -> None:
        """Async read-only search over local SQLite indicators with stale-response generation guard."""
        gen = (
            int(request_generation)
            if request_generation is not None
            else self.cve_page.current_ioc_search_list_generation
        )
        parsed_type = self._parse_ioc_type_filter(ioc_type)
        self._ioc_search_inflight_count += 1
        self.busy_registry.set_busy("ioc_search", True)

        def worker_task() -> list[dict[str, Any]]:
            records = self.ioc_repo.search_indicators(
                query=query,
                ioc_type=parsed_type,
                limit=100,
            )
            return [
                {
                    "id": int(r.id or 0),
                    "ioc_type": r.ioc_type.value,
                    "value_norm": r.value_norm,
                    "seen_count": int(r.seen_count),
                    "max_risk_level": r.max_risk_level.value,
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                }
                for r in records
            ]

        def _finish_inflight() -> None:
            self._ioc_search_inflight_count = max(0, self._ioc_search_inflight_count - 1)
            if self._ioc_search_inflight_count == 0:
                self.busy_registry.set_busy("ioc_search", False)

        def done(results: list[dict[str, Any]]) -> None:
            _finish_inflight()
            self.cve_page.set_ioc_search_results(
                results,
                request_generation=gen,
                query=query,
            )

        def failed(err: str) -> None:
            _finish_inflight()
            safe_err = _format_user_error(err)
            self.cve_page.set_ioc_search_error(safe_err, request_generation=gen)
            self.show_toast(safe_err, level="warning")

        self.async_runner.run(worker_task, done, failed)

    def load_ioc_search_detail(
        self,
        indicator_id: int,
        request_generation: int | None = None,
    ) -> None:
        """Async read-only hydration of offline feeds, external cache, and linked incidents for Tab 3."""
        ind_id = int(indicator_id)
        gen = (
            int(request_generation)
            if request_generation is not None
            else self.cve_page.current_ioc_search_detail_generation
        )
        self._ioc_detail_inflight_count += 1
        self.busy_registry.set_busy("ioc_detail", True)

        def worker_task() -> dict[str, Any] | None:
            summary = self.ioc_enrichment_service.get_indicator_intel_summary(ind_id)
            if summary is None:
                return None
            linked_incidents = self._list_linked_incidents_for_indicator(ind_id)
            return {
                "offline_feed_entries": list(summary.offline_feed_entries),
                "external_enrichments": list(summary.external_enrichments),
                "linked_incidents": linked_incidents,
            }

        def _finish_inflight() -> None:
            self._ioc_detail_inflight_count = max(0, self._ioc_detail_inflight_count - 1)
            if self._ioc_detail_inflight_count == 0:
                self.busy_registry.set_busy("ioc_detail", False)

        def done(payload: dict[str, Any] | None) -> None:
            _finish_inflight()
            if not isinstance(payload, dict):
                return
            self.cve_page.set_ioc_search_detail(
                ind_id,
                offline_feed_entries=payload["offline_feed_entries"],
                external_enrichments=payload["external_enrichments"],
                linked_incidents=payload["linked_incidents"],
                request_generation=gen,
            )

        def failed(err: str) -> None:
            _finish_inflight()
            safe_err = sanitize_ui_text(_format_user_error(err), max_len=140)
            self.cve_page.set_ioc_detail_error(ind_id, safe_err, request_generation=gen)
            self.show_toast(safe_err, level="warning")

        if self.async_runner.run(worker_task, done, failed) is None:
            _finish_inflight()

    def navigate_to_incident(self, incident_id: str) -> bool:
        """Navigate to AlertsPage and select the incident matching the real DB incident_id."""
        target = (incident_id or "").strip()
        if not target:
            return False
        self.navigate_to("alerts")
        if self.alerts_page.select_incident_by_id(target):
            return True
        self._reload_all_views()
        if self.alerts_page.select_incident_by_id(target):
            return True
        self.show_toast(f"Olay bulunamadı: {target}", level="warning")
        return False

    # ------------------------------------------------------------------
    # SOC Logs Export & Clear
    # ------------------------------------------------------------------
    def export_logs(self, kind: str) -> None:
        if not self._analysis_logs_cache:
            show_info_dialog(self, "Günlük boş", "Dışa aktarılacak analiz kaydı yok.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Günlüğü kaydet", f"kalkan-soc-log.{kind}", f"{kind.upper()} (*.{kind})")
        if not path:
            return
        if kind == "json":
            Path(path).write_text(self.reporting_service.export_soc_report_json(), encoding="utf-8")
        else:
            Path(path).write_text(self.reporting_service.export_analyses_csv(), encoding="utf-8-sig")
        self.show_toast(f"SOC günlüğü güvenli biçimde dışa aktarıldı ({Path(path).name}).", level="success")

    def clear_logs(self) -> None:
        confirmed = ask_yes_no_dialog(
            self,
            "Yerel günlüğü sil",
            "Bu cihazda saklanan analiz, olay ve IOC kayıtları kalıcı olarak silinecek (beyaz liste ve ayarlar korunur). Devam edilsin mi?",
        )
        if not confirmed:
            return
        self.analysis_repo.delete_all_operational_data()
        if hasattr(self, "soc_assistant"):
            self.soc_assistant.clear_cache()
        if hasattr(self, "rag_index"):
            try:
                stats = self.rag_index.rebuild_index().to_dict()
                self.assistant_page.set_rag_stats(stats)
            except Exception as exc:
                self.logger.debug("RAG rebuild after clear failed: %s", sanitize_exception_for_log(exc))
        self._reload_all_views()
        self.show_toast("Yerel operasyonel kayıtlar temizlendi (beyaz liste korundu).", level="info")

    # ------------------------------------------------------------------
    # PHASE 6 + PAKET 4E SOC AI Assistant & Local FTS5 RAG
    # ------------------------------------------------------------------
    def rebuild_rag_index(self) -> None:
        if self.busy_registry.is_busy("assistant"):
            return
        self.busy_registry.set_busy("assistant", True)

        def worker_task():
            return self.rag_index.rebuild_index().to_dict()

        def done(stats: dict[str, Any]) -> None:
            self.busy_registry.set_busy("assistant", False)
            self.soc_assistant.clear_cache()
            self.assistant_page.set_rag_stats(stats)
            self.show_toast(
                self.i18n_controller.tr("rag.toast_rebuilt", count=int(stats.get("total_documents", 0))),
                level="success",
            )

        def failed(err: str) -> None:
            self.busy_registry.set_busy("assistant", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    def _on_rag_source_clicked(self, source_type: str, source_id: str) -> None:
        st = (source_type or "").strip().lower()
        sid = (source_id or "").strip()
        if not sid:
            return
        if st == "incident":
            self.navigate_to_incident(sid)
        elif st == "analyst_note":
            inc_id = sid.split("#", 1)[0] if "#" in sid else sid
            self.navigate_to_incident(inc_id)
        elif st == "cve_kev":
            self.navigate_to("cve")
        else:
            self.show_toast(f"{st}: {sid}", level="info")

    def ask_soc_assistant(self, question: str) -> None:
        if self.busy_registry.is_busy("assistant"):
            return
        self.busy_registry.set_busy("assistant", True)
        self.assistant_page.start_streaming()
        use_rag = self.assistant_page.is_rag_enabled()

        def worker_task():
            return self.soc_assistant.ask(
                question,
                allow_offline_summary=True,
                on_token=self._assistant_stream_token.emit,
                use_rag=use_rag,
                lang=self.i18n_controller.language,
            )

        def done(answer) -> None:
            self.busy_registry.set_busy("assistant", False)
            self.assistant_page.show_answer(answer.to_dict())
            if use_rag and hasattr(self, "rag_index"):
                try:
                    self.assistant_page.set_rag_stats(self.rag_index.get_stats().to_dict())
                except Exception as exc:
                    self.logger.debug("RAG stats refresh after ask failed: %s", sanitize_exception_for_log(exc))
            fb = getattr(answer, "fallback_reason_type", "")
            raw_backend = str(getattr(self.llm_client, "backend", "")).lower() if hasattr(self, "llm_client") else ""
            if raw_backend == LLM_BACKEND_OLLAMA:
                backend_lbl = "Ollama"
            elif raw_backend == LLM_BACKEND_LLAMA_SERVER:
                backend_lbl = "llama-server"
            else:
                backend_lbl = "LM Studio"
            self.assistant_page.set_backend_label(backend_lbl)
            if answer.llm_offline or fb == "connection_error":
                self.show_toast(
                    self.i18n_controller.tr("assistant.toast_offline", backend=backend_lbl),
                    level="warning",
                )
            elif fb == "schema_error":
                self.show_toast(self.i18n_controller.tr("assistant.toast_schema_error"), level="warning")
            elif fb == "unverified_references":
                self.show_toast(self.i18n_controller.tr("assistant.toast_unverified_refs"), level="warning")
            elif fb == "narrative_guard":
                self.show_toast(self.i18n_controller.tr("assistant.toast_narrative_guard"), level="warning")
            elif answer.from_cache:
                self.show_toast(self.i18n_controller.tr("assistant.toast_cached"), level="info")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("assistant", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    # ------------------------------------------------------------------
    # PHASE 7 Read-Only Endpoint Security & Inventory (Async QThread)
    # ------------------------------------------------------------------
    def run_endpoint_scan(self, persist_inventory: bool = True) -> None:
        if self.busy_registry.is_busy("endpoint_scan"):
            return
        self.busy_registry.set_busy(
            "endpoint_scan",
            True,
            "Salt okunur Windows envanteri ve çevrimdışı CVE eşleştirmesi arka planda çalışıyor…",
        )

        def worker_task():
            return self.endpoint_analyzer.assess(persist_inventory=persist_inventory)

        def done(report) -> None:
            self.busy_registry.set_busy("endpoint_scan", False)
            self.endpoint_page.show_report(report)
            self.show_toast("Salt okunur sistem envanteri ve güvenlik taraması tamamlandı.", level="success")

        def failed(err: str) -> None:
            self.busy_registry.set_busy("endpoint_scan", False)
            self._show_error(err)

        self.async_runner.run(worker_task, done, failed)

    def _show_error(self, message: str) -> None:
        secret = self.email_page.imap_password.text() if hasattr(self, "email_page") else ""
        safe_message = _format_user_error(str(message), secret)
        self.show_toast(safe_message[:140], level="error", duration_ms=5500)
        show_warning_dialog(self, "İşlem başarısız", safe_message)


def _show_startup_message(icon: QMessageBox.Icon, title: str, text: str) -> None:
    box = QMessageBox(icon, title, text)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setStandardButtons(QMessageBox.StandardButton.Ok)
    ok_btn = box.button(QMessageBox.StandardButton.Ok)
    if ok_btn is not None:
        ok_btn.setText("Tamam")
    box.exec()


def main(*, single_instance: SingleInstanceGuard | None = None) -> None:
    _configure_windows_app_id()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("Kalkan AI")
    app.setApplicationVersion(APP_VERSION)
    app_icon = _load_app_icon()
    if not app_icon.isNull():
        app.setWindowIcon(app_icon)

    cfg = AppConfig()
    guard = (
        single_instance
        if single_instance is not None
        else SingleInstanceGuard(data_dir=cfg.data_dir)
    )
    owns_guard = single_instance is None
    if owns_guard and not guard.acquire():
        if not bring_existing_window_to_front(DEFAULT_WINDOW_TITLE):
            _show_startup_message(
                QMessageBox.Icon.Information,
                "Kalkan AI Zaten Çalışıyor",
                "Kalkan AI uygulaması zaten çalışıyor.\n\n"
                "Lütfen görev çubuğundaki veya sistem tepsisindeki açık Kalkan AI penceresini kullanın.",
            )
        sys.exit(0)

    try:
        try:
            window = KalkanWindow()
        except sqlite3.OperationalError as exc:
            _show_startup_message(
                QMessageBox.Icon.Critical,
                "Veritabanı Erişim Hatası",
                "Kalkan AI yerel veritabanı şu anda kilitli veya erişilemiyor.\n\n"
                "Başka bir Kalkan AI örneğinin ya da yedekleme işleminin veritabanını kullanmadığından "
                "emin olup uygulamayı yeniden başlatın.\n\n"
                f"Teknik ayrıntı: {exc}",
            )
            sys.exit(1)

        window.show()
        sys.exit(app.exec())
    finally:
        if owns_guard:
            guard.release()


__all__ = ["APP_USER_MODEL_ID", "APP_VERSION", "KalkanWindow", "_configure_windows_app_id", "_load_app_icon", "main"]
