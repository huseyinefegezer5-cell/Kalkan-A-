"""Desktop UI controllers (async worker pool and centralized UI state)."""
from __future__ import annotations

from kalkan_ai.ui.desktop.controllers.analysis_tools_controller import (
    AnalysisToolsController,
    URL_UNSHORTENER_CONSENT_ID,
    URL_UNSHORTENER_SOURCE_KEY,
)
from kalkan_ai.ui.desktop.controllers.async_runner import AsyncRunner, Worker
from kalkan_ai.ui.desktop.controllers.demo_controller import DemoModeController, ServiceBundle
from kalkan_ai.ui.desktop.controllers.endpoint_soc_controller import EndpointSocController
from kalkan_ai.ui.desktop.controllers.i18n_controller import I18nController, LANGUAGE_SETTINGS_KEY
from kalkan_ai.ui.desktop.controllers.sentinel_controller import (
    DEFAULT_WATCH_DEBOUNCE_MS,
    ActiveSentinelController,
)
from kalkan_ai.ui.desktop.controllers.ui_state import (
    BusyStateRegistry,
    DEFAULT_NOTIFICATION_COOLDOWN_SECONDS,
    ModelConnectionState,
    ModelStatusController,
    TRAY_SETTINGS_KEY,
    TrayPreferencesController,
    TrayPreferencesState,
)

__all__ = [
    "AnalysisToolsController",
    "URL_UNSHORTENER_CONSENT_ID",
    "URL_UNSHORTENER_SOURCE_KEY",
    "Worker",
    "AsyncRunner",
    "DemoModeController",
    "ServiceBundle",
    "EndpointSocController",
    "I18nController",
    "LANGUAGE_SETTINGS_KEY",
    "ActiveSentinelController",
    "DEFAULT_WATCH_DEBOUNCE_MS",
    "DEFAULT_NOTIFICATION_COOLDOWN_SECONDS",
    "TRAY_SETTINGS_KEY",
    "TrayPreferencesState",
    "TrayPreferencesController",
    "ModelConnectionState",
    "ModelStatusController",
    "BusyStateRegistry",
]
