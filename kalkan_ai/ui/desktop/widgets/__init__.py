"""Shared frosted glass UI widgets for Kalkan AI desktop."""
from __future__ import annotations

from kalkan_ai.ui.desktop.widgets.data_table import BadgeDelegate, KalkanTableWidget
from kalkan_ai.ui.desktop.widgets.drop_analyzer_panel import DropAnalyzerPanel
from kalkan_ai.ui.desktop.widgets.dialogs import (
    AllowlistManagerDialog,
    MarkSafeAllowlistDialog,
    ask_yes_no_dialog,
    build_message_box,
    show_info_dialog,
    show_warning_dialog,
)
from kalkan_ai.ui.desktop.widgets.glass_surface import (
    ClickableBentoCard,
    GlassCanvasWidget,
    GlassCard,
    SafeTextView,
)
from kalkan_ai.ui.desktop.widgets.incident_graph_view import IncidentGraphView
from kalkan_ai.ui.desktop.widgets.mitre_playbook_panel import MitrePlaybookPanel
from kalkan_ai.ui.desktop.widgets.risk_card import RiskResultCard, format_cve_html_themed
from kalkan_ai.ui.desktop.widgets.settings_dialog import SettingsDialog
from kalkan_ai.ui.desktop.widgets.sidebar import DEFAULT_NAV_ITEMS, NavItemSpec, SidebarNav
from kalkan_ai.ui.desktop.widgets.toast import ToastNotificationOverlay
from kalkan_ai.ui.desktop.widgets.topbar import TopStatusBar
from kalkan_ai.ui.desktop.widgets.url_inspector_dialog import UrlInspectorDialog

__all__ = [
    "GlassCanvasWidget",
    "GlassCard",
    "ClickableBentoCard",
    "SafeTextView",
    "BadgeDelegate",
    "KalkanTableWidget",
    "ToastNotificationOverlay",
    "NavItemSpec",
    "DEFAULT_NAV_ITEMS",
    "SidebarNav",
    "TopStatusBar",
    "SettingsDialog",
    "UrlInspectorDialog",
    "DropAnalyzerPanel",
    "IncidentGraphView",
    "MitrePlaybookPanel",
    "RiskResultCard",
    "format_cve_html_themed",
    "MarkSafeAllowlistDialog",
    "AllowlistManagerDialog",
    "ask_yes_no_dialog",
    "build_message_box",
    "show_info_dialog",
    "show_warning_dialog",
]
