"""Desktop UI page modules for Kalkan AI."""
from __future__ import annotations

from kalkan_ai.ui.desktop.pages.alerts_page import AlertsPage
from kalkan_ai.ui.desktop.pages.assistant_page import AssistantPage
from kalkan_ai.ui.desktop.pages.cve_page import CveIntelPage
from kalkan_ai.ui.desktop.pages.email_page import EmailScanPage
from kalkan_ai.ui.desktop.pages.endpoint_page import EndpointPage
from kalkan_ai.ui.desktop.pages.logs_page import SocLogsPage
from kalkan_ai.ui.desktop.pages.phishing_page import PhishingPage

__all__ = [
    "PhishingPage",
    "EmailScanPage",
    "AlertsPage",
    "CveIntelPage",
    "SocLogsPage",
    "AssistantPage",
    "EndpointPage",
]
