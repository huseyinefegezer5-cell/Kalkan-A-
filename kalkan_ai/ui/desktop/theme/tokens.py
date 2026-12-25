"""Apple macOS-inspired Light Glass (Soft Blue/Lavender) and Midnight Glass Dark design tokens."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ThemeMode(str, Enum):
    LIGHT = "light"
    DARK = "dark"


@dataclass(frozen=True)
class RiskStyle:
    bg: str
    fg: str
    border: str
    bar: str


@dataclass(frozen=True)
class ThemeTokens:
    mode: ThemeMode
    # Canvas ambient gradient
    canvas_start: str
    canvas_mid: str
    canvas_end: str
    glow_blue: str
    glow_lavender: str
    # Frosted surfaces
    sidebar_bg: str
    card_bg: str
    card_hover_bg: str
    input_bg: str
    subtle_bg: str
    pill_bg: str
    # Hairline borders
    border_hairline: str
    border_glass: str
    border_focus: str
    # Typography colors
    text_primary: str
    text_secondary: str
    text_muted: str
    # Brand & accents
    accent_primary: str
    accent_primary_hover: str
    accent_primary_pressed: str
    accent_soft_bg: str
    accent_soft_fg: str
    accent_lavender: str
    accent_lavender_soft: str
    # Semantic status dots & badges
    status_online: str
    status_offline: str
    status_checking: str
    danger_bg: str
    danger_fg: str
    danger_border: str
    success_bg: str
    success_fg: str
    success_border: str
    warning_bg: str
    warning_fg: str
    warning_border: str
    info_bg: str
    info_fg: str
    info_border: str
    # Shadow rgba tuple (r, g, b, a)
    shadow_rgba: tuple[int, int, int, int]
    # Table styling
    table_alt_bg: str
    table_hover_bg: str
    table_selected_bg: str
    table_header_bg: str
    # Scrollbar
    scroll_handle: str
    scroll_handle_hover: str


LIGHT_TOKENS = ThemeTokens(
    mode=ThemeMode.LIGHT,
    canvas_start="#EEF4FF",
    canvas_mid="#E2ECFF",
    canvas_end="#EAE4FB",
    glow_blue="rgba(96, 165, 250, 72)",
    glow_lavender="rgba(167, 139, 250, 68)",
    sidebar_bg="rgba(249, 251, 255, 224)",
    card_bg="rgba(255, 255, 255, 232)",
    card_hover_bg="rgba(255, 255, 255, 248)",
    input_bg="#FFFFFF",
    subtle_bg="#F1F5FE",
    pill_bg="rgba(255, 255, 255, 218)",
    border_hairline="rgba(148, 163, 184, 72)",
    border_glass="rgba(255, 255, 255, 235)",
    border_focus="#2563EB",
    text_primary="#0F172A",
    text_secondary="#475569",
    text_muted="#64748B",
    accent_primary="#2563EB",
    accent_primary_hover="#1D4ED8",
    accent_primary_pressed="#1E40AF",
    accent_soft_bg="#DBEAFE",
    accent_soft_fg="#1D4ED8",
    accent_lavender="#7C3AED",
    accent_lavender_soft="#EDE9FE",
    status_online="#10B981",
    status_offline="#EF4444",
    status_checking="#F59E0B",
    danger_bg="#FEF2F2",
    danger_fg="#B91C1C",
    danger_border="#FECACA",
    success_bg="#ECFDF5",
    success_fg="#047857",
    success_border="#A7F3D0",
    warning_bg="#FFFBEB",
    warning_fg="#B45309",
    warning_border="#FDE68A",
    info_bg="#EFF6FF",
    info_fg="#1D4ED8",
    info_border="#BFDBFE",
    shadow_rgba=(30, 58, 138, 22),
    table_alt_bg="#F8FAFF",
    table_hover_bg="#EFF6FF",
    table_selected_bg="#DBEAFE",
    table_header_bg="#F1F5FE",
    scroll_handle="rgba(100, 116, 139, 95)",
    scroll_handle_hover="rgba(71, 85, 105, 155)",
)

DARK_TOKENS = ThemeTokens(
    mode=ThemeMode.DARK,
    canvas_start="#0A1224",
    canvas_mid="#0E1A35",
    canvas_end="#171A38",
    glow_blue="rgba(37, 99, 235, 58)",
    glow_lavender="rgba(124, 58, 237, 52)",
    sidebar_bg="rgba(14, 25, 52, 228)",
    card_bg="rgba(21, 35, 68, 222)",
    card_hover_bg="rgba(28, 46, 86, 238)",
    input_bg="#0D1933",
    subtle_bg="#182A52",
    pill_bg="rgba(24, 41, 78, 224)",
    border_hairline="rgba(148, 179, 230, 54)",
    border_glass="rgba(148, 179, 230, 68)",
    border_focus="#60A5FA",
    text_primary="#F1F5F9",
    text_secondary="#CBD5E1",
    text_muted="#94A3B8",
    accent_primary="#3B82F6",
    accent_primary_hover="#60A5FA",
    accent_primary_pressed="#2563EB",
    accent_soft_bg="rgba(59, 130, 246, 62)",
    accent_soft_fg="#93C5FD",
    accent_lavender="#A78BFA",
    accent_lavender_soft="rgba(139, 92, 246, 56)",
    status_online="#10B981",
    status_offline="#F87171",
    status_checking="#FBBF24",
    danger_bg="rgba(239, 68, 68, 44)",
    danger_fg="#FCA5A5",
    danger_border="rgba(239, 68, 68, 128)",
    success_bg="rgba(16, 185, 129, 40)",
    success_fg="#6EE7B7",
    success_border="rgba(16, 185, 129, 120)",
    warning_bg="rgba(245, 158, 11, 44)",
    warning_fg="#FCD34D",
    warning_border="rgba(245, 158, 11, 128)",
    info_bg="rgba(59, 130, 246, 44)",
    info_fg="#93C5FD",
    info_border="rgba(59, 130, 246, 128)",
    shadow_rgba=(2, 6, 23, 110),
    table_alt_bg="#112042",
    table_hover_bg="#1B3160",
    table_selected_bg="#1E3A73",
    table_header_bg="#16284F",
    scroll_handle="rgba(148, 163, 184, 90)",
    scroll_handle_hover="rgba(203, 213, 225, 150)",
)

_LIGHT_RISK: dict[str, RiskStyle] = {
    "CRITICAL": RiskStyle(bg="#FEF2F2", fg="#B91C1C", border="#FECACA", bar="#DC2626"),
    "HIGH": RiskStyle(bg="#FFF7ED", fg="#C2410C", border="#FDBA74", bar="#EA580C"),
    "MEDIUM": RiskStyle(bg="#FFFBEB", fg="#B45309", border="#FDE68A", bar="#D97706"),
    "LOW": RiskStyle(bg="#EFF6FF", fg="#1D4ED8", border="#BFDBFE", bar="#3B82F6"),
    "SAFE": RiskStyle(bg="#ECFDF5", fg="#047857", border="#A7F3D0", bar="#10B981"),
    "BILGI": RiskStyle(bg="#F1F5FE", fg="#334155", border="#CBD5E1", bar="#64748B"),
}

_DARK_RISK: dict[str, RiskStyle] = {
    "CRITICAL": RiskStyle(bg="#3B1520", fg="#FCA5A5", border="#B91C1C", bar="#EF4444"),
    "HIGH": RiskStyle(bg="#3B2114", fg="#FDBA74", border="#C2410C", bar="#F97316"),
    "MEDIUM": RiskStyle(bg="#382A11", fg="#FCD34D", border="#B45309", bar="#F59E0B"),
    "LOW": RiskStyle(bg="#152B52", fg="#93C5FD", border="#2563EB", bar="#60A5FA"),
    "SAFE": RiskStyle(bg="#0D342A", fg="#6EE7B7", border="#059669", bar="#10B981"),
    "BILGI": RiskStyle(bg="#1A2C52", fg="#CBD5E1", border="#475569", bar="#94A3B8"),
}


def risk_style_for(level_or_status: str, tokens: ThemeTokens) -> RiskStyle:
    """Resolve theme-aware semantic colors for 5-level RiskLevel or legacy Turkish statuses."""
    up = (level_or_status or "").strip().upper()
    alias = {
        "TEHLIKELI": "CRITICAL",
        "TEHLİKELİ": "CRITICAL",
        "KRITIK": "CRITICAL",
        "KRİTİK": "CRITICAL",
        "YUKSEK": "HIGH",
        "YÜKSEK": "HIGH",
        "SUPHELI": "MEDIUM",
        "ŞÜPHELİ": "MEDIUM",
        "İNCELE": "MEDIUM",
        "INCELE": "MEDIUM",
        "DUSUK": "LOW",
        "DÜŞÜK": "LOW",
        "GUVENLI": "SAFE",
        "GÜVENLİ": "SAFE",
    }
    key = alias.get(up, up)
    table = _DARK_RISK if tokens.mode == ThemeMode.DARK else _LIGHT_RISK
    return table.get(key, table["BILGI"])


__all__ = [
    "ThemeMode",
    "RiskStyle",
    "ThemeTokens",
    "LIGHT_TOKENS",
    "DARK_TOKENS",
    "risk_style_for",
]
