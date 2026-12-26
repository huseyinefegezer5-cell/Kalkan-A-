"""Dynamic QSS stylesheet generator and Windows 11 DWM native titlebar theme integration."""
from __future__ import annotations

import ctypes
import sys

from PySide6.QtWidgets import QWidget

from kalkan_ai.core.config import resolve_asset_path
from kalkan_ai.ui.desktop.theme.tokens import ThemeMode, ThemeTokens


def apply_windows_dwm_theme(window: QWidget, mode: ThemeMode) -> bool:
    """Match native Windows 11/10 DWM titlebar to Light/Dark theme without FramelessWindowHint."""
    if sys.platform != "win32":
        return False
    try:
        hwnd = int(window.winId())
        if not hwnd:
            return False
        dwmapi = ctypes.windll.dwmapi  # type: ignore[attr-defined]
        use_dark = ctypes.c_int(1 if mode == ThemeMode.DARK else 0)
        # 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Windows 10 20H1+ / Windows 11)
        res = dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(use_dark), ctypes.sizeof(use_dark))
        if res != 0:
            # 19 = fallback attribute on older Windows 10 builds
            dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(use_dark), ctypes.sizeof(use_dark))
        return True
    except Exception:
        return False


def build_stylesheet(t: ThemeTokens) -> str:
    """Build complete theme-aware QSS for Kalkan AI desktop surfaces, controls, tables, and dialogs."""
    suffix = "dark" if t.mode == ThemeMode.DARK else "light"
    chevron_up = resolve_asset_path(f"chevron-up-{suffix}.svg").as_posix()
    chevron_down = resolve_asset_path(f"chevron-down-{suffix}.svg").as_posix()
    return f"""
        * {{
            font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
            outline: none;
        }}
        QMainWindow, QDialog {{
            background-color: {t.canvas_start};
            color: {t.text_primary};
        }}
        QWidget {{
            color: {t.text_primary};
            font-size: 13.5px;
        }}
        QLabel {{
            background: transparent;
            color: {t.text_primary};
        }}
        QLabel[role="display"] {{
            font-family: "Segoe UI Variable Display", "Segoe UI", sans-serif;
            font-size: 26px;
            font-weight: 700;
            color: {t.text_primary};
        }}
        QLabel[role="page-title"] {{
            font-family: "Segoe UI Variable Display", "Segoe UI", sans-serif;
            font-size: 20px;
            font-weight: 700;
            color: {t.text_primary};
        }}
        QLabel[role="subtitle"] {{
            font-size: 13.5px;
            color: {t.text_secondary};
        }}
        QLabel[role="card-title"] {{
            font-size: 15px;
            font-weight: 600;
            color: {t.text_primary};
        }}
        QLabel[role="section-title"] {{
            font-size: 14px;
            font-weight: 600;
            color: {t.text_primary};
        }}
        QLabel[role="caption"] {{
            font-size: 12px;
            color: {t.text_muted};
        }}
        QLabel[role="mono"] {{
            font-family: "Cascadia Mono", "Consolas", monospace;
            font-size: 12.5px;
            color: {t.text_secondary};
        }}

        /* Glass Cards & Containers */
        QFrame#GlassCard, QFrame[glass="card"] {{
            background-color: {t.card_bg};
            border: 1px solid {t.border_hairline};
            border-radius: 16px;
        }}
        QFrame[glass="bento"] {{
            background-color: {t.card_bg};
            border: 1px solid {t.border_hairline};
            border-radius: 16px;
        }}
        QFrame[glass="bento"]:hover {{
            background-color: {t.card_hover_bg};
            border: 1px solid {t.border_focus};
        }}
        QFrame[glass="sidebar"] {{
            background-color: {t.sidebar_bg};
            border-right: 1px solid {t.border_hairline};
        }}
        QFrame[glass="pill"] {{
            background-color: {t.pill_bg};
            border: 1px solid {t.border_hairline};
            border-radius: 17px;
        }}
        QFrame[glass="info-strip"] {{
            background-color: {t.info_bg};
            border: 1px solid {t.info_border};
            border-radius: 12px;
        }}
        QFrame[glass="warning-strip"] {{
            background-color: {t.warning_bg};
            border: 1px solid {t.warning_border};
            border-radius: 12px;
        }}
        QFrame[glass="danger-strip"] {{
            background-color: {t.danger_bg};
            border: 1px solid {t.danger_border};
            border-radius: 12px;
        }}
        QFrame[glass="success-strip"] {{
            background-color: {t.success_bg};
            border: 1px solid {t.success_border};
            border-radius: 12px;
        }}

        /* Navigation Buttons */
        QPushButton[nav="true"] {{
            background: transparent;
            border: 1px solid transparent;
            border-radius: 11px;
            padding: 9px 12px;
            text-align: left;
            font-size: 13.5px;
            font-weight: 500;
            color: {t.text_secondary};
        }}
        QPushButton[nav="true"]:hover {{
            background-color: {t.subtle_bg};
            color: {t.text_primary};
        }}
        QPushButton[nav="true"][active="true"] {{
            background-color: {t.accent_soft_bg};
            color: {t.accent_soft_fg};
            font-weight: 600;
        }}

        /* Standard & Variant Buttons */
        QPushButton {{
            background-color: {t.card_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 10px;
            padding: 8px 14px;
            font-size: 13px;
            font-weight: 600;
            min-height: 20px;
        }}
        QPushButton:hover {{
            background-color: {t.card_hover_bg};
            border-color: {t.border_focus};
        }}
        QPushButton:pressed {{
            background-color: {t.subtle_bg};
        }}
        QPushButton:disabled {{
            background-color: {t.subtle_bg};
            color: {t.text_muted};
            border-color: {t.border_hairline};
        }}
        QPushButton[variant="primary"] {{
            background-color: {t.accent_primary};
            color: #FFFFFF;
            border: 1px solid {t.accent_primary};
            padding: 9px 18px;
        }}
        QPushButton[variant="primary"]:hover {{
            background-color: {t.accent_primary_hover};
            border-color: {t.accent_primary_hover};
        }}
        QPushButton[variant="primary"]:pressed {{
            background-color: {t.accent_primary_pressed};
        }}
        QPushButton[variant="primary"]:disabled {{
            background-color: {t.subtle_bg};
            color: {t.text_muted};
            border-color: {t.border_hairline};
        }}
        QPushButton[variant="ghost"] {{
            background: transparent;
            border: 1px solid transparent;
            color: {t.text_secondary};
            font-weight: 500;
        }}
        QPushButton[variant="ghost"]:hover {{
            background-color: {t.subtle_bg};
            color: {t.text_primary};
        }}
        QPushButton[variant="danger"] {{
            background-color: {t.danger_bg};
            color: {t.danger_fg};
            border: 1px solid {t.danger_border};
        }}
        QPushButton[variant="danger"]:hover {{
            border-color: {t.danger_fg};
        }}
        QPushButton[variant="pill"] {{
            background-color: {t.pill_bg};
            color: {t.text_secondary};
            border: 1px solid {t.border_hairline};
            border-radius: 16px;
            padding: 6px 13px;
            font-size: 12.5px;
            font-weight: 600;
        }}
        QPushButton[variant="pill"]:hover {{
            background-color: {t.card_hover_bg};
            color: {t.text_primary};
            border-color: {t.border_focus};
        }}
        QPushButton[variant="pill"][selected="true"] {{
            background-color: {t.accent_soft_bg};
            color: {t.accent_soft_fg};
            border-color: {t.border_focus};
        }}

        /* Inputs */
        QLineEdit, QPlainTextEdit, QTextBrowser, QComboBox, QSpinBox {{
            background-color: {t.input_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 11px;
            padding: 8px 12px;
            selection-background-color: {t.accent_soft_bg};
            selection-color: {t.text_primary};
        }}
        QLineEdit, QComboBox, QSpinBox {{
            min-height: 22px;
        }}
        QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
            border: 1.5px solid {t.border_focus};
        }}
        QPlainTextEdit[composer="true"] {{
            border-radius: 12px;
            padding: 12px 14px;
            font-size: 14px;
        }}
        QComboBox::drop-down {{
            subcontrol-origin: border;
            subcontrol-position: top right;
            border: 0px;
            width: 28px;
        }}
        QComboBox::down-arrow {{
            image: url("{chevron_down}");
            width: 12px;
            height: 12px;
        }}
        QSpinBox {{
            padding: 8px 28px 8px 10px;
        }}
        QSpinBox::up-button {{
            subcontrol-origin: border;
            subcontrol-position: top right;
            width: 24px;
            border-left: 1px solid {t.border_hairline};
            border-top-right-radius: 10px;
            background-color: {t.subtle_bg};
        }}
        QSpinBox::down-button {{
            subcontrol-origin: border;
            subcontrol-position: bottom right;
            width: 24px;
            border-left: 1px solid {t.border_hairline};
            border-top: 1px solid {t.border_hairline};
            border-bottom-right-radius: 10px;
            background-color: {t.subtle_bg};
        }}
        QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
            background-color: {t.accent_soft_bg};
        }}
        QSpinBox::up-button:pressed, QSpinBox::down-button:pressed {{
            background-color: {t.accent_primary};
        }}
        QSpinBox::up-arrow {{
            image: url("{chevron_up}");
            width: 10px;
            height: 10px;
        }}
        QSpinBox::down-arrow {{
            image: url("{chevron_down}");
            width: 10px;
            height: 10px;
        }}
        QComboBox QAbstractItemView {{
            background-color: {t.input_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 8px;
            selection-background-color: {t.accent_soft_bg};
            selection-color: {t.text_primary};
            padding: 4px;
        }}
        QCheckBox {{
            spacing: 8px;
            color: {t.text_secondary};
            font-weight: 500;
            background: transparent;
        }}
        QCheckBox::indicator {{
            width: 17px;
            height: 17px;
            border-radius: 5px;
            border: 1.5px solid {t.border_hairline};
            background-color: {t.input_bg};
        }}
        QCheckBox::indicator:checked {{
            background-color: {t.accent_primary};
            border-color: {t.accent_primary};
        }}

        /* Tables */
        QTableWidget, QTableView {{
            background-color: {t.input_bg};
            alternate-background-color: {t.table_alt_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 12px;
            gridline-color: transparent;
            selection-background-color: {t.table_selected_bg};
            selection-color: {t.text_primary};
        }}
        QTableWidget::item {{
            padding: 6px 10px;
            border-bottom: 1px solid {t.border_hairline};
        }}
        QTableWidget::item:hover {{
            background-color: {t.table_hover_bg};
        }}
        QTableWidget::item:selected {{
            background-color: {t.table_selected_bg};
            color: {t.text_primary};
        }}
        QHeaderView::section {{
            background-color: {t.table_header_bg};
            color: {t.text_secondary};
            font-size: 12px;
            font-weight: 700;
            padding: 8px 10px;
            border: 0px;
            border-bottom: 1px solid {t.border_hairline};
        }}
        QTableCornerButton::section {{
            background-color: {t.table_header_bg};
            border: 0px;
            border-bottom: 1px solid {t.border_hairline};
        }}
        QAbstractScrollArea::corner {{
            background: transparent;
        }}

        /* Tabs (Light & Dark Theme Parity) */
        QTabWidget::pane {{
            background-color: {t.canvas_start};
            border: 1px solid {t.border_hairline};
            border-radius: 14px;
            padding: 6px;
            top: -1px;
        }}
        QTabBar::tab {{
            background-color: {t.subtle_bg};
            color: {t.text_secondary};
            border: 1px solid {t.border_hairline};
            border-bottom: 0px;
            border-top-left-radius: 10px;
            border-top-right-radius: 10px;
            padding: 7px 10px;
            margin-right: 3px;
            font-size: 12.5px;
            font-weight: 600;
        }}
        QTabBar::tab:hover {{
            background-color: {t.card_hover_bg};
            color: {t.text_primary};
        }}
        QTabBar::tab:selected {{
            background-color: {t.card_bg};
            color: {t.accent_soft_fg};
            border-color: {t.border_focus};
        }}

        /* Progress Bar */
        QProgressBar {{
            background-color: {t.subtle_bg};
            border: 0px;
            border-radius: 3px;
            max-height: 5px;
            min-height: 5px;
            text-align: center;
        }}
        QProgressBar::chunk {{
            background-color: {t.accent_primary};
            border-radius: 3px;
        }}

        /* Splitter & Scrollbars */
        QSplitter::handle {{
            background: transparent;
            width: 8px;
            height: 8px;
        }}
        QScrollArea {{
            background: transparent;
            border: 0px;
        }}
        QScrollArea > QWidget > QWidget, QScrollArea QWidget#qt_scrollarea_viewport {{
            background: transparent;
        }}
        QScrollBar:vertical {{
            background: {t.subtle_bg};
            border-radius: 5px;
            width: 10px;
            margin: 2px 1px;
        }}
        QScrollBar::handle:vertical {{
            background: {t.scroll_handle};
            border-radius: 4px;
            min-height: 28px;
        }}
        QScrollBar::handle:vertical:hover {{
            background: {t.scroll_handle_hover};
        }}
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
        QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
            background: transparent;
            height: 0px;
        }}
        QScrollBar:horizontal {{
            background: {t.subtle_bg};
            border-radius: 5px;
            height: 10px;
            margin: 1px 2px;
        }}
        QScrollBar::handle:horizontal {{
            background: {t.scroll_handle};
            border-radius: 4px;
            min-width: 28px;
        }}
        QScrollBar::handle:horizontal:hover {{
            background: {t.scroll_handle_hover};
        }}
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
        QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
            background: transparent;
            width: 0px;
        }}

        /* Menus & Tooltips */
        QMenu {{
            background-color: {t.input_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 10px;
            padding: 6px;
        }}
        QMenu::item {{
            padding: 7px 14px;
            border-radius: 6px;
        }}
        QMenu::item:selected {{
            background-color: {t.accent_soft_bg};
            color: {t.accent_soft_fg};
        }}
        QToolTip {{
            background-color: {t.input_bg};
            color: {t.text_primary};
            border: 1px solid {t.border_hairline};
            border-radius: 8px;
            padding: 6px 10px;
            font-size: 12px;
        }}
    """


__all__ = ["apply_windows_dwm_theme", "build_stylesheet"]
