"""Native Windows desktop interface entry point for Kalkan AI.

Thin backward-compatible shim delegating to the modular PHASE 8 desktop package
under ``kalkan_ai.ui.desktop``.
"""
from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox

from kalkan_ai.single_instance import (
    DEFAULT_MUTEX_NAME,
    DEFAULT_WINDOW_TITLE,
    SingleInstanceGuard,
    bring_existing_window_to_front,
)
from kalkan_ai.ui.desktop.controllers.async_runner import Worker
from kalkan_ai.ui.desktop.helpers import (
    CSV_FORMULA_PREFIXES,
    DEMOS,
    SOC_LOG_RETENTION_DAYS,
    defang_text,
    detect_allowlist_bypass_signals,
    extract_sender_address,
    match_allowlist,
    normalize_allowlist_entry,
    safe_json_loads as _safe_json_loads,
    sanitize_csv_cell,
)
from kalkan_ai.ui.desktop.main_window import KalkanWindow, main

__all__ = [
    "CSV_FORMULA_PREFIXES",
    "DEFAULT_MUTEX_NAME",
    "DEFAULT_WINDOW_TITLE",
    "DEMOS",
    "SOC_LOG_RETENTION_DAYS",
    "KalkanWindow",
    "SingleInstanceGuard",
    "Worker",
    "_safe_json_loads",
    "bring_existing_window_to_front",
    "defang_text",
    "detect_allowlist_bypass_signals",
    "extract_sender_address",
    "main",
    "match_allowlist",
    "normalize_allowlist_entry",
    "sanitize_csv_cell",
]


def _notify_already_running() -> None:
    if bring_existing_window_to_front(DEFAULT_WINDOW_TITLE):
        return
    app = QApplication.instance() or QApplication(sys.argv)
    box = QMessageBox(
        QMessageBox.Icon.Information,
        "Kalkan AI Zaten Çalışıyor",
        "Kalkan AI uygulaması zaten çalışıyor.\n\n"
        "Lütfen görev çubuğundaki veya sistem tepsisindeki açık Kalkan AI penceresini kullanın.",
    )
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setStandardButtons(QMessageBox.StandardButton.Ok)
    ok_btn = box.button(QMessageBox.StandardButton.Ok)
    if ok_btn is not None:
        ok_btn.setText("Tamam")
    box.exec()
    _ = app


def _launch_desktop() -> None:
    guard = SingleInstanceGuard(DEFAULT_MUTEX_NAME)
    if not guard.acquire():
        _notify_already_running()
        sys.exit(0)
    try:
        main(single_instance=guard)
    finally:
        guard.release()


if __name__ == "__main__":
    _launch_desktop()
