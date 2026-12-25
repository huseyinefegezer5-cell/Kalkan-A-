"""Shared Qt widget cleanup helper for offscreen PySide6 unittest suites.

Prevents hidden/orphaned QMainWindow, QDialog, and QWidget instances from
accumulating across tests in a single process, which otherwise causes O(N^2)
stylesheet repolishing when subsequent KalkanWindow instances call setStyleSheet().
"""
from __future__ import annotations

from typing import Any


def cleanup_qt_widgets(*widgets: Any) -> None:
    """Close, deleteLater, and flush all explicit and remaining top-level Qt widgets."""
    try:
        from PySide6.QtCore import QEvent
        from PySide6.QtWidgets import QApplication
    except Exception:
        return

    app = QApplication.instance()
    if app is None:
        return

    try:
        from shiboken6 import isValid as _is_valid
    except Exception:
        def _is_valid(_obj: Any) -> bool:
            return True

    def _dispose_batch(batch: list[Any]) -> None:
        seen: set[int] = set()
        for widget in batch:
            if widget is None:
                continue
            wid = id(widget)
            if wid in seen:
                continue
            seen.add(wid)
            try:
                if not _is_valid(widget):
                    continue
                widget.close()
                widget.deleteLater()
            except RuntimeError:
                continue

    def _flush_deferred_deletes() -> None:
        # Qt's sendPostedEvents(None, 0) intentionally skips DeferredDelete events;
        # explicitly passing QEvent.Type.DeferredDelete guarantees C++ widget destruction offscreen.
        app.sendPostedEvents(None, 0)
        app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        app.processEvents()

    _dispose_batch([*widgets, *app.topLevelWidgets()])
    _flush_deferred_deletes()

    # Second pass catches any widgets created/orphaned during closeEvent.
    remaining = list(app.topLevelWidgets())
    if remaining:
        _dispose_batch(remaining)
        _flush_deferred_deletes()
