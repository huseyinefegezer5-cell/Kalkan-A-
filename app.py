"""Streamlit web interface entry point for Kalkan AI.

Thin backward-compatible shim delegating to ``kalkan_ai.ui.web.streamlit_app``.
"""
from __future__ import annotations

from kalkan_ai.core.sanitization import CSV_FORMULA_PREFIXES, sanitize_csv_cell
from kalkan_ai.ui.web.streamlit_app import render_streamlit_app

__all__ = ["CSV_FORMULA_PREFIXES", "render_streamlit_app", "sanitize_csv_cell"]


if __name__ == "__main__":
    render_streamlit_app()
