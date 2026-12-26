"""Compact read-only SOC Metrics summary card with clean empty-state & i18n support (PAKET 5D)."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.services.soc_metrics_service import SocMetricsSnapshot
from kalkan_ai.ui.desktop.helpers import sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


class SocMetricsSummaryCard(GlassCard):
    """Displays open/investigating cases, MTTR, top MITRE techniques, watchlist hits, and RAG/CVE counts."""

    def __init__(self, parent=None):
        super().__init__(elevated=True, parent=parent)
        self._i18n: I18nManager | None = None
        self._last_snapshot: SocMetricsSnapshot | None = None
        self._tokens: ThemeTokens = LIGHT_TOKENS

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(6)

        self.title_label = QLabel("SOC Metrik Özeti")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setProperty("role", "section-title")
        lay.addWidget(self.title_label)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)

        self.cases_kpi_label = QLabel("—")
        self.cases_kpi_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cases_kpi_label.setProperty("role", "subtitle")
        kpi_row.addWidget(self.cases_kpi_label)

        self.mttr_kpi_label = QLabel("—")
        self.mttr_kpi_label.setTextFormat(Qt.TextFormat.PlainText)
        self.mttr_kpi_label.setProperty("role", "subtitle")
        kpi_row.addWidget(self.mttr_kpi_label)

        self.watchlist_kpi_label = QLabel("—")
        self.watchlist_kpi_label.setTextFormat(Qt.TextFormat.PlainText)
        self.watchlist_kpi_label.setProperty("role", "subtitle")
        kpi_row.addWidget(self.watchlist_kpi_label)

        self.cache_kpi_label = QLabel("—")
        self.cache_kpi_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cache_kpi_label.setProperty("role", "subtitle")
        kpi_row.addWidget(self.cache_kpi_label)
        kpi_row.addStretch(1)
        lay.addLayout(kpi_row)

        self.mitre_kpi_label = QLabel("")
        self.mitre_kpi_label.setTextFormat(Qt.TextFormat.PlainText)
        self.mitre_kpi_label.setProperty("role", "caption")
        self.mitre_kpi_label.setWordWrap(True)
        lay.addWidget(self.mitre_kpi_label)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def set_snapshot(self, snapshot: SocMetricsSnapshot | None) -> None:
        self._last_snapshot = snapshot
        self._render()

    def _render(self) -> None:
        snap = self._last_snapshot
        if snap is None or snap.is_empty:
            self.cases_kpi_label.setText(self._tr("metrics.empty_state", "Henüz SOC kaydı yok (boş durum)."))
            self.mttr_kpi_label.setText("")
            self.watchlist_kpi_label.setText("")
            self.cache_kpi_label.setText("")
            self.mitre_kpi_label.setText("")
            return

        self.cases_kpi_label.setText(
            self._tr(
                "metrics.cases_kpi",
                "Açık/İncelenen Vaka: {open_cnt} / {total}",
                open_cnt=snap.open_and_investigating,
                total=snap.total_incidents,
            )
        )
        mttr_disp = f"{snap.mttr_minutes:.1f} dk" if snap.mttr_minutes is not None else "—"
        self.mttr_kpi_label.setText(
            self._tr("metrics.mttr_kpi", "Ort. Kapanış (MTTR): {value}", value=mttr_disp)
        )
        self.watchlist_kpi_label.setText(
            self._tr(
                "metrics.watchlist_kpi",
                "Watchlist: {active} aktif · {matches} eşleşme",
                active=snap.watchlist_active_entries,
                matches=snap.watchlist_total_matches,
            )
        )
        self.cache_kpi_label.setText(
            self._tr(
                "metrics.cache_kpi",
                "RAG: {rag} belge · CVE: {cve} ({kev} KEV)",
                rag=snap.rag_total_documents,
                cve=snap.cve_cached_count,
                kev=snap.cve_kev_count,
            )
        )
        if snap.top_mitre_techniques:
            mitre_str = ", ".join(f"{tid} ({cnt})" for tid, cnt in snap.top_mitre_techniques)
        else:
            mitre_str = "—"
        self.mitre_kpi_label.setText(
            sanitize_ui_text(
                self._tr("metrics.mitre_kpi", "En Sık MITRE Teknikleri: {items}", items=mitre_str),
                max_len=240,
            )
        )

    def retranslate_ui(self, i18n: I18nManager) -> None:
        self._i18n = i18n
        self.title_label.setText(i18n.tr("metrics.title"))
        self._render()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        super().apply_theme(tokens)


__all__ = ["SocMetricsSummaryCard"]
