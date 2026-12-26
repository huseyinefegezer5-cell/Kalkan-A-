"""Modular MITRE ATT&CK Technique & Interactive SOC Playbook Checklist panel (PAKET 3H).

Security & UI Invariants:
- Strictly advisory (`Tespit != Engelleme`): checklist items persist analyst progress only, never execute commands.
- All dynamic text passes through `sanitize_ui_text()`, all QCheckBox/button labels through `escape_qt_mnemonic()`.
- Scrollable responsive layout prevents horizontal overflow on 1000-1100px narrow screens.
- `retranslate_ui(i18n)` preserves active incident matches and checked playbook step states across TR <-> EN switches.
"""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.core.i18n import I18nManager
from kalkan_ai.engines.mitre_mapper import MitreMatch
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, sanitize_ui_text
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


class MitrePlaybookPanel(QWidget):
    """Displays deterministically mapped MITRE ATT&CK techniques and persistent SOC playbook checklists."""

    playbook_step_toggled = Signal(str, str, str, bool)  # incident_id, technique_id, step_id, completed

    def __init__(
        self,
        *,
        tokens: ThemeTokens = LIGHT_TOKENS,
        i18n: I18nManager | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._tokens = tokens
        self._i18n = i18n or I18nManager(language="tr")
        self._incident_id: str = ""
        self._matches: list[MitreMatch] = []
        self._progress: dict[tuple[str, str], bool] = {}
        self._cards: list[GlassCard] = []
        self._checkboxes: dict[tuple[str, str], QCheckBox] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)
        outer.setSpacing(8)

        head = QHBoxLayout()
        head.setSpacing(8)
        self.title_label = QLabel()
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setProperty("role", "section-title")
        head.addWidget(self.title_label, 1)

        self.progress_badge = QLabel()
        self.progress_badge.setTextFormat(Qt.TextFormat.PlainText)
        self.progress_badge.setProperty("role", "caption")
        head.addWidget(self.progress_badge)
        outer.addLayout(head)

        self.advisory_label = QLabel()
        self.advisory_label.setTextFormat(Qt.TextFormat.PlainText)
        self.advisory_label.setProperty("role", "caption")
        self.advisory_label.setWordWrap(True)
        self.advisory_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        outer.addWidget(self.advisory_label)

        self.bod2604_banner = QLabel()
        self.bod2604_banner.setTextFormat(Qt.TextFormat.PlainText)
        self.bod2604_banner.setProperty("role", "caption")
        self.bod2604_banner.setWordWrap(True)
        self.bod2604_banner.hide()
        outer.addWidget(self.bod2604_banner)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self._content = QWidget()
        self._cards_layout = QVBoxLayout(self._content)
        self._cards_layout.setContentsMargins(2, 2, 2, 8)
        self._cards_layout.setSpacing(10)

        self.empty_label = QLabel()
        self.empty_label.setTextFormat(Qt.TextFormat.PlainText)
        self.empty_label.setProperty("role", "subtitle")
        self.empty_label.setWordWrap(True)
        self._cards_layout.addWidget(self.empty_label)
        self._cards_layout.addStretch(1)

        self.scroll.setWidget(self._content)
        outer.addWidget(self.scroll, 1)

        self.retranslate_ui(self._i18n)

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    @property
    def incident_id(self) -> str:
        return self._incident_id

    @property
    def matched_technique_ids(self) -> list[str]:
        return [m.technique_id for m in self._matches]

    def progress_counts(self) -> tuple[int, int]:
        """Return `(completed_steps, total_steps)` across currently mapped techniques."""
        total = 0
        done = 0
        for m in self._matches:
            for step in m.technique.playbook_steps:
                total += 1
                if self._progress.get((m.technique_id, step.id), False):
                    done += 1
        return done, total

    def clear(self) -> None:
        self._incident_id = ""
        self._matches = []
        self._progress = {}
        self._rebuild_cards()

    def set_incident_data(
        self,
        incident_id: str,
        matches: list[MitreMatch],
        progress: dict[tuple[str, str], bool] | None = None,
    ) -> None:
        """Render MITRE ATT&CK technique cards and persisted playbook checklist states."""
        self._incident_id = (incident_id or "").strip()
        self._matches = list(matches or [])
        self._progress = {
            (str(tid).strip().upper(), str(sid).strip()): bool(val)
            for (tid, sid), val in (progress or {}).items()
        }
        self._rebuild_cards()

    def _clear_dynamic_cards(self) -> None:
        for card in self._cards:
            self._cards_layout.removeWidget(card)
            card.hide()
            card.setParent(None)
            card.deleteLater()
        self._cards.clear()
        self._checkboxes.clear()

    def _update_progress_badge(self) -> None:
        done, total = self.progress_counts()
        if total > 0:
            self.progress_badge.setText(self._tr("mitre.progress_badge", "İlerleme: {done}/{total}", done=done, total=total))
        else:
            self.progress_badge.setText(self._tr("mitre.progress_none", "İlerleme: —"))
        has_bod2604 = any(m.technique_id == "BOD-26-04" for m in self._matches)
        if has_bod2604:
            self.bod2604_banner.setText(
                self._tr(
                    "bod2604.playbook_notice",
                    "BOD 26-04 · 5 Adımlı Yıkıcı Olmayan Adli Triyaj (Analist Onaylı)",
                )
            )
            self.bod2604_banner.show()
        else:
            self.bod2604_banner.hide()

    def _on_checkbox_toggled(self, tech_id: str, step_id: str, checked: bool) -> None:
        self._progress[(tech_id, step_id)] = bool(checked)
        self._update_progress_badge()
        if self._incident_id:
            self.playbook_step_toggled.emit(self._incident_id, tech_id, step_id, bool(checked))

    def _rebuild_cards(self) -> None:
        self._clear_dynamic_cards()
        lang = self._i18n.language if self._i18n is not None else "tr"

        if not self._incident_id:
            self.empty_label.setText(self._tr("mitre.empty_no_selection", "MITRE ATT&CK ve Playbook kartlarını görmek için bir olay seçin."))
            self.empty_label.show()
            self._update_progress_badge()
            return

        if not self._matches:
            self.empty_label.setText(self._tr("mitre.empty_no_match", "Bu olay için eşleşen MITRE ATT&CK tekniği saptanmadı."))
            self.empty_label.show()
            self._update_progress_badge()
            return

        self.empty_label.hide()
        tactic_prefix = self._tr("mitre.label_tactic", "Taktik")
        reason_prefix = self._tr("mitre.label_matched_by", "Eşleşme")

        # Insert dynamic cards above the trailing stretch
        insert_idx = 1
        for m in self._matches:
            tech = m.technique
            card = GlassCard(elevated=True)
            card.apply_theme(self._tokens)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(6)

            header_text = sanitize_ui_text(f"{tech.technique_id} · {tech.name_for(lang)}", max_len=140)
            hdr = QLabel(header_text)
            hdr.setTextFormat(Qt.TextFormat.PlainText)
            hdr.setProperty("role", "card-title")
            hdr.setWordWrap(True)
            cl.addWidget(hdr)

            reasons_joined = ", ".join(m.matched_by[:4]) if m.matched_by else "—"
            meta_text = sanitize_ui_text(
                f"{tactic_prefix}: {tech.tactic_for(lang)} · {reason_prefix}: {reasons_joined}",
                max_len=200,
            )
            meta = QLabel(meta_text)
            meta.setTextFormat(Qt.TextFormat.PlainText)
            meta.setProperty("role", "caption")
            meta.setWordWrap(True)
            cl.addWidget(meta)

            summary_text = sanitize_ui_text(tech.summary_for(lang), max_len=260)
            if summary_text:
                summ = QLabel(summary_text)
                summ.setTextFormat(Qt.TextFormat.PlainText)
                summ.setProperty("role", "subtitle")
                summ.setWordWrap(True)
                cl.addWidget(summ)

            for step in tech.playbook_steps:
                step_title = sanitize_ui_text(f"[{step.phase}] {step.title_for(lang)}", max_len=160)
                cb = QCheckBox(escape_qt_mnemonic(step_title))
                cb.blockSignals(True)
                cb.setChecked(bool(self._progress.get((tech.technique_id, step.id), False)))
                cb.blockSignals(False)
                cb.toggled.connect(
                    lambda checked, t_id=tech.technique_id, s_id=step.id: self._on_checkbox_toggled(t_id, s_id, checked)
                )
                self._checkboxes[(tech.technique_id, step.id)] = cb
                cl.addWidget(cb)

                detail_text = sanitize_ui_text(step.detail_for(lang), max_len=220)
                if detail_text:
                    det = QLabel(f"   {detail_text}")
                    det.setTextFormat(Qt.TextFormat.PlainText)
                    det.setProperty("role", "caption")
                    det.setWordWrap(True)
                    cl.addWidget(det)

            self._cards_layout.insertWidget(insert_idx, card)
            insert_idx += 1
            self._cards.append(card)

        self._update_progress_badge()

    def retranslate_ui(self, i18n: I18nManager) -> None:
        """Retranslate panel chrome and active cards while preserving checked step states."""
        self._i18n = i18n
        self.title_label.setText(i18n.tr("mitre.panel_title"))
        self.advisory_label.setText(i18n.tr("mitre.advisory_note"))
        self._rebuild_cards()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        for card in self._cards:
            card.apply_theme(tokens)


__all__ = ["MitrePlaybookPanel"]
