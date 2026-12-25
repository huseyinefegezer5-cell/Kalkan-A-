"""PHASE 6 SOC AI Assistant page: read-only grounded Turkish Q&A over local SQLite SOC records."""
from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic, risk_level_label_tr, sanitize_ui_text
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens, risk_style_for
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard, SafeTextView

_QUICK_QUESTIONS: tuple[str, ...] = (
    "Açık olayların ve son tespitlerin özeti nedir?",
    "Tekrarlayan IOC kayıtları hangileri?",
    "Yerel CVE önbelleğindeki CISA KEV kayıtları nelerdir?",
)


class AssistantPage(QWidget):
    """Grounded local SOC AI Assistant screen (read-only DB tools, zero cloud LLM fallback)."""

    ask_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n = None
        self._last_answer: dict[str, Any] | None = None
        self._stream_buffer: str = ""
        self._streaming_active: bool = False
        self._quick_buttons: list[QPushButton] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 12, 28, 22)
        root.setSpacing(14)

        self.title_label = QLabel("Yerel SOC Asistanı")
        self.title_label.setProperty("role", "page-title")
        root.addWidget(self.title_label)

        self.subtitle_label = QLabel(
            "Yalnızca yerel SQLite kayıtlarınız (olaylar, analizler, IOC'ler, önbellekteki CVE'ler) üzerinden "
            "salt okunur Türkçe soru-cevap. Yerel AI kapalıysa deterministik yerel özet sunulur."
        )
        self.subtitle_label.setProperty("role", "subtitle")
        self.subtitle_label.setWordWrap(True)
        root.addWidget(self.subtitle_label)

        # Composer Card
        self.composer_card = GlassCard(elevated=True)
        cc_l = QVBoxLayout(self.composer_card)
        cc_l.setContentsMargins(18, 14, 18, 14)
        cc_l.setSpacing(10)

        # Quick suggestion pills (real functional queries)
        quick_row = QHBoxLayout()
        quick_row.setSpacing(8)
        for q_text in _QUICK_QUESTIONS:
            pill = QPushButton(escape_qt_mnemonic(q_text))
            pill.setProperty("variant", "pill")
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(lambda _c=False, btn=pill: self._fill_and_ask(btn.text().replace("&&", "&")))
            self._quick_buttons.append(pill)
            quick_row.addWidget(pill)
        quick_row.addStretch(1)
        cc_l.addLayout(quick_row)

        input_row = QHBoxLayout()
        input_row.setSpacing(10)
        self.question_input = QLineEdit()
        self.question_input.setPlaceholderText("Yerel SOC verileriniz hakkında Türkçe bir soru yazın (örn. INC-... veya CVE-...)")
        self.question_input.returnPressed.connect(self._emit_ask)
        input_row.addWidget(self.question_input, 1)

        self.ask_button = QPushButton("Asistana Sor")
        self.ask_button.setProperty("variant", "primary")
        self.ask_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ask_button.setIconSize(QSize(15, 15))
        self.ask_button.clicked.connect(self._emit_ask)
        input_row.addWidget(self.ask_button)
        cc_l.addLayout(input_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        cc_l.addWidget(self.progress_bar)

        root.addWidget(self.composer_card)

        # Grounded Answer Card
        self.answer_card = GlassCard(elevated=True)
        ac_l = QVBoxLayout(self.answer_card)
        ac_l.setContentsMargins(20, 16, 20, 16)
        ac_l.setSpacing(10)

        ans_head = QHBoxLayout()
        self.risk_badge = QLabel("HAZIR")
        self.risk_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.risk_badge.setMinimumWidth(104)
        self.risk_badge.setFixedHeight(28)
        ans_head.addWidget(self.risk_badge)

        self.meta_label = QLabel("Salt okunur yerel sorgu araçları hazır.")
        self.meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.meta_label.setProperty("role", "caption")
        ans_head.addWidget(self.meta_label, 1)
        ac_l.addLayout(ans_head)

        self.guard_banner = QFrame()
        gb_l = QVBoxLayout(self.guard_banner)
        gb_l.setContentsMargins(12, 8, 12, 8)
        self.guard_label = QLabel("")
        self.guard_label.setTextFormat(Qt.TextFormat.PlainText)
        self.guard_label.setWordWrap(True)
        gb_l.addWidget(self.guard_label)
        self.guard_banner.hide()
        ac_l.addWidget(self.guard_banner)

        self.answer_browser = SafeTextView()
        self.answer_browser.setPlaceholderText("Asistan yanıtı, doğrulanan dayanak kayıtları ve önerilen adımlar burada görünür.")
        ac_l.addWidget(self.answer_browser, 1)
        root.addWidget(self.answer_card, 1)

    def _fill_and_ask(self, question: str) -> None:
        self.question_input.setText(question)
        self._emit_ask()

    def _emit_ask(self) -> None:
        q = self.question_input.text().strip()
        if q:
            self.ask_requested.emit(q)

    def set_busy(self, busy: bool) -> None:
        self.ask_button.setEnabled(not busy)
        if busy:
            self.progress_bar.show()
        else:
            self.progress_bar.hide()

    def start_streaming(self) -> None:
        """Reset live stream buffer and prepare AssistantPage for incremental tokens."""
        self._stream_buffer = ""
        self._streaming_active = True
        self._last_answer = None
        badge_txt = self._i18n.tr("assistant.streaming_badge") if self._i18n is not None else "YAZILIYOR…"
        meta_txt = (
            self._i18n.tr("assistant.streaming_meta")
            if self._i18n is not None
            else "Yerel LLM canlı akış yanıtı üretiliyor…"
        )
        self.risk_badge.setText(badge_txt)
        self.meta_label.setText(meta_txt)
        self.guard_banner.hide()
        self.answer_browser.clear()

    def append_stream_token(self, token: str) -> None:
        """Append a live streaming token and render sanitized plain text incrementally."""
        if not token:
            return
        if not self._streaming_active:
            self.start_streaming()
        self._stream_buffer += str(token)
        self.set_streaming_preview(self._stream_buffer)

    def set_streaming_preview(self, text: str) -> None:
        """Render incremental streaming preview strictly through `sanitize_ui_text()`."""
        self._streaming_active = True
        self._stream_buffer = str(text or "")
        safe_txt = sanitize_ui_text(self._stream_buffer, max_len=2400)
        self.answer_browser.setPlainText(safe_txt)

    def show_answer(self, answer_dict: dict[str, Any]) -> None:
        self._streaming_active = False
        self._stream_buffer = ""
        self._last_answer = dict(answer_dict)
        self._render_answer()

    def _render_answer(self) -> None:
        t = self._tokens
        if not self._last_answer:
            self.risk_badge.setStyleSheet(
                f"background-color: {t.subtle_bg}; color: {t.text_secondary}; border-radius: 13px; font-weight: 700; font-size: 12px;"
            )
            return

        lang = self._i18n.language if self._i18n is not None else "tr"
        a = self._last_answer
        risk_raw = str(a.get("risk_degerlendirmesi") or "BILGI")
        rstyle = risk_style_for(risk_raw, t)
        self.risk_badge.setText(risk_level_label_tr(risk_raw, lang=lang))
        self.risk_badge.setStyleSheet(
            f"background-color: {rstyle.bg}; color: {rstyle.fg}; border: 1px solid {rstyle.border}; "
            f"border-radius: 13px; font-weight: 700; font-size: 12px; padding: 0 10px;"
        )

        fallback_type = str(a.get("fallback_reason_type") or "")
        if a.get("from_cache"):
            mode_str = "Yerel LM Studio (Önbellekten)"
        elif a.get("llm_used"):
            mode_str = "Yerel LM Studio"
        elif fallback_type == "schema_error":
            mode_str = "Model JSON/Şema Hatası · Deterministik Özet"
        elif fallback_type == "unverified_references":
            mode_str = "Referans Doğrulama Koruması · Deterministik Özet"
        elif fallback_type == "narrative_guard":
            mode_str = "Risk Anlatı Koruması · Deterministik Özet"
        else:
            mode_str = "Çevrimdışı Deterministik Özet"
        tools = ", ".join(a.get("tools_used") or [])
        self.meta_label.setText(f"{mode_str} · Kullanılan salt okunur araçlar: {tools or '—'}")

        warnings: list[str] = []
        if a.get("llm_offline"):
            warnings.append(f"LM Studio çevrimdışı: {a.get('offline_reason', '')}")
        elif fallback_type == "schema_error":
            warnings.append(
                "LM Studio çevrimiçi ancak model beklenen JSON şemasını üretemedi (1 onarım denemesi sonrası deterministik özete geçildi)."
            )
        if a.get("prompt_injection_detected"):
            warnings.append("Girdide prompt injection kalıbı tespit edildi ve izole edildi.")
        if a.get("llm_downgrade_blocked"):
            warnings.append("Deterministik risk tabanı korundu (model risk seviyesini düşüremedi).")
        if a.get("narrative_downgrade_blocked"):
            warnings.append("Yüksek/kritik riskle çelişen güvenli model anlatımı engellendi.")
        if a.get("hallucination_flagged"):
            unv = ", ".join(a.get("unverified_references") or [])
            warnings.append(f"Doğrulanamayan model referansları ayıklandı: {unv}")

        if warnings:
            self.guard_banner.setStyleSheet(
                f"background-color: {t.warning_bg}; border: 1px solid {t.warning_border}; border-radius: 10px;"
            )
            self.guard_label.setStyleSheet(f"color: {t.warning_fg}; font-size: 12.5px; background: transparent;")
            self.guard_label.setText(" · ".join(warnings))
            self.guard_banner.show()
        else:
            self.guard_banner.hide()

        refs = a.get("dayanak_kayitlar") or []
        steps = a.get("onerilen_adimlar") or []
        refs_html = (
            " ".join(
                f"<span style='font-family:Cascadia Mono,Consolas,monospace;background:{t.subtle_bg};"
                f"border:1px solid {t.border_hairline};padding:2px 8px;border-radius:7px;font-size:12px;'>"
                f"{html.escape(str(r))}</span>"
                for r in refs
            )
            if refs
            else f"<span style='color:{t.text_muted};'>Belirtilen doğrulanmış kayıt yok</span>"
        )
        steps_html = (
            "".join(f"<li style='margin-bottom:4px;'>{html.escape(str(s))}</li>" for s in steps)
            or f"<li style='color:{t.text_muted};'>Ek aksiyon belirtilmedi</li>"
        )
        unc_note = str(a.get("belirsizlik_notu") or "").strip()
        unc_html = (
            f"<p style='color:{t.text_muted};font-size:12.5px;margin-top:10px;'><b>Not:</b> {html.escape(unc_note)}</p>"
            if unc_note
            else ""
        )
        body_text = html.escape(str(a.get("yanit") or "")).replace("\n", "<br>")
        self.answer_browser.setHtml(
            f"<div style='font-family:Segoe UI,sans-serif;font-size:13.5px;color:{t.text_primary};line-height:1.5;'>"
            f"<p style='margin:0 0 12px 0;'>{body_text}</p>"
            f"<p style='margin:8px 0 6px 0;'><b>Doğrulanan Dayanak Kayıtlar:</b><br>{refs_html}</p>"
            f"<p style='margin:10px 0 4px 0;'><b>Önerilen Doğrulama Adımları:</b></p><ul style='margin:0 0 6px 18px;'>{steps_html}</ul>"
            f"{unc_html}"
            f"</div>"
        )

    def retranslate_ui(self, i18n) -> None:
        self._i18n = i18n
        self.title_label.setText(i18n.tr("assistant.title"))
        self.subtitle_label.setText(i18n.tr("assistant.subtitle"))
        for idx, btn in enumerate(self._quick_buttons, start=1):
            btn.setText(escape_qt_mnemonic(i18n.tr(f"assistant.quick_{idx}")))
        self.question_input.setPlaceholderText(i18n.tr("assistant.input_placeholder"))
        self.ask_button.setText(escape_qt_mnemonic(i18n.tr("assistant.btn_ask")))
        self.answer_browser.setPlaceholderText(i18n.tr("assistant.answer_placeholder"))
        if self._streaming_active:
            self.risk_badge.setText(i18n.tr("assistant.streaming_badge"))
            self.meta_label.setText(i18n.tr("assistant.streaming_meta"))
            self.set_streaming_preview(self._stream_buffer)
        elif self._last_answer is None:
            self.risk_badge.setText(i18n.tr("assistant.badge_ready"))
            self.meta_label.setText(i18n.tr("assistant.meta_ready"))
        else:
            self._render_answer()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.composer_card.apply_theme(tokens)
        self.answer_card.apply_theme(tokens)
        self.ask_button.setIcon(IconRegistry.get("sparkles", color="#FFFFFF", size=15))
        self._render_answer()


__all__ = ["AssistantPage"]
