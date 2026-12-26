"""PHASE 6 SOC AI Assistant page: read-only grounded Turkish Q&A over local SQLite SOC records."""
from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.engines.prompt_rag_shield import sanitize_llm_output_for_render
from kalkan_ai.ui.desktop.helpers import (
    elide_text,
    escape_qt_mnemonic,
    plain_tooltip_text,
    risk_level_label_tr,
    sanitize_ui_text,
)
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens, risk_style_for
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard, SafeTextView

_QUICK_QUESTIONS: tuple[tuple[str, str], ...] = (
    ("Açık olay özeti", "Açık olayların ve son tespitlerin özeti nedir?"),
    ("Tekrarlayan IOC'ler", "Tekrarlayan IOC kayıtları hangileri?"),
    ("CISA KEV kayıtları", "Yerel CVE önbelleğindeki CISA KEV kayıtları nelerdir?"),
)


class AssistantPage(QWidget):
    """Grounded local SOC AI Assistant screen (read-only DB tools, SQLite FTS5 RAG, zero cloud LLM fallback)."""

    ask_requested = Signal(str)
    rag_rebuild_requested = Signal()
    rag_source_clicked = Signal(str, str)  # source_type, source_id

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS
        self._i18n = None
        self._backend_label: str = "LM Studio"
        self._last_answer: dict[str, Any] | None = None
        self._last_rag_stats: dict[str, Any] | None = None
        self._stream_buffer: str = ""
        self._streaming_active: bool = False
        self._quick_buttons: list[QPushButton] = []
        self._rag_badge_buttons: list[QPushButton] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 12, 28, 22)
        root.setSpacing(14)

        self.title_label = QLabel("Yerel SOC Asistanı")
        self.title_label.setProperty("role", "page-title")
        self.title_label.setWordWrap(True)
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
        cc_l.setContentsMargins(18, 16, 18, 16)
        cc_l.setSpacing(12)

        # Quick suggestion pills (compact labels fit 980px cleanly; click fills full question)
        quick_row = QHBoxLayout()
        quick_row.setSpacing(8)
        for chip_label, full_q in _QUICK_QUESTIONS:
            pill = QPushButton(escape_qt_mnemonic(chip_label))
            pill.setProperty("variant", "pill")
            pill.setProperty("full_question", full_q)
            pill.setToolTip(plain_tooltip_text(full_q))
            pill.setStyleSheet("padding: 5px 12px;")
            pill.setCursor(Qt.CursorShape.PointingHandCursor)
            pill.clicked.connect(
                lambda _c=False, btn=pill: self._fill_and_ask(
                    str(btn.property("full_question") or btn.text().replace("&&", "&"))
                )
            )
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

        # PAKET 4E: Local FTS5 RAG toggle, rebuild button, and index status indicator
        rag_row = QHBoxLayout()
        rag_row.setSpacing(10)
        self.rag_toggle_check = QCheckBox("Yerel Bilgi Tabanı (RAG)")
        self.rag_toggle_check.setChecked(True)
        self.rag_toggle_check.setCursor(Qt.CursorShape.PointingHandCursor)
        rag_row.addWidget(self.rag_toggle_check)

        self.rag_rebuild_btn = QPushButton("İndeksi Yenile")
        self.rag_rebuild_btn.setProperty("variant", "secondary")
        self.rag_rebuild_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rag_rebuild_btn.clicked.connect(self.rag_rebuild_requested.emit)
        rag_row.addWidget(self.rag_rebuild_btn)

        self.rag_status_label = QLabel("RAG İndeksi: hazır")
        self.rag_status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.rag_status_label.setProperty("role", "caption")
        rag_row.addWidget(self.rag_status_label, 1)
        cc_l.addLayout(rag_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        cc_l.addWidget(self.progress_bar)

        root.addWidget(self.composer_card)

        # Grounded Answer Card
        self.answer_card = GlassCard(elevated=True)
        ac_l = QVBoxLayout(self.answer_card)
        ac_l.setContentsMargins(20, 18, 20, 18)
        ac_l.setSpacing(12)

        # Two-row responsive header so badge + masking pill + tools text never clip horizontally
        ans_head = QVBoxLayout()
        ans_head.setSpacing(6)
        ans_top_row = QHBoxLayout()
        ans_top_row.setSpacing(10)
        self.risk_badge = QLabel("HAZIR")
        self.risk_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.risk_badge.setMinimumWidth(104)
        self.risk_badge.setFixedHeight(28)
        ans_top_row.addWidget(self.risk_badge)

        self.masking_badge_label = QLabel("")
        self.masking_badge_label.setTextFormat(Qt.TextFormat.PlainText)
        self.masking_badge_label.setProperty("role", "caption")
        self.masking_badge_label.setWordWrap(True)
        self.masking_badge_label.hide()
        ans_top_row.addWidget(self.masking_badge_label, 1)
        ans_top_row.addStretch(0)
        ans_head.addLayout(ans_top_row)

        self.meta_label = QLabel("Salt okunur yerel sorgu araçları hazır.")
        self.meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.meta_label.setProperty("role", "caption")
        self.meta_label.setWordWrap(True)
        ans_head.addWidget(self.meta_label)
        ac_l.addLayout(ans_head)

        self.guard_banner = QFrame()
        self.guard_banner.setObjectName("assistantGuardBanner")
        gb_l = QVBoxLayout(self.guard_banner)
        gb_l.setContentsMargins(12, 8, 12, 8)
        self.guard_label = QLabel("")
        self.guard_label.setTextFormat(Qt.TextFormat.PlainText)
        self.guard_label.setWordWrap(True)
        self.guard_label.setStyleSheet("border: none; background: transparent;")
        gb_l.addWidget(self.guard_label)
        self.guard_banner.hide()
        ac_l.addWidget(self.guard_banner)

        self.answer_browser = SafeTextView()
        self.answer_browser.setPlaceholderText("Asistan yanıtı, doğrulanan dayanak kayıtları ve önerilen adımlar burada görünür.")
        ac_l.addWidget(self.answer_browser, 1)

        # PAKET 4E: Clickable/readable Local RAG source badges strip below the answer
        self.rag_sources_frame = QFrame()
        self.rag_sources_frame.setObjectName("ragSourcesFrame")
        rs_l = QVBoxLayout(self.rag_sources_frame)
        rs_l.setContentsMargins(14, 10, 14, 10)
        rs_l.setSpacing(6)
        self.rag_sources_title = QLabel("Kullanılan Yerel Kaynaklar (RAG)")
        self.rag_sources_title.setTextFormat(Qt.TextFormat.PlainText)
        self.rag_sources_title.setProperty("role", "caption")
        self.rag_sources_title.setStyleSheet("border: none; background: transparent; padding: 0px;")
        rs_l.addWidget(self.rag_sources_title)
        self._rag_badges_layout = QHBoxLayout()
        self._rag_badges_layout.setContentsMargins(2, 0, 0, 0)
        self._rag_badges_layout.setSpacing(6)
        self._rag_badges_layout.addStretch(1)
        rs_l.addLayout(self._rag_badges_layout)
        self.rag_sources_frame.hide()
        ac_l.addWidget(self.rag_sources_frame)

        root.addWidget(self.answer_card, 1)

    def is_rag_enabled(self) -> bool:
        return bool(self.rag_toggle_check.isChecked())

    def set_rag_stats(self, stats: dict[str, Any] | None) -> None:
        """Update the compact Local RAG index status indicator."""
        self._last_rag_stats = dict(stats) if isinstance(stats, dict) else None
        self._render_rag_status()

    def _render_rag_status(self) -> None:
        st = self._last_rag_stats
        if not st:
            txt = (
                self._i18n.tr("rag.status_ready")
                if self._i18n is not None
                else "RAG İndeksi: hazır"
            )
            self.rag_status_label.setText(txt)
            return
        total = int(st.get("total_documents", 0))
        engine = "FTS5" if bool(st.get("fts5_enabled", True)) else "LIKE"
        if self._i18n is not None:
            txt = self._i18n.tr("rag.status_indexed", count=total, engine=engine)
        else:
            txt = f"RAG İndeksi ({engine}): {total} belge"
        self.rag_status_label.setText(txt)

    def _clear_rag_badges(self) -> None:
        for btn in self._rag_badge_buttons:
            self._rag_badges_layout.removeWidget(btn)
            btn.deleteLater()
        self._rag_badge_buttons.clear()

    def _render_rag_badges(self, rag_hits: list[dict[str, Any]]) -> None:
        self._clear_rag_badges()
        t = self._tokens
        if not rag_hits:
            self.rag_sources_frame.hide()
            return
        self.rag_sources_frame.setStyleSheet(
            f"QFrame#ragSourcesFrame {{ background-color: {t.subtle_bg}; border: 1px solid {t.border_hairline}; border-radius: 10px; }}"
        )
        self.rag_sources_title.setStyleSheet("border: none; background: transparent; padding: 0px;")
        for hit in rag_hits[:6]:
            if not isinstance(hit, dict):
                continue
            badge = sanitize_ui_text(hit.get("badge") or hit.get("source_id") or "", max_len=40)
            src_type = str(hit.get("source_type") or "")
            src_id = str(hit.get("source_id") or "")
            title = sanitize_ui_text(hit.get("title") or "", max_len=120)
            snippet = sanitize_ui_text(hit.get("snippet") or "", max_len=240)
            btn = QPushButton(escape_qt_mnemonic(elide_text(badge, 28)))
            btn.setProperty("variant", "pill")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            tip = f"{title}\n{snippet}" if snippet else title
            btn.setToolTip(plain_tooltip_text(tip))
            btn.clicked.connect(lambda _c=False, st=src_type, sid=src_id: self.rag_source_clicked.emit(st, sid))
            self._rag_badges_layout.insertWidget(len(self._rag_badge_buttons), btn)
            self._rag_badge_buttons.append(btn)
        self.rag_sources_frame.setVisible(bool(self._rag_badge_buttons))

    def _fill_and_ask(self, question: str) -> None:
        self.question_input.setText(question)
        self._emit_ask()

    def _emit_ask(self) -> None:
        q = self.question_input.text().strip()
        if q:
            self.ask_requested.emit(q)

    def set_busy(self, busy: bool) -> None:
        self.ask_button.setEnabled(not busy)
        self.rag_rebuild_btn.setEnabled(not busy)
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
        self._clear_rag_badges()
        self.rag_sources_frame.hide()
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

    def set_backend_label(self, backend_label: str) -> None:
        """Update displayed local LLM backend name (e.g. 'LM Studio' or 'Ollama')."""
        clean = str(backend_label or "").strip() or "LM Studio"
        if clean != self._backend_label:
            self._backend_label = clean
            if self._last_answer is not None and not self._streaming_active:
                self._render_answer()

    def _tr(self, key: str, default: str = "", **kwargs) -> str:
        if self._i18n is not None:
            return self._i18n.tr(key, **kwargs)
        return default.format(**kwargs) if kwargs else (default or key)

    def _render_answer(self) -> None:
        t = self._tokens
        if not self._last_answer:
            self.risk_badge.setStyleSheet(
                f"background-color: {t.subtle_bg}; color: {t.text_secondary}; border-radius: 13px; font-weight: 700; font-size: 12px;"
            )
            return

        lang = self._i18n.language if self._i18n is not None else "tr"
        backend = self._backend_label or "LM Studio"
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
            mode_str = self._tr("assistant.mode_cached", "Yerel {backend} (Önbellekten)", backend=backend)
        elif a.get("llm_used"):
            mode_str = self._tr("assistant.mode_local_llm", "Yerel {backend}", backend=backend)
        elif fallback_type == "schema_error":
            mode_str = self._tr("assistant.mode_schema_error", "Model JSON/Şema Hatası · Deterministik Özet")
        elif fallback_type == "unverified_references":
            mode_str = self._tr("assistant.mode_unverified_refs", "Referans Doğrulama Koruması · Deterministik Özet")
        elif fallback_type == "narrative_guard":
            mode_str = self._tr("assistant.mode_narrative_guard", "Risk Anlatı Koruması · Deterministik Özet")
        else:
            mode_str = self._tr("assistant.mode_offline", "Çevrimdışı Deterministik Özet")
        tools = ", ".join(a.get("tools_used") or [])
        meta_text = self._tr(
            "assistant.meta_tools",
            "{mode} · Kullanılan salt okunur araçlar: {tools}",
            mode=mode_str,
            tools=tools or "—",
        )
        perf_parts: list[str] = []
        if a.get("ttft_ms") is not None:
            try:
                perf_parts.append(self._tr("assistant.meta_ttft", "TTFT {ms} ms", ms=int(round(float(a["ttft_ms"])))))
            except (TypeError, ValueError):
                pass
        if float(a.get("total_latency_ms") or 0.0) > 0.0:
            try:
                perf_parts.append(
                    self._tr(
                        "assistant.meta_total_ms",
                        "Toplam {ms} ms",
                        ms=int(round(float(a["total_latency_ms"]))),
                    )
                )
            except (TypeError, ValueError):
                pass
        if a.get("staged_summarization_used"):
            perf_parts.append(self._tr("assistant.meta_staged_badge", "Kademeli Özet"))
        if perf_parts:
            meta_text = f"{meta_text} · {' · '.join(perf_parts)}"
        self.meta_label.setText(meta_text)

        warnings: list[str] = []
        if a.get("llm_offline"):
            warnings.append(
                self._tr(
                    "assistant.warn_offline",
                    "{backend} çevrimdışı: {reason}",
                    backend=backend,
                    reason=str(a.get("offline_reason", "")),
                )
            )
        elif fallback_type == "schema_error":
            warnings.append(
                self._tr(
                    "assistant.warn_schema_error",
                    "{backend} çevrimiçi ancak model beklenen JSON şemasını üretemedi (1 onarım denemesi sonrası deterministik özete geçildi).",
                    backend=backend,
                )
            )
        if a.get("prompt_injection_detected"):
            warnings.append(
                self._tr(
                    "assistant.warn_prompt_injection",
                    "Girdide prompt injection kalıbı tespit edildi ve izole edildi.",
                )
            )
        if a.get("rag_injection_detected"):
            warnings.append(
                self._tr(
                    "shield.rag_injection_warn",
                    "Yerel bilgi tabanı (RAG) bağlamında dolaylı prompt injection tespit edildi ve izole edildi.",
                )
            )
        if int(a.get("render_sanitized_count") or 0) > 0:
            warnings.append(
                self._tr(
                    "shield.render_sanitized_warn",
                    "Çıktıdaki harici görsel/aktif içerik güvenlik gereği etkisizleştirildi.",
                )
            )

        masked_cnt = int(a.get("pii_masked_count") or 0)
        if masked_cnt > 0:
            self.masking_badge_label.setText(
                self._tr(
                    "shield.masking_badge",
                    "LLM öncesi maskeleme: {count} hassas öğe korundu",
                    count=masked_cnt,
                )
            )
            self.masking_badge_label.show()
        else:
            self.masking_badge_label.hide()
        if a.get("llm_downgrade_blocked"):
            warnings.append(
                self._tr(
                    "assistant.warn_downgrade_blocked",
                    "Deterministik risk tabanı korundu (model risk seviyesini düşüremedi).",
                )
            )
        if a.get("narrative_downgrade_blocked"):
            warnings.append(
                self._tr(
                    "assistant.warn_narrative_blocked",
                    "Yüksek/kritik riskle çelişen güvenli model anlatımı engellendi.",
                )
            )
        if a.get("hallucination_flagged"):
            unv = ", ".join(a.get("unverified_references") or [])
            warnings.append(
                self._tr(
                    "assistant.warn_hallucination",
                    "Doğrulanamayan model referansları ayıklandı: {refs}",
                    refs=unv,
                )
            )

        if warnings:
            self.guard_banner.setStyleSheet(
                f"QFrame#assistantGuardBanner {{ background-color: {t.warning_bg}; border: 1px solid {t.warning_border}; border-radius: 10px; }}"
            )
            self.guard_label.setStyleSheet(f"color: {t.warning_fg}; font-size: 12.5px; background: transparent; border: none;")
            self.guard_label.setText(" · ".join(warnings))
            self.guard_banner.show()
        else:
            self.guard_banner.hide()

        refs = a.get("dayanak_kayitlar") or []
        steps = a.get("onerilen_adimlar") or []
        no_refs_lbl = html.escape(self._tr("assistant.no_refs", "Belirtilen doğrulanmış kayıt yok"))
        no_steps_lbl = html.escape(self._tr("assistant.no_steps", "Ek aksiyon belirtilmedi"))
        refs_title = html.escape(self._tr("assistant.section_refs", "Doğrulanan Dayanak Kayıtlar:"))
        steps_title = html.escape(self._tr("assistant.section_steps", "Önerilen Doğrulama Adımları:"))
        note_prefix = html.escape(self._tr("assistant.note_prefix", "Not:"))

        refs_html = (
            " ".join(
                f"<span style='font-family:Cascadia Mono,Consolas,monospace;background:{t.subtle_bg};"
                f"border:1px solid {t.border_hairline};padding:2px 8px;border-radius:7px;font-size:12px;'>"
                f"{html.escape(str(r))}</span>"
                for r in refs
            )
            if refs
            else f"<span style='color:{t.text_muted};'>{no_refs_lbl}</span>"
        )
        steps_html = (
            "".join(
                f"<li style='margin-bottom:4px;'>{html.escape(sanitize_llm_output_for_render(str(s)).safe_text)}</li>"
                for s in steps
            )
            or f"<li style='color:{t.text_muted};'>{no_steps_lbl}</li>"
        )
        unc_note = sanitize_llm_output_for_render(str(a.get("belirsizlik_notu") or "").strip()).safe_text
        unc_html = (
            f"<p style='color:{t.text_muted};font-size:12.5px;margin-top:10px;'><b>{note_prefix}</b> {html.escape(unc_note)}</p>"
            if unc_note
            else ""
        )
        safe_body = sanitize_llm_output_for_render(str(a.get("yanit") or "")).safe_text
        body_text = html.escape(safe_body).replace("\n", "<br>")
        self.answer_browser.setHtml(
            f"<div style='font-family:Segoe UI,sans-serif;font-size:13.5px;color:{t.text_primary};line-height:1.5;'>"
            f"<p style='margin:0 0 12px 0;'>{body_text}</p>"
            f"<p style='margin:8px 0 6px 0;'><b>{refs_title}</b><br>{refs_html}</p>"
            f"<p style='margin:10px 0 4px 0;'><b>{steps_title}</b></p><ul style='margin:0 0 6px 18px;'>{steps_html}</ul>"
            f"{unc_html}"
            f"</div>"
        )
        self._render_rag_badges(list(a.get("rag_hits") or []))

    def retranslate_ui(self, i18n) -> None:
        self._i18n = i18n
        self.title_label.setText(i18n.tr("assistant.title"))
        self.subtitle_label.setText(i18n.tr("assistant.subtitle"))
        for idx, btn in enumerate(self._quick_buttons, start=1):
            full_q = i18n.tr(f"assistant.quick_{idx}")
            chip_lbl = i18n.tr(f"assistant.quick_{idx}_label")
            btn.setText(escape_qt_mnemonic(chip_lbl))
            btn.setProperty("full_question", full_q)
            btn.setToolTip(plain_tooltip_text(full_q))
        self.question_input.setPlaceholderText(i18n.tr("assistant.input_placeholder"))
        self.ask_button.setText(escape_qt_mnemonic(i18n.tr("assistant.btn_ask")))
        self.rag_toggle_check.setText(escape_qt_mnemonic(i18n.tr("rag.toggle_label")))
        self.rag_rebuild_btn.setText(escape_qt_mnemonic(i18n.tr("rag.btn_rebuild")))
        self.rag_sources_title.setText(i18n.tr("rag.sources_title"))
        self._render_rag_status()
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
