"""Structured, theme-aware, zero-click RiskResultCard and CveDetailCard widgets."""
from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar, QSizePolicy, QVBoxLayout, QWidget

from kalkan_ai.ui.desktop.helpers import (
    defang_text,
    elide_text,
    format_cpe_label,
    format_date_tr,
    format_timestamp_tr,
    localize_analysis_text,
    localize_incident_source,
    risk_level_label_tr,
)
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens, risk_style_for
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard, SafeTextView


class RiskResultCard(GlassCard):
    """Displays message/alert analysis results with risk-tiered styling and zero-click SafeTextView."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        empty_badge: str = "ANALİZ BEKLENİYOR",
        empty_title: str = "Analiz sonucu burada görünecek.",
        empty_placeholder: str = "Mesaj analiz edildiğinde teknik detaylar, taktikler ve risk kırılımı burada görünür.",
        auto_expand: bool = False,
    ):
        super().__init__(elevated=True, parent=parent)
        self._tokens = LIGHT_TOKENS
        self._lang: str = "tr"
        self._result: dict[str, Any] | None = None
        self._meta_header: str = ""
        self._empty_badge = empty_badge
        self._empty_title = empty_title
        self._empty_placeholder = empty_placeholder
        self._auto_expand = bool(auto_expand)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        # Allowlist / Spoof bypass banner
        self.banner_frame = QFrame()
        banner_l = QVBoxLayout(self.banner_frame)
        banner_l.setContentsMargins(12, 9, 12, 9)
        self.banner_label = QLabel("")
        self.banner_label.setTextFormat(Qt.TextFormat.PlainText)
        self.banner_label.setWordWrap(True)
        banner_l.addWidget(self.banner_label)
        self.banner_frame.hide()
        layout.addWidget(self.banner_frame)

        # Top header: Risk Badge + Score + Category + Method
        top = QHBoxLayout()
        top.setSpacing(12)

        self.risk_badge = QLabel(self._empty_badge)
        self.risk_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.risk_badge.setMinimumWidth(116)
        self.risk_badge.setFixedHeight(30)
        top.addWidget(self.risk_badge)

        score_col = QVBoxLayout()
        score_col.setSpacing(3)
        self.category_label = QLabel(self._empty_title)
        self.category_label.setTextFormat(Qt.TextFormat.PlainText)
        self.category_label.setProperty("role", "card-title")
        self.category_label.setWordWrap(True)
        score_col.addWidget(self.category_label)

        self.method_label = QLabel("")
        self.method_label.setTextFormat(Qt.TextFormat.PlainText)
        self.method_label.setProperty("role", "caption")
        score_col.addWidget(self.method_label)
        top.addLayout(score_col, 1)

        self.score_label = QLabel("—")
        self.score_label.setStyleSheet("font-size: 22px; font-weight: 700; background: transparent;")
        top.addWidget(self.score_label)
        layout.addLayout(top)

        # Score visual bar
        self.score_bar = QProgressBar()
        self.score_bar.setRange(0, 100)
        self.score_bar.setValue(0)
        self.score_bar.setTextVisible(False)
        self.score_bar.setFixedHeight(7)
        layout.addWidget(self.score_bar)

        # Recommended action strip (dynamic height-for-width so multi-line text never clips vertically)
        self.action_frame = QFrame()
        self.action_frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)
        self.action_frame.setMinimumHeight(68)
        action_l = QVBoxLayout(self.action_frame)
        action_l.setContentsMargins(14, 12, 14, 12)
        action_l.setSpacing(6)
        self.action_title = QLabel("Önerilen Aksiyon")
        self.action_title.setStyleSheet("font-size: 12px; font-weight: 700; background: transparent;")
        action_l.addWidget(self.action_title)
        self.action_text = QLabel("")
        self.action_text.setTextFormat(Qt.TextFormat.PlainText)
        self.action_text.setWordWrap(True)
        self.action_text.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.action_text.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.MinimumExpanding)
        self.action_text.setMinimumHeight(24)
        action_l.addWidget(self.action_text)
        self.action_frame.hide()
        layout.addWidget(self.action_frame)

        # Zero-click safe technical detail view
        self.detail_browser = SafeTextView()
        self.detail_browser.setMinimumHeight(140)
        self.detail_browser.setPlaceholderText(self._empty_placeholder)
        if self._auto_expand:
            self.detail_browser.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            self.detail_browser.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            self.detail_browser.document().contentsChanged.connect(self._sync_auto_expand_height)
        layout.addWidget(self.detail_browser, 1)

    def _sync_auto_expand_height(self) -> None:
        if not self._auto_expand:
            return
        viewport_w = max(260, self.detail_browser.viewport().width() or (self.width() - 48))
        doc = self.detail_browser.document()
        doc.setTextWidth(float(viewport_w))
        doc_h = int(doc.size().height()) + 24
        self.detail_browser.setFixedHeight(max(140, doc_h))

    def _sync_action_height(self) -> None:
        if not self.action_frame.isVisible():
            return
        text = self.action_text.text()
        if not text:
            return
        avail_w = max(240, self.action_frame.width() - 32, self.width() - 72)
        rect = self.action_text.fontMetrics().boundingRect(
            0, 0, avail_w, 2000, Qt.TextFlag.TextWordWrap, text
        )
        text_h = max(24, rect.height() + 8)
        self.action_text.setMinimumHeight(text_h)
        self.action_frame.setMinimumHeight(max(68, text_h + 44))

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._sync_action_height()
        if self._auto_expand:
            self._sync_auto_expand_height()

    def set_language_texts(
        self,
        *,
        lang: str,
        empty_badge: str,
        empty_title: str,
        empty_placeholder: str,
        action_title: str,
    ) -> None:
        """Update localized empty/chrome strings and re-render current result if present."""
        self._lang = "en" if str(lang or "tr").strip().lower().startswith("en") else "tr"
        self._empty_badge = empty_badge
        self._empty_title = empty_title
        self._empty_placeholder = empty_placeholder
        self.action_title.setText(action_title)
        self.detail_browser.setPlaceholderText(empty_placeholder)
        if self._result is None:
            self.risk_badge.setText(empty_badge)
            self.category_label.setText(empty_title)
        else:
            self._render()

    def clear(self) -> None:
        self._result = None
        self._meta_header = ""
        self.banner_frame.hide()
        self.action_frame.hide()
        self.risk_badge.setText(self._empty_badge)
        self.category_label.setText(self._empty_title)
        self.method_label.setText("")
        self.score_label.setText("—")
        self.score_bar.setValue(0)
        self.detail_browser.clear()
        self._restyle()

    def set_result(self, result: dict[str, Any], *, meta_header: str = "") -> None:
        self._result = dict(result)
        self._meta_header = meta_header
        self._render()

    def apply_theme(self, tokens: ThemeTokens) -> None:
        super().apply_theme(tokens)
        self._tokens = tokens
        if self._result is not None:
            self._render()
        else:
            self._restyle()

    def _restyle(self) -> None:
        t = self._tokens
        self.risk_badge.setStyleSheet(
            f"background-color: {t.subtle_bg}; color: {t.text_secondary}; "
            f"border: 1px solid {t.border_hairline}; border-radius: 14px; font-weight: 700; font-size: 12px; padding: 0 12px;"
        )
        self.score_label.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {t.text_primary}; background: transparent;"
        )

    def _render(self) -> None:
        if self._result is None:
            self._restyle()
            return
        t = self._tokens
        res = self._result
        score = max(0, min(100, int(res.get("risk_skoru", 0))))
        raw_level = str(res.get("risk_level") or res.get("durum") or "BILGI").upper()
        rstyle = risk_style_for(raw_level, t)

        self.risk_badge.setText(risk_level_label_tr(raw_level, lang=self._lang))
        self.risk_badge.setStyleSheet(
            f"background-color: {rstyle.bg}; color: {rstyle.fg}; "
            f"border: 1px solid {rstyle.border}; border-radius: 14px; font-weight: 700; font-size: 12px; padding: 0 12px;"
        )
        self.score_label.setText(f"{score}/100")
        self.score_label.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {rstyle.fg}; background: transparent;"
        )
        self.score_bar.setValue(score)
        self.score_bar.setStyleSheet(
            f"QProgressBar {{ background-color: {t.subtle_bg}; border-radius: 3px; border: 0; }}"
            f"QProgressBar::chunk {{ background-color: {rstyle.bar}; border-radius: 3px; }}"
        )

        raw_category = str(res.get("saldiri_kategorisi") or "Güvenlik Analizi")
        src_localized = localize_incident_source(raw_category, lang=self._lang)
        self.category_label.setText(localize_analysis_text(src_localized, lang=self._lang))
        method = str(res.get("analiz_yontemi") or "Yerel LM Studio modeli + deterministik ön tarama")
        self.method_label.setText(localize_analysis_text(method, lang=self._lang))

        # Allowlist / Spoof bypass banner
        is_en = self._lang == "en"
        if res.get("beyaz_liste"):
            matched = str(res.get("beyaz_liste_eslesmesi", ""))
            sender = str(res.get("gonderici", ""))
            sender_note = (f" · Sender: {sender}" if is_en else f" · Gönderici: {sender}") if sender else ""
            self.banner_frame.setObjectName("riskBanner")
            self.banner_frame.setStyleSheet(
                f"QFrame#riskBanner {{ background-color: {t.success_bg}; border: 1px solid {t.success_border}; border-radius: 10px; }}"
            )
            self.banner_label.setStyleSheet(f"color: {t.success_fg}; font-size: 12.5px; background: transparent;")
            if is_en:
                self.banner_label.setText(
                    f"Allowlist Match ({matched}{sender_note}): Message was not queued as an automatic alert; "
                    "technical analysis details are provided below for transparency."
                )
            else:
                self.banner_label.setText(
                    f"Beyaz Liste Eşleşmesi ({matched}{sender_note}): Mesaj otomatik uyarı kuyruğuna düşürülmedi; "
                    "teknik analiz detayları şeffaflık amacıyla aşağıda sunulmuştur."
                )
            self.banner_frame.show()
        elif res.get("beyaz_liste_engellendi_gerekce"):
            matched = str(res.get("beyaz_liste_eslesmesi", ""))
            reason = localize_analysis_text(str(res.get("beyaz_liste_engellendi_gerekce", "")), lang=self._lang)
            self.banner_frame.setObjectName("riskBanner")
            self.banner_frame.setStyleSheet(
                f"QFrame#riskBanner {{ background-color: {t.danger_bg}; border: 1px solid {t.danger_border}; border-radius: 10px; }}"
            )
            self.banner_label.setStyleSheet(f"color: {t.danger_fg}; font-size: 12.5px; background: transparent;")
            if is_en:
                self.banner_label.setText(
                    f"Allowlist Exemption Blocked ({matched}): {reason}. "
                    "Routed to the incident queue due to spoofing or malicious attachment risk."
                )
            else:
                self.banner_label.setText(
                    f"Beyaz Liste Muafiyeti Engellendi ({matched}): {reason}. "
                    "Sahtecilik veya zararlı ek riski nedeniyle olay kuyruğuna alındı."
                )
            self.banner_frame.show()
        else:
            self.banner_frame.hide()

        # Recommended action
        action = localize_analysis_text(str(res.get("onerilen_aksiyon") or "").strip(), lang=self._lang)
        if action:
            self.action_frame.setObjectName("actionCallout")
            self.action_frame.setStyleSheet(
                f"QFrame#actionCallout {{ background-color: {t.info_bg}; border: 1px solid {t.info_border}; border-radius: 10px; }}"
            )
            self.action_title.setStyleSheet(f"color: {t.info_fg}; font-size: 12px; font-weight: 700; background: transparent;")
            self.action_text.setStyleSheet(f"color: {t.text_primary}; font-size: 13px; background: transparent; padding-bottom: 2px;")
            self.action_text.setText(action)
            self.action_frame.show()
            self._sync_action_height()
        else:
            self.action_frame.hide()

        # Theme-synchronized zero-click HTML body (fully bilingual TR/EN)
        is_en = self._lang == "en"
        lbl_tech = "Technical Analysis:" if is_en else "Teknik Analiz:"
        lbl_tactics = "Detected Tactics:" if is_en else "Tespit Edilen Taktikler:"
        lbl_flags = "Local Prescan Findings:" if is_en else "Yerel Ön Tarama Bulguları:"
        lbl_breakdown = "Deterministic Risk Breakdown:" if is_en else "Deterministik Risk Kırılımı:"
        lbl_corr = "IOC & Incident Correlation (Contextual):" if is_en else "IOC & Olay Korelasyonu (Bağlamsal):"
        lbl_pts = "pts" if is_en else "puan"
        lbl_none = "Not specified" if is_en else "Belirtilmedi"
        lbl_no_flags = "No additional prescan warnings" if is_en else "Ek ön tarama uyarısı yok"

        tactics = res.get("tespit_edilen_taktikler") or []
        prescan_flags = (res.get("on_tarama") or {}).get("flags") or []
        breakdown = res.get("risk_breakdown") or (res.get("on_tarama") or {}).get("risk_breakdown") or []
        corr = res.get("ioc_korelasyon") or {}

        meta_html = (
            f"<p style='color:{t.text_muted};font-size:12px;margin:0 0 8px 0;'>{html.escape(self._meta_header)}</p>"
            if self._meta_header
            else ""
        )
        tactics_html = (
            " ".join(
                f"<span style='background:{t.subtle_bg};color:{t.text_primary};border:1px solid {t.border_hairline};"
                f"padding:2px 8px;border-radius:8px;font-size:12px;'>"
                f"{html.escape(localize_analysis_text(str(item), lang=self._lang))}</span>"
                for item in tactics
            )
            if tactics
            else f"<span style='color:{t.text_muted};'>{lbl_none}</span>"
        )
        flags_html = (
            "".join(
                f"<li style='margin-bottom:4px;'>{html.escape(localize_analysis_text(str(f), lang=self._lang))}</li>"
                for f in prescan_flags
            )
            or f"<li style='color:{t.text_muted};'>{lbl_no_flags}</li>"
        )
        breakdown_html = ""
        if breakdown:
            items = "".join(
                f"<li style='margin-bottom:4px;'><b>{int(b.get('points', 0)):+d} {lbl_pts}</b> · "
                f"{html.escape(localize_analysis_text(str(b.get('description_tr', b.get('code', ''))), lang=self._lang))}</li>"
                for b in breakdown[:10]
                if isinstance(b, dict)
            )
            if items:
                breakdown_html = f"<p style='margin:12px 0 4px 0;'><b>{lbl_breakdown}</b></p><ul style='margin:0 0 8px 18px;'>{items}</ul>"

        corr_html = ""
        if isinstance(corr, dict) and (corr.get("notes_tr") or corr.get("recurring_iocs")):
            c_notes = "".join(
                f"<li>{html.escape(localize_analysis_text(str(n), lang=self._lang))}</li>"
                for n in (corr.get("notes_tr") or [])
            )
            if c_notes:
                corr_html = f"<p style='margin:12px 0 4px 0;'><b>{lbl_corr}</b></p><ul style='margin:0 0 8px 18px;'>{c_notes}</ul>"

        tech_text = localize_analysis_text(defang_text(str(res.get("teknik_analiz", "—"))), lang=self._lang)
        body_html = (
            f"<div style='font-family:Segoe UI,sans-serif;font-size:13.5px;color:{t.text_primary};line-height:1.5;'>"
            f"{meta_html}"
            f"<p style='margin:0 0 10px 0;'><b>{lbl_tech}</b><br>{html.escape(tech_text)}</p>"
            f"<p style='margin:10px 0 6px 0;'><b>{lbl_tactics}</b><br>{tactics_html}</p>"
            f"<p style='margin:12px 0 4px 0;'><b>{lbl_flags}</b></p><ul style='margin:0 0 8px 18px;'>{flags_html}</ul>"
            f"{breakdown_html}"
            f"{corr_html}"
            f"</div>"
        )
        self.detail_browser.setHtml(body_html)
        if self._auto_expand:
            self._sync_auto_expand_height()


def format_cve_html_themed(cve: dict[str, Any], tokens: ThemeTokens, summary: dict[str, Any] | None = None) -> str:
    """Render theme-synchronized, zero-click safe HTML for a CVE record, NVD status, cache info, and Turkish summary."""
    t = tokens
    cve_id = str(cve.get("id") or "")
    cvss = cve.get("cvss") or {}
    score = cvss.get("score", "N/A")
    severity = cvss.get("severity") or "Belirtilmemiş"
    cvss_version = str(cvss.get("version") or "").strip()
    cvss_label = f"CVSS v{cvss_version}" if cvss_version else "CVSS"
    rstyle = risk_style_for(str(severity), t)
    record_status = str(cve.get("record_status") or "ACTIVE").upper()

    kev_listed = bool(cve.get("kev") or cve.get("kev_listed"))
    if kev_listed:
        kev_badge = (
            f"<span style='background:{t.danger_bg};color:{t.danger_fg};border:1px solid {t.danger_border};"
            f"padding:3px 9px;border-radius:8px;font-weight:700;font-size:12px;'>CISA KEV: AKTİF SÖMÜRÜ</span>"
        )
    else:
        kev_badge = (
            f"<span style='background:{t.subtle_bg};color:{t.text_secondary};"
            f"padding:3px 9px;border-radius:8px;font-size:12px;'>CISA KEV: Listede Yok</span>"
        )

    status_badge = ""
    status_callout = ""
    if record_status == "REJECTED":
        status_badge = (
            f" &nbsp; <span style='background:{t.subtle_bg};color:{t.text_secondary};border:1px solid {t.border_hairline};"
            f"padding:3px 9px;border-radius:8px;font-weight:700;font-size:12px;'>NVD: REDDEDİLDİ (REJECTED)</span>"
        )
        status_callout = (
            f"<div style='background:{t.warning_bg};color:{t.warning_fg};border:1px solid {t.warning_border};"
            f"padding:9px 12px;border-radius:8px;margin:8px 0;font-size:12.5px;'>"
            f"<b>NVD Kayıt Durumu — REDDEDİLDİ (REJECTED):</b> Bu CVE kaydı NVD tarafından iptal edilmiş veya "
            f"reddedilmiştir; geçerli bir güvenlik açığı olarak değerlendirilmez ve normal LLM risk özeti üretilmez.</div>"
        )
    elif record_status == "DISPUTED":
        status_badge = (
            f" &nbsp; <span style='background:{t.warning_bg};color:{t.warning_fg};border:1px solid {t.warning_border};"
            f"padding:3px 9px;border-radius:8px;font-weight:700;font-size:12px;'>NVD: TARTIŞMALI (DISPUTED)</span>"
        )
        status_callout = (
            f"<div style='background:{t.warning_bg};color:{t.warning_fg};border:1px solid {t.warning_border};"
            f"padding:9px 12px;border-radius:8px;margin:8px 0;font-size:12.5px;'>"
            f"<b>NVD Kayıt Durumu — TARTIŞMALI (DISPUTED):</b> Bu CVE kaydının geçerliliği veya etki kapsamı "
            f"NVD/üretici kaynakları arasında tartışmalıdır; aksiyon almadan önce üretici duyurusunu doğrulayın.</div>"
        )

    cache_callout = ""
    cached_at = str(cve.get("cached_at") or cve.get("retrieved_at") or "").strip()
    cached_disp = format_timestamp_tr(cached_at) if cached_at else "—"
    if cve.get("from_cache") and cve.get("is_stale"):
        cache_callout = (
            f"<div style='background:{t.warning_bg};color:{t.warning_fg};border:1px solid {t.warning_border};"
            f"padding:8px 10px;border-radius:8px;margin:8px 0;font-size:12.5px;'>"
            f"<b>Önbellek Uyarısı:</b> Bu kayıt yerel SQLite önbelleğinden gösterilmektedir (son güncelleme: "
            f"{html.escape(cached_disp)}) ve güncel canlı NVD verisi olmayabilir.</div>"
        )

    products = cve.get("affected_products") or []
    prod_items: list[str] = []
    for p in products[:6]:
        if isinstance(p, dict):
            pretty = format_cpe_label(p)
            raw_cpe = str(p.get("criteria") or "").strip()
            if pretty and pretty != raw_cpe:
                prod_items.append(
                    f"<li style='margin-bottom:3px;'><b>{html.escape(pretty)}</b> "
                    f"<span style='font-family:Cascadia Mono,Consolas,monospace;font-size:11px;color:{t.text_muted};'>"
                    f"({html.escape(elide_text(raw_cpe, 56))})</span></li>"
                )
            else:
                prod_items.append(
                    f"<li style='font-family:Cascadia Mono,Consolas,monospace;font-size:12px;'>{html.escape(elide_text(raw_cpe, 72))}</li>"
                )
    prod_html = "".join(prod_items) or f"<li style='color:{t.text_muted};'>NVD kaydında CPE belirtilmemiş</li>"

    kev_disclaimer = ""
    if kev_listed:
        kev_disclaimer = (
            f"<div style='background:{t.warning_bg};color:{t.warning_fg};border:1px solid {t.warning_border};"
            f"padding:8px 10px;border-radius:8px;margin:8px 0;font-size:12.5px;'>"
            f"<b>Bilgilendirme:</b> CISA KEV kaydı zafiyetin doğada aktif sömürüldüğünü gösterir; "
            f"tek başına bu cihazda zafiyet bulunduğunun kesin kanıtı değildir.</div>"
        )

    summary_html = ""
    eff_summary = summary or cve.get("turkish_summary")
    if isinstance(eff_summary, dict) and eff_summary:
        # Deterministic card header using verified NVD fields (CVE ID, CVSS, severity) — never from LLM.
        det_header = f"{cve_id} · {cvss_label}: {score} ({severity})"
        aciliyet_val = str(eff_summary.get("aciliyet") or "—")
        summary_html = (
            f"<div style='background:{t.info_bg};border:1px solid {t.info_border};padding:12px 14px;"
            f"border-radius:10px;margin-top:12px;'>"
            f"<p style='margin:0 0 6px 0;color:{t.info_fg};'><b>Türkçe Risk Özeti · {html.escape(det_header)}</b></p>"
            f"<p style='margin:0 0 4px 0;'><b>Aciliyet / Durum:</b> {html.escape(aciliyet_val)}</p>"
            f"<p style='margin:0 0 4px 0;'><b>Etkilenen Ürün:</b> {html.escape(str(eff_summary.get('etkilenen_urun', '—')))}</p>"
            f"<p style='margin:0 0 4px 0;'><b>Risk Özeti:</b> {html.escape(str(eff_summary.get('risk_ozeti', '—')))}</p>"
            f"<p style='margin:0;'><b>Yama Aksiyonu:</b> {html.escape(str(eff_summary.get('yama_aksiyonu', '—')))}</p>"
            f"</div>"
        )

    source_note = html.escape(str(cve.get("source") or "NVD API 2.0"))
    pub_date = html.escape(format_date_tr(str(cve.get("published") or "")))
    url_text = html.escape(elide_text(str(cve.get("url") or ""), 64))

    return (
        f"<div style='font-family:Segoe UI,sans-serif;font-size:13.5px;color:{t.text_primary};line-height:1.45;'>"
        f"<p style='margin:0 0 8px 0;'>"
        f"<b style='font-family:Cascadia Mono,Consolas,monospace;font-size:15px;'>{html.escape(cve_id)}</b> &nbsp; "
        f"<span style='background:{rstyle.bg};color:{rstyle.fg};border:1px solid {rstyle.border};"
        f"padding:3px 9px;border-radius:8px;font-weight:700;font-size:12px;'>"
        f"{html.escape(cvss_label)}: {html.escape(str(score))} ({html.escape(str(severity))})</span> &nbsp; {kev_badge}{status_badge}</p>"
        f"<p style='color:{t.text_muted};font-size:12px;margin:0 0 8px 0;'>"
        f"<b>Yayın:</b> {pub_date} · <b>Önbellek:</b> {html.escape(cached_disp)} · <b>Kaynak:</b> {source_note} · {url_text}</p>"
        f"{status_callout}"
        f"{cache_callout}"
        f"{kev_disclaimer}"
        f"<p style='margin:8px 0;'><b>Açıklama:</b><br>{html.escape(str(cve.get('description') or 'Açıklama yok.'))}</p>"
        f"<p style='margin:8px 0 4px 0;'><b>Etkilenen Ürünler:</b></p><ul style='margin:0 0 6px 18px;'>{prod_html}</ul>"
        f"{summary_html}"
        f"</div>"
    )


__all__ = ["RiskResultCard", "format_cve_html_themed"]
