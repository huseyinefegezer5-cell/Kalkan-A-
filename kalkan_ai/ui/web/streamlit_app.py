"""Streamlit web interface aligned with Kalkan AI core sanitization, terminology, and local-only AI rules."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pandas as pd
import requests
import streamlit as st
from openai import APIConnectionError, APIStatusError

from kalkan_ai.core.sanitization import redact_sensitive_preview, redact_sensitive_text, sanitize_csv_cell
from kalkan_ai.ui.desktop.helpers import DEMOS
from security_engine import KalkanSecurityEngine

_RAW_BODY_KEYS = frozenset({
    "raw_body",
    "raw_text",
    "raw_message",
    "raw_content",
    "email_body",
    "message_body",
    "full_body",
    "body",
    "ham_govde",
    "ham_mesaj",
})

_CSV_COLUMNS = ("zaman", "modül", "özet", "durum")


def redact_export_value(value: Any) -> Any:
    """Recursively mask secrets/PII across any nested export structure and strip raw message bodies."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.strip().lower() in _RAW_BODY_KEYS:
                continue
            cleaned[key_str] = redact_export_value(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_export_value(item) for item in value]
    return redact_sensitive_text(str(value))


def build_streamlit_csv_bytes(logs: list[dict[str, Any]]) -> bytes:
    """Build PII-masked, CSV-formula-safe UTF-8-SIG bytes for Streamlit CSV download."""
    rows: list[dict[str, str]] = []
    for row in logs or []:
        if not isinstance(row, dict):
            continue
        safe_row: dict[str, str] = {}
        for col in _CSV_COLUMNS:
            raw_val = row.get(col, "")
            if raw_val is None:
                text_val = ""
            elif col == "özet":
                text_val = redact_sensitive_preview(str(raw_val), max_len=140)
            else:
                text_val = redact_sensitive_text(str(raw_val))
            safe_row[col] = sanitize_csv_cell(text_val)
        rows.append(safe_row)
    safe_csv_df = pd.DataFrame(rows, columns=list(_CSV_COLUMNS))
    return safe_csv_df.to_csv(index=False).encode("utf-8-sig")


def build_streamlit_json_bytes(logs: list[dict[str, Any]]) -> bytes:
    """Build recursively redacted UTF-8 JSON bytes for Streamlit JSON download (no raw bodies)."""
    sanitized_logs: list[dict[str, Any]] = []
    for row in logs or []:
        if not isinstance(row, dict):
            continue
        cleaned = redact_export_value(row)
        if isinstance(cleaned, dict) and "özet" in cleaned:
            cleaned["özet"] = redact_sensitive_preview(str(cleaned.get("özet") or ""), max_len=140)
        sanitized_logs.append(cleaned)
    return json.dumps(sanitized_logs, ensure_ascii=False, indent=2).encode("utf-8")


def render_streamlit_app() -> None:
    st.set_page_config(page_title="Kalkan AI | Yerel SOC", page_icon="🛡️", layout="wide")
    st.markdown(
        """
<style>
:root{color-scheme:light;--text-color:#0f172a;--background-color:#eef4ff;--secondary-background-color:#ffffff;--primary-color:#2563eb}
html,body,[data-testid="stAppViewContainer"],.stApp{background:linear-gradient(135deg,#eef4ff 0%,#e2ecff 52%,#eae4fb 100%)!important;color:#0f172a!important}
.block-container{padding-top:1.25rem;max-width:1320px}
[data-testid="stSidebar"]{background:rgba(249,251,255,.92);border-right:1px solid rgba(148,163,184,.28)}
.hero{display:flex;align-items:center;gap:1rem;padding:1.25rem 1.5rem;border:1px solid rgba(148,163,184,.28);border-radius:16px;background:rgba(255,255,255,.88);margin-bottom:1rem;box-shadow:0 6px 22px rgba(30,58,138,.08)}
.brandmark{display:grid;place-items:center;width:46px;height:46px;border-radius:12px;background:#2563eb;color:#ffffff;font-size:1.3rem;font-weight:800}
.hero h1{margin:.15rem 0;color:#0f172a;font-size:1.65rem}.hero p{color:#475569;margin:0}
</style>
<div class="hero"><div class="brandmark">K</div><div><h1>Mesaj ve Tehdit Analizi</h1><p>Şüpheli mesajları analiz edin, tehditleri değerlendirin ve güvenlik durumunu takip edin.</p></div></div>
""",
        unsafe_allow_html=True,
    )

    if "engine" not in st.session_state:
        st.session_state.engine = KalkanSecurityEngine()
    if "logs" not in st.session_state:
        st.session_state.logs = []
    if "high_risk_detections" not in st.session_state:
        st.session_state.high_risk_detections = 0
    engine = st.session_state.engine

    with st.sidebar:
        st.markdown("## Kalkan AI · Yerel SOC")
        online, active_model = engine.connection_status()
        st.markdown(f"**LM Studio:** {'Çevrimiçi' if online else 'Kapalı'}")
        st.caption(f"Model: `{active_model}`")
        if not online and engine.connection_error:
            st.caption(f"Bağlantı ayrıntısı: {engine.connection_error}")
        st.divider()
        st.metric("Oturum analizleri", len(st.session_state.logs))
        st.metric("Tespit edilen yüksek riskli tehditler", st.session_state.high_risk_detections)
        st.caption(
            "Metin analizi yalnızca yerel LM Studio sunucusuna gider. "
            "CVE/KEV aramaları yalnızca NVD ve CISA'nın herkese açık kaynaklarına bağlanır."
        )
        if st.button("Bağlantıyı yenile", use_container_width=True):
            st.rerun()

    def record(kind: str, subject: str, result: dict) -> None:
        if kind == "Oltalama" and result.get("durum") == "TEHLIKELI":
            st.session_state.high_risk_detections += 1
        st.session_state.logs.insert(
            0,
            {
                "zaman": datetime.now().astimezone().isoformat(timespec="seconds"),
                "modül": kind,
                "özet": redact_sensitive_preview(subject, max_len=140),
                "durum": result.get("durum", result.get("aciliyet", "Analiz edildi")),
                "sonuç": redact_export_value(result),
            },
        )

    def show_error(exc: Exception) -> None:
        if isinstance(exc, APIConnectionError):
            st.error(f"LM Studio API'sine ({engine.BASE_URL}) bağlanılamadı: {exc}")
        elif isinstance(exc, APIStatusError):
            st.error(f"LM Studio API hatası ({getattr(exc, 'status_code', 'bilinmiyor')}): {exc}")
        elif isinstance(exc, requests.RequestException):
            st.error(f"Kaynağa erişilemedi: {exc}")
        else:
            st.error(str(exc))

    tab_phish, tab_intel, tab_logs = st.tabs(["Mesaj Analizi", "CVE Tehdit İstihbaratı", "SOC Günlüğü"])
    with tab_phish:
        st.subheader("Çok katmanlı mesaj analizi")
        cols = st.columns(len(DEMOS))
        for col, (name, demo) in zip(cols, DEMOS.items()):
            if col.button(name, use_container_width=True):
                st.session_state.message_input = demo
        message = st.text_area(
            "İncelenecek SMS, e-posta veya mesaj",
            key="message_input",
            height=175,
            placeholder="Mesajı buraya yapıştırın…",
        )
        if st.button("Mesajı analiz et", type="primary", disabled=not bool(message.strip())):
            with st.spinner("Yerel model analiz ediyor…"):
                try:
                    result = engine.analyze_message(message)
                    record("Oltalama", message, result)
                    st.session_state.last_phish = result
                except Exception as exc:
                    show_error(exc)
        result = st.session_state.get("last_phish")
        if result:
            status = result["durum"]
            st.markdown(f"### {status} · Risk {result['risk_skoru']}/100")
            a, b = st.columns(2)
            a.write("**Kategori:** " + result["saldiri_kategorisi"])
            a.write("**Taktikler:** " + (", ".join(result["tespit_edilen_taktikler"]) or "Yok"))
            b.write("**Teknik analiz:** " + result["teknik_analiz"])
            b.write("**Önerilen aksiyon:** " + result["onerilen_aksiyon"])
            if result.get("on_tarama", {}).get("flags"):
                st.warning("Ön tarama: " + " · ".join(result["on_tarama"]["flags"]))

    with tab_intel:
        st.subheader("NVD 2.0 + CISA KEV")
        st.caption("Arama yalnızca NVD ve CISA'nın herkese açık tehdit istihbaratı servislerine istek gönderir.")
        with st.form("cve_search"):
            c1, c2, c3 = st.columns([3, 1, 1])
            keyword = c1.text_input("Ürün / anahtar kelime", placeholder="VMware, Windows, Python…")
            latest = c2.checkbox("Son 30 gün")
            limit = c3.selectbox("Kayıt sayısı", [10, 15, 25, 50], index=1)
            search = st.form_submit_button("CVE ara", type="primary")
        if search:
            with st.spinner("NVD ve CISA kaynakları sorgulanıyor…"):
                try:
                    st.session_state.cves = engine.fetch_cves(keyword, limit, latest)
                    st.session_state.cve_summaries = {}
                except Exception as exc:
                    show_error(exc)
        for i, cve in enumerate(st.session_state.get("cves", [])):
            cvss = cve.get("cvss") or {}
            title = f"{'KEV · ' if cve.get('kev') else ''}{cve['id']} · CVSS {cvss.get('score', 'N/A')} · {cve.get('published', '')[:10]}"
            with st.expander(title):
                st.write(cve.get("description") or "Açıklama yok.")
                if cve.get("kev"):
                    st.error(
                        f"CISA KEV: Aktif sömürülen açık (tek başına cihazda kesin zafiyet kanıtı değildir) — "
                        f"son tarih {cve['kev'].get('dueDate', 'belirtilmemiş')}."
                    )
                if st.button("Türkçe risk özeti", key=f"cve_{i}"):
                    try:
                        summary = engine.summarize_vulnerability(cve)
                        st.session_state.cve_summaries[cve["id"]] = summary
                        record("CVE", cve["id"], summary)
                    except Exception as exc:
                        show_error(exc)
                summary = st.session_state.get("cve_summaries", {}).get(cve["id"])
                if summary:
                    st.write(f"**Aciliyet:** {summary['aciliyet']} · **Etkilenen ürün:** {summary['etkilenen_urun']}")
                    st.write(f"**Risk:** {summary['risk_ozeti']}")
                    st.write(f"**Yama aksiyonu:** {summary['yama_aksiyonu']}")

    with tab_logs:
        st.subheader("Canlı analiz günlüğü")
        logs = st.session_state.logs
        if logs:
            st.dataframe(
                pd.DataFrame([{k: row[k] for k in ("zaman", "modül", "özet", "durum")} for row in logs]),
                use_container_width=True,
                hide_index=True,
            )
            c1, c2, _ = st.columns([1, 1, 4])
            c1.download_button(
                "CSV indir",
                build_streamlit_csv_bytes(logs),
                "kalkan-soc-log.csv",
                "text/csv",
                use_container_width=True,
            )
            c2.download_button(
                "JSON indir",
                build_streamlit_json_bytes(logs),
                "kalkan-soc-log.json",
                "application/json",
                use_container_width=True,
            )
        else:
            st.info("Bu oturumda henüz analiz kaydı yok.")


__all__ = [
    "build_streamlit_csv_bytes",
    "build_streamlit_json_bytes",
    "redact_export_value",
    "render_streamlit_app",
    "sanitize_csv_cell",
]
