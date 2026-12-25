"""Theme-aware modal dialogs for false-positive resolution and allowlist management."""
from __future__ import annotations

from typing import Callable
from urllib.parse import parse_qsl, urlsplit

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.ui.desktop.helpers import defang_text, format_timestamp_tr
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.data_table import KalkanTableWidget


def build_message_box(
    parent: QWidget | None,
    *,
    icon: QMessageBox.Icon,
    title: str,
    text: str,
    yes_no: bool = False,
) -> QMessageBox:
    """Create a QMessageBox with guaranteed Turkish button labels (Tamam / Evet / Hayır)."""
    box = QMessageBox(parent)
    box.setIcon(icon)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(text)
    if yes_no:
        yes_btn = box.addButton("Evet", QMessageBox.ButtonRole.YesRole)
        no_btn = box.addButton("Hayır", QMessageBox.ButtonRole.NoRole)
        box.setDefaultButton(no_btn)
        box._yes_button = yes_btn  # type: ignore[attr-defined]
        box._no_button = no_btn  # type: ignore[attr-defined]
    else:
        ok_btn = box.addButton("Tamam", QMessageBox.ButtonRole.AcceptRole)
        box.setDefaultButton(ok_btn)
        box._ok_button = ok_btn  # type: ignore[attr-defined]
    return box


def show_info_dialog(parent: QWidget | None, title: str, text: str) -> None:
    build_message_box(parent, icon=QMessageBox.Icon.Information, title=title, text=text).exec()


def show_warning_dialog(parent: QWidget | None, title: str, text: str) -> None:
    build_message_box(parent, icon=QMessageBox.Icon.Warning, title=title, text=text).exec()


def ask_yes_no_dialog(parent: QWidget | None, title: str, text: str) -> bool:
    box = build_message_box(parent, icon=QMessageBox.Icon.Question, title=title, text=text, yes_no=True)
    box.exec()
    return box.clickedButton() is getattr(box, "_yes_button", None)


class MarkSafeAllowlistDialog(QDialog):
    """Modal dialog to mark an alert/incident as False Positive and optionally allowlist sender/domain."""

    def __init__(
        self,
        *,
        source_label: str,
        suggested_sender: str,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Güvenli İşaretle / Beyaz Listeye Ekle")
        self.setMinimumWidth(520)

        suggested_domain = suggested_sender.rsplit("@", 1)[1] if "@" in suggested_sender else ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel("Yanlış Alarm ve Beyaz Liste İşlemi")
        title.setProperty("role", "card-title")
        layout.addWidget(title)

        info = QLabel(
            f"Seçili kayıt: {source_label}\n"
            "Bu kaydı yanlış alarm ('Yanlış Alarm / Güvenli') olarak kapatabilir ve gönderici "
            "e-posta/alan adını beyaz listeye ekleyebilirsiniz."
        )
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setProperty("role", "subtitle")
        info.setWordWrap(True)
        layout.addWidget(info)

        self.mark_safe_cb = QCheckBox("Seçili uyarıyı yanlış alarm (Güvenli) olarak kapat")
        self.mark_safe_cb.setChecked(True)
        layout.addWidget(self.mark_safe_cb)

        layout.addWidget(QLabel("Beyaz listeye eklenecek e-posta veya alan adı (isteğe bağlı):"))
        self.entry_input = QLineEdit(suggested_sender)
        self.entry_input.setPlaceholderText("ornek@kurum.com.tr veya kurum.com.tr")
        layout.addWidget(self.entry_input)

        if suggested_domain:
            domain_btn = QPushButton(f"Tüm alan adını kullan ({suggested_domain})")
            domain_btn.setProperty("variant", "ghost")
            domain_btn.clicked.connect(lambda: self.entry_input.setText(suggested_domain))
            layout.addWidget(domain_btn, alignment=Qt.AlignmentFlag.AlignLeft)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        cancel_btn = QPushButton("İptal")
        cancel_btn.clicked.connect(self.reject)
        save_btn = QPushButton("Uygula")
        save_btn.setProperty("variant", "primary")
        save_btn.clicked.connect(self.accept)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)

    @property
    def should_mark_safe(self) -> bool:
        return self.mark_safe_cb.isChecked()

    @property
    def allowlist_entry(self) -> str:
        return self.entry_input.text().strip()


class AllowlistManagerDialog(QDialog):
    """Modal dialog to view, add, and remove persisted allowlist entries."""

    def __init__(
        self,
        *,
        list_fn: Callable[[], list[dict]],
        add_fn: Callable[[str], tuple[bool, str]],
        remove_fn: Callable[[int], None],
        tokens: ThemeTokens = LIGHT_TOKENS,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self._list_fn = list_fn
        self._add_fn = add_fn
        self._remove_fn = remove_fn

        self.setWindowTitle("Beyaz Liste Yönetimi")
        self.setMinimumSize(580, 440)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel("Beyaz Liste Yönetimi")
        title.setProperty("role", "page-title")
        layout.addWidget(title)

        desc = QLabel(
            "Beyaz listedeki göndericiler şeffaf biçimde analiz edilir ancak otomatik uyarı kuyruğuna düşmez. "
            "SPF/DKIM/DMARC hatası, Reply-To uyuşmazlığı veya zararlı ek tespit edilirse muafiyet otomatik engellenir."
        )
        desc.setProperty("role", "subtitle")
        desc.setWordWrap(True)
        layout.addWidget(desc)

        add_row = QHBoxLayout()
        self.entry_edit = QLineEdit()
        self.entry_edit.setPlaceholderText("ornek@kurum.com.tr veya kurum.com.tr")
        add_btn = QPushButton("Ekle")
        add_btn.setProperty("variant", "primary")
        add_row.addWidget(self.entry_edit, 1)
        add_row.addWidget(add_btn)
        layout.addLayout(add_row)

        self.table = KalkanTableWidget(["E-posta / Alan Adı", "Eklenme Zamanı"])
        self.table.apply_theme(tokens)
        self.table.setColumnWidth(0, 320)
        layout.addWidget(self.table, 1)

        bottom = QHBoxLayout()
        del_btn = QPushButton("Seçili Kaydı Sil")
        del_btn.setProperty("variant", "danger")
        close_btn = QPushButton("Kapat")
        bottom.addWidget(del_btn)
        bottom.addStretch(1)
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

        add_btn.clicked.connect(self._handle_add)
        self.entry_edit.returnPressed.connect(self._handle_add)
        del_btn.clicked.connect(self._handle_delete)
        close_btn.clicked.connect(self.accept)

        self._refresh()

    def _refresh(self) -> None:
        self.table.setRowCount(0)
        for rec in self._list_fn():
            row = self.table.rowCount()
            self.table.insertRow(row)
            item = QTableWidgetItem(str(rec["entry"]))
            item.setData(Qt.ItemDataRole.UserRole, int(rec["id"]))
            self.table.setItem(row, 0, item)
            self.table.setItem(row, 1, QTableWidgetItem(format_timestamp_tr(str(rec.get("created_at", "")))))

    def _handle_add(self) -> None:
        raw = self.entry_edit.text().strip()
        if not raw:
            return
        try:
            is_new, normalized = self._add_fn(raw)
        except ValueError as exc:
            show_warning_dialog(self, "Geçersiz kayıt", str(exc))
            return
        self.entry_edit.clear()
        self._refresh()
        if not is_new:
            show_info_dialog(self, "Mevcut kayıt", f"'{normalized}' zaten beyaz listede kayıtlı.")

    def _handle_delete(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= self.table.rowCount():
            show_info_dialog(self, "Kayıt seçin", "Silmek için listeden bir beyaz liste kaydı seçin.")
            return
        item = self.table.item(row, 0)
        if item is None:
            return
        entry_id = int(item.data(Qt.ItemDataRole.UserRole))
        self._remove_fn(entry_id)
        self._refresh()


_IMPACT_SOURCE_OPTIONS: tuple[tuple[str, str], ...] = (
    ("MANUAL_INVENTORY_REVIEW", "Manuel Envanter / Sürüm İncelemesi (MANUAL_INVENTORY_REVIEW)"),
    ("PATCH_VERIFICATION", "Yama Durumu Doğrulaması (PATCH_VERIFICATION)"),
    ("ENDPOINT_SECURITY_REVIEW", "Uç Nokta Güvenlik İncelemesi (ENDPOINT_SECURITY_REVIEW)"),
    ("OTHER_ANALYST_EVIDENCE", "Diğer Analist Kanıtı (OTHER_ANALYST_EVIDENCE)"),
)

_IMPACT_RELATION_OPTIONS: tuple[tuple[str, str], ...] = (
    ("AFFECTED_SYSTEM", "Etkilenen Sistem (AFFECTED_SYSTEM)"),
    ("CONFIRMED_EXPLOIT", "Doğrulanmış İstismar (CONFIRMED_EXPLOIT)"),
)


class ConfirmSystemImpactDialog(QDialog):
    """Explicit analyst confirmation dialog for recording a verified CVE system impact link."""

    def __init__(
        self,
        *,
        incident_id: str,
        cve_choices: list[str],
        suggested_cve_id: str = "",
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Sistem Etkisi Doğrula (CVE)")
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        title = QLabel("Manuel CVE Sistem Etkisi Doğrulaması")
        title.setTextFormat(Qt.TextFormat.PlainText)
        title.setProperty("role", "card-title")
        layout.addWidget(title)

        info = QLabel(
            f"Seçili olay: {incident_id}\n"
            "Metinde CVE geçmesi (CVE_TEXT_MENTION) tek başına sistem etkisi kanıtı değildir. "
            "Yalnızca yerel kurulu yazılım veya yama durumunu bağımsız doğruladıktan sonra bu kaydı oluşturun."
        )
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setProperty("role", "subtitle")
        info.setWordWrap(True)
        layout.addWidget(info)

        cve_lbl = QLabel("Yerel önbellekteki CVE kimliği:")
        cve_lbl.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(cve_lbl)
        self.cve_combo = QComboBox()
        self.cve_combo.setEditable(True)
        unique_cves = sorted({c.strip().upper() for c in cve_choices if c and c.strip()})
        for cid in unique_cves:
            self.cve_combo.addItem(cid)
        if suggested_cve_id:
            clean_sug = suggested_cve_id.strip().upper()
            idx = self.cve_combo.findText(clean_sug)
            if idx >= 0:
                self.cve_combo.setCurrentIndex(idx)
            else:
                self.cve_combo.setEditText(clean_sug)
        self.cve_combo.currentTextChanged.connect(self._update_submit_state)
        layout.addWidget(self.cve_combo)

        rel_lbl = QLabel("İlişki türü:")
        rel_lbl.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(rel_lbl)
        self.relation_combo = QComboBox()
        for code, text in _IMPACT_RELATION_OPTIONS:
            self.relation_combo.addItem(text, code)
        layout.addWidget(self.relation_combo)

        src_lbl = QLabel("Doğrulama kaynak kategorisi:")
        src_lbl.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(src_lbl)
        self.source_combo = QComboBox()
        for code, text in _IMPACT_SOURCE_OPTIONS:
            self.source_combo.addItem(text, code)
        self.source_combo.currentIndexChanged.connect(self._update_submit_state)
        layout.addWidget(self.source_combo)

        self.source_detail_input = QLineEdit()
        self.source_detail_input.setPlaceholderText(
            "Kaynak ayrıntısı (OTHER_ANALYST_EVIDENCE seçildiğinde zorunlu)…"
        )
        self.source_detail_input.textChanged.connect(self._update_submit_state)
        layout.addWidget(self.source_detail_input)

        sum_lbl = QLabel("Kanıt açıklaması (en az 10 karakter, ör. yazılım adı ve gözlenen sürüm):")
        sum_lbl.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(sum_lbl)
        self.summary_input = QLineEdit()
        self.summary_input.setPlaceholderText("Örn: OpenSSL 3.0.12 sürümü sistem envanterinde doğrulandı.")
        self.summary_input.textChanged.connect(self._update_submit_state)
        layout.addWidget(self.summary_input)

        self.confirm_cb = QCheckBox(
            "Bu CVE'nin sistem veya olay üzerindeki etkisini bağımsız olarak doğruladım."
        )
        self.confirm_cb.setChecked(False)
        self.confirm_cb.toggled.connect(self._update_submit_state)
        layout.addWidget(self.confirm_cb)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        cancel_btn = QPushButton("İptal")
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton("Onayla ve Kaydet")
        self.save_btn.setProperty("variant", "primary")
        self.save_btn.clicked.connect(self.accept)
        self.save_btn.setEnabled(False)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        layout.addLayout(btn_row)

        self._update_submit_state()

    def _update_submit_state(self) -> None:
        cat = str(self.source_combo.currentData() or "")
        detail_ok = (cat != "OTHER_ANALYST_EVIDENCE") or bool(self.source_detail_input.text().strip())
        valid = (
            bool(self.cve_combo.currentText().strip())
            and len(self.summary_input.text().strip()) >= 10
            and detail_ok
            and self.confirm_cb.isChecked()
        )
        self.save_btn.setEnabled(valid)

    @property
    def selected_cve_id(self) -> str:
        return self.cve_combo.currentText().strip().upper()

    @property
    def selected_relation_type(self) -> str:
        return str(self.relation_combo.currentData() or "AFFECTED_SYSTEM")

    @property
    def selected_source_category(self) -> str:
        return str(self.source_combo.currentData() or "MANUAL_INVENTORY_REVIEW")

    @property
    def source_detail_text(self) -> str:
        return self.source_detail_input.text().strip()

    @property
    def evidence_summary_text(self) -> str:
        return self.summary_input.text().strip()

    @property
    def analyst_confirmed(self) -> bool:
        return self.confirm_cb.isChecked()


_SENSITIVE_URL_QUERY_KEYS: frozenset[str] = frozenset({
    "token",
    "access_token",
    "refresh_token",
    "reset_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "email",
    "mail",
    "session",
    "session_id",
    "auth",
    "jwt",
    "sig",
    "signature",
})


def _inspect_url_query_privacy(ioc_type: str, value_norm: str) -> tuple[bool, list[str]]:
    """Return `(has_query, sensitive_param_names)` without ever returning parameter values."""
    if (ioc_type or "").strip().lower() != "url":
        return False, []
    try:
        parsed = urlsplit(value_norm or "")
    except ValueError:
        return False, []
    if not parsed.query:
        return False, []
    sensitive_found: list[str] = []
    seen: set[str] = set()
    for raw_k, _raw_v in parse_qsl(parsed.query, keep_blank_values=True):
        k_norm = (raw_k or "").strip().lower()
        if not k_norm:
            continue
        if k_norm in _SENSITIVE_URL_QUERY_KEYS or any(
            kw in k_norm for kw in ("token", "secret", "password", "passwd", "api_key", "apikey", "session", "email")
        ):
            if k_norm not in seen:
                seen.add(k_norm)
                sensitive_found.append(k_norm)
    return True, sensitive_found


class ExternalLookupConsentDialog(QDialog):
    """Explicit per-IOC, per-provider user consent dialog required before any external reputation GET."""

    def __init__(
        self,
        *,
        ioc_type: str,
        value_norm: str,
        provider_name: str,
        target_host: str,
        has_fresh_cache: bool = False,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Harici İtibar Sorgusu Onayı")
        self.setModal(True)
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        intro = QLabel(
            "Aşağıdaki IOC değeri yalnızca onayınızla harici tehdit istihbaratı sağlayıcısına "
            "salt okunur HTTPS GET isteğiyle gönderilecektir."
        )
        intro.setTextFormat(Qt.TextFormat.PlainText)
        intro.setWordWrap(True)
        layout.addWidget(intro)

        self.details_label = QLabel(
            f"IOC Türü: {(ioc_type or '').upper()}\n"
            f"Gönderilecek IOC (Defanged): {defang_text(value_norm)}\n"
            f"Sağlayıcı: {provider_name}\n"
            f"Hedef Sunucu (HTTPS): {target_host}"
        )
        self.details_label.setTextFormat(Qt.TextFormat.PlainText)
        self.details_label.setWordWrap(True)
        layout.addWidget(self.details_label)

        privacy_lbl = QLabel(
            "Gizlilik Sınırı: Ham e-posta gövdesi, dosya içeriği, kişisel veriler ve API anahtarları "
            "URL'ye, günlüklere veya diğer servislere gönderilmez. Harici sonuç deterministik risk skorunu değiştirmez."
        )
        privacy_lbl.setTextFormat(Qt.TextFormat.PlainText)
        privacy_lbl.setWordWrap(True)
        privacy_lbl.setProperty("role", "subtitle")
        layout.addWidget(privacy_lbl)

        has_query, sensitive_keys = _inspect_url_query_privacy(ioc_type, value_norm)
        self.url_query_warning_label = QLabel("")
        self.url_query_warning_label.setTextFormat(Qt.TextFormat.PlainText)
        self.url_query_warning_label.setWordWrap(True)
        if sensitive_keys:
            keys_str = ", ".join(sensitive_keys[:8])
            self.url_query_warning_label.setText(
                f"DİKKAT — Hassas URL Parametresi Tespit Edildi ({keys_str}): "
                "Harici servise gönderilecek URL sorgu dizesi hassas bilgi içerebilir. "
                "Parametre değerleri güvenlik gereği uyarıda gösterilmemiştir; göndermeden önce kontrol edin."
            )
            layout.addWidget(self.url_query_warning_label)
        elif has_query:
            self.url_query_warning_label.setText(
                "Uyarı: Bu URL sorgu dizesi (?...) içeriyor. Harici servise gönderilecek URL hassas bilgi "
                "içerebileceğinden yalnızca gerekli durumlarda onay verin."
            )
            layout.addWidget(self.url_query_warning_label)
        else:
            self.url_query_warning_label.hide()

        self.cache_notice_label = QLabel("")
        self.cache_notice_label.setTextFormat(Qt.TextFormat.PlainText)
        self.cache_notice_label.setWordWrap(True)
        if has_fresh_cache:
            self.cache_notice_label.setText(
                "Not: Bu IOC için güncel yerel önbellek mevcut. Onay verirseniz dış servisten zorunlu yenileme (Force Refresh) yapılır."
            )
            layout.addWidget(self.cache_notice_label)
        else:
            self.cache_notice_label.hide()

        self.confirm_cb = QCheckBox(
            f"Bu IOC değerinin {provider_name} ({target_host}) servisine gönderilmesini açıkça onaylıyorum."
        )
        self.confirm_cb.setChecked(False)
        self.confirm_cb.toggled.connect(self._update_confirm_button)
        layout.addWidget(self.confirm_cb)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.cancel_btn = QPushButton("İptal")
        self.cancel_btn.clicked.connect(self.reject)
        self.confirm_btn = QPushButton("Onayla ve Sorgula")
        self.confirm_btn.setProperty("variant", "primary")
        self.confirm_btn.setEnabled(False)
        self.confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addWidget(self.confirm_btn)
        layout.addLayout(btn_row)

    def _update_confirm_button(self) -> None:
        self.confirm_btn.setEnabled(self.confirm_cb.isChecked())

    @property
    def user_consented(self) -> bool:
        return self.confirm_cb.isChecked()


class ThreatSourceApiKeyDialog(QDialog):
    """Masked API key management dialog backed strictly by Windows Credential Manager (keyring)."""

    def __init__(
        self,
        *,
        source_key: str,
        display_name: str,
        masked_hint: str,
        has_key: bool,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.source_key = source_key
        self._action: str = "cancel"
        self.setWindowTitle(f"API Anahtarı Yönetimi — {display_name}")
        self.setModal(True)
        self.setMinimumWidth(460)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        self.status_label = QLabel(f"Sağlayıcı: {display_name}\nMevcut Durum: {masked_hint}")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        info = QLabel(
            "API anahtarı yalnızca Windows Kimlik Bilgisi Yöneticisi'nde (keyring) saklanır; "
            "SQLite veritabanına, yapılandırma dosyalarına veya günlüklere yazılmaz."
        )
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        info.setProperty("role", "subtitle")
        layout.addWidget(info)

        self.key_input = QLineEdit()
        self.key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_input.setPlaceholderText("Yeni API anahtarını girin…")
        self.key_input.textChanged.connect(lambda txt: self.save_btn.setEnabled(bool(txt.strip())))
        layout.addWidget(self.key_input)

        btn_row = QHBoxLayout()
        self.delete_btn = QPushButton("Anahtarı Sil")
        self.delete_btn.setEnabled(bool(has_key))
        self.delete_btn.clicked.connect(self._on_delete)
        btn_row.addWidget(self.delete_btn)
        btn_row.addStretch(1)

        cancel_btn = QPushButton("Kapat")
        cancel_btn.clicked.connect(self.reject)
        self.save_btn = QPushButton("Anahtarı Kaydet")
        self.save_btn.setProperty("variant", "primary")
        self.save_btn.setEnabled(False)
        self.save_btn.clicked.connect(self._on_save)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(self.save_btn)
        layout.addLayout(btn_row)

    def _on_save(self) -> None:
        if self.key_input.text().strip():
            self._action = "save"
            self.accept()

    def _on_delete(self) -> None:
        self._action = "delete"
        self.accept()

    @property
    def chosen_action(self) -> str:
        return self._action

    @property
    def api_key_text(self) -> str:
        return self.key_input.text().strip()


__all__ = [
    "AllowlistManagerDialog",
    "ConfirmSystemImpactDialog",
    "ExternalLookupConsentDialog",
    "MarkSafeAllowlistDialog",
    "ThreatSourceApiKeyDialog",
    "ask_yes_no_dialog",
    "build_message_box",
    "show_info_dialog",
    "show_warning_dialog",
]
