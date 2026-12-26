"""Read-only multi-folder IMAP Email Scanning page with Windows Vault integration and scoped progress."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from kalkan_ai.email.email_connector import ImapConfig, PROVIDER_PRESETS
from kalkan_ai.ui.desktop.helpers import escape_qt_mnemonic
from kalkan_ai.ui.desktop.theme.icons import IconRegistry
from kalkan_ai.ui.desktop.theme.tokens import LIGHT_TOKENS, ThemeTokens
from kalkan_ai.ui.desktop.widgets.glass_surface import GlassCard


class EmailScanPage(QWidget):
    """Read-only TLS IMAP scanning interface with independent busy bar and clean form layout."""

    test_requested = Signal()
    scan_requested = Signal()
    forget_requested = Signal()
    auto_scan_toggled = Signal(bool)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._tokens = LIGHT_TOKENS

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 12, 28, 22)
        root.setSpacing(14)

        # Page Header
        self.title_label = QLabel("E-posta Tarama (Salt Okunur IMAP)")
        self.title_label.setProperty("role", "page-title")
        self.title_label.setWordWrap(True)
        root.addWidget(self.title_label)

        # Security Info Strip
        self.info_strip = QFrame()
        self.info_strip.setProperty("glass", "info-strip")
        is_l = QHBoxLayout(self.info_strip)
        is_l.setContentsMargins(14, 10, 14, 10)
        self.info_label = QLabel(
            "Salt okunur TLS IMAP (readonly=True · BODY.PEEK[]) · Çoklu klasör destekli (örn. INBOX, Junk). "
            "Ek dosyalar diske indirilmez/çalıştırılmaz; parola yalnızca Windows Kimlik Bilgisi Yöneticisi'nde saklanır."
        )
        self.info_label.setWordWrap(True)
        is_l.addWidget(self.info_label)
        root.addWidget(self.info_strip)

        # Form Card
        self.form_card = GlassCard(elevated=True)
        fc_l = QVBoxLayout(self.form_card)
        fc_l.setContentsMargins(20, 16, 20, 16)
        fc_l.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        self.provider_row_label = QLabel("Sağlayıcı:")
        self.imap_provider = QComboBox()
        self.imap_provider.setMinimumHeight(40)
        for preset_name in PROVIDER_PRESETS.keys():
            self.imap_provider.addItem(preset_name, preset_name)
        self.imap_provider.currentIndexChanged.connect(self._on_provider_index_changed)
        form.addRow(self.provider_row_label, self.imap_provider)

        host_row = QHBoxLayout()
        host_row.setSpacing(10)
        self.imap_host = QLineEdit("imap.gmail.com")
        self.imap_host.setMinimumHeight(40)
        self.imap_port = QSpinBox()
        self.imap_port.setRange(1, 65535)
        self.imap_port.setValue(993)
        self.imap_port.setFixedWidth(108)
        self.imap_port.setMinimumHeight(40)
        self.port_label = QLabel("Port:")
        host_row.addWidget(self.imap_host, 1)
        host_row.addWidget(self.port_label)
        host_row.addWidget(self.imap_port)
        self.server_row_label = QLabel("IMAP Sunucu:")
        form.addRow(self.server_row_label, host_row)

        cred_row = QHBoxLayout()
        cred_row.setSpacing(10)
        self.imap_user = QLineEdit()
        self.imap_user.setMinimumHeight(40)
        self.imap_user.setPlaceholderText("ornek@gmail.com")
        self.imap_password = QLineEdit()
        self.imap_password.setMinimumHeight(40)
        self.imap_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.imap_password.setPlaceholderText("Uygulama şifresi")
        self.password_label = QLabel("Şifre:")
        cred_row.addWidget(self.imap_user, 1)
        cred_row.addWidget(self.password_label)
        cred_row.addWidget(self.imap_password, 1)
        self.account_row_label = QLabel("Hesap:")
        form.addRow(self.account_row_label, cred_row)

        folder_row = QHBoxLayout()
        folder_row.setSpacing(10)
        self.imap_folder = QLineEdit("INBOX")
        self.imap_folder.setMinimumHeight(40)
        self.imap_folder.setPlaceholderText("Örn: INBOX, Junk")
        self.imap_folder.setToolTip("Virgülle ayırarak birden fazla klasör tarayabilirsiniz (örn: INBOX, Junk)")
        self.imap_limit = QSpinBox()
        self.imap_limit.setRange(1, 25)
        self.imap_limit.setValue(10)
        self.imap_limit.setFixedWidth(96)
        self.imap_limit.setMinimumHeight(40)
        self.limit_label = QLabel("Klasör başına son mesaj:")
        folder_row.addWidget(self.imap_folder, 1)
        folder_row.addWidget(self.limit_label)
        folder_row.addWidget(self.imap_limit)
        self.folders_row_label = QLabel("Klasör(ler):")
        form.addRow(self.folders_row_label, folder_row)

        fc_l.addLayout(form)

        # Options & Actions Row 1
        opts_row = QHBoxLayout()
        opts_row.setSpacing(16)
        self.imap_auto_check = QCheckBox("Otomatik tarama (5 dk)")
        self.imap_auto_check.toggled.connect(self.auto_scan_toggled.emit)
        opts_row.addWidget(self.imap_auto_check)
        self.imap_save_check = QCheckBox("Windows Kasası'nda sakla")
        opts_row.addWidget(self.imap_save_check)
        opts_row.addStretch(1)
        fc_l.addLayout(opts_row)

        # Action buttons row (clean, non-overflowing)
        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.scan_button = QPushButton("Klasörleri Tara (Salt Okunur)")
        self.scan_button.setProperty("variant", "primary")
        self.scan_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_button.setIconSize(QSize(15, 15))
        self.scan_button.clicked.connect(self.scan_requested.emit)
        actions.addWidget(self.scan_button)

        self.test_button = QPushButton("Bağlantıyı Test Et")
        self.test_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.test_button.clicked.connect(self.test_requested.emit)
        actions.addWidget(self.test_button)

        actions.addStretch(1)

        self.forget_button = QPushButton("Kayıtlı Bilgileri Sil")
        self.forget_button.setProperty("variant", "danger")
        self.forget_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.forget_button.clicked.connect(self.forget_requested.emit)
        actions.addWidget(self.forget_button)

        fc_l.addLayout(actions)

        # Scoped progress bar (visible right inside EmailScanPage!)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.hide()
        fc_l.addWidget(self.progress_bar)

        self.status_caption = QLabel("")
        self.status_caption.setTextFormat(Qt.TextFormat.PlainText)
        self.status_caption.setProperty("role", "caption")
        self.status_caption.setWordWrap(True)
        self.status_caption.hide()
        fc_l.addWidget(self.status_caption)

        root.addWidget(self.form_card)

        # Output Log Card
        self.output_card = GlassCard(elevated=True)
        oc_l = QVBoxLayout(self.output_card)
        oc_l.setContentsMargins(18, 14, 18, 14)
        oc_l.setSpacing(8)
        out_head = QHBoxLayout()
        self.output_title_label = QLabel("Tarama Özeti ve Bulgular")
        self.output_title_label.setProperty("role", "card-title")
        out_head.addWidget(self.output_title_label)
        out_head.addStretch(1)
        self.clear_output_button = QPushButton("Çıktıyı Temizle")
        self.clear_output_button.setProperty("variant", "ghost")
        self.clear_output_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_output_button.clicked.connect(lambda: self.scan_output.clear())
        out_head.addWidget(self.clear_output_button)
        oc_l.addLayout(out_head)

        self.scan_output = QPlainTextEdit()
        self.scan_output.setReadOnly(True)
        self.scan_output.setPlaceholderText("E-posta tarama özeti, klasör uyarıları ve şüpheli bulgular burada görünür.")
        oc_l.addWidget(self.scan_output, 1)
        root.addWidget(self.output_card, 1)

    def _on_provider_index_changed(self, idx: int) -> None:
        canon = str(self.imap_provider.itemData(idx) or self.imap_provider.itemText(idx))
        self._on_provider_changed(canon)

    def _on_provider_changed(self, name: str) -> None:
        canon = str(self.imap_provider.currentData() or name)
        host, port = PROVIDER_PRESETS.get(canon, PROVIDER_PRESETS.get(name, ("", 993)))
        if host:
            self.imap_host.setText(host)
        self.imap_port.setValue(port)

    def build_config(self) -> ImapConfig:
        return ImapConfig(
            host=self.imap_host.text().strip(),
            port=self.imap_port.value(),
            username=self.imap_user.text().strip(),
            password=self.imap_password.text(),
            folder=self.imap_folder.text().strip() or "INBOX",
            limit=self.imap_limit.value(),
        )

    def append_line(self, line: str) -> None:
        self.scan_output.appendPlainText(line)

    def set_busy(self, busy: bool, message: str = "") -> None:
        self.scan_button.setEnabled(not busy)
        self.test_button.setEnabled(not busy)
        if busy:
            self.progress_bar.show()
            if message:
                self.status_caption.setText(message)
                self.status_caption.show()
        else:
            self.progress_bar.hide()
            self.status_caption.hide()

    def retranslate_ui(self, i18n) -> None:
        self.title_label.setText(i18n.tr("email.title"))
        self.info_label.setText(i18n.tr("email.info_strip"))
        self.provider_row_label.setText(i18n.tr("email.label_provider"))
        provider_key_map = {
            "Gmail (Uygulama Şifresi)": "email.provider_gmail",
            "Özel IMAP Sunucusu": "email.provider_custom",
        }
        self.imap_provider.blockSignals(True)
        try:
            for idx in range(self.imap_provider.count()):
                canon = str(self.imap_provider.itemData(idx) or self.imap_provider.itemText(idx))
                loc_key = provider_key_map.get(canon)
                if loc_key:
                    self.imap_provider.setItemText(idx, i18n.tr(loc_key))
        finally:
            self.imap_provider.blockSignals(False)
        self.server_row_label.setText(i18n.tr("email.label_server"))
        self.port_label.setText(i18n.tr("email.label_port"))
        self.account_row_label.setText(i18n.tr("email.label_account"))
        self.password_label.setText(i18n.tr("email.label_password"))
        self.folders_row_label.setText(i18n.tr("email.label_folders"))
        self.limit_label.setText(i18n.tr("email.label_limit"))
        self.imap_user.setPlaceholderText(i18n.tr("email.placeholder_user"))
        self.imap_password.setPlaceholderText(i18n.tr("email.placeholder_password"))
        self.imap_folder.setPlaceholderText(i18n.tr("email.placeholder_folder"))
        self.imap_auto_check.setText(escape_qt_mnemonic(i18n.tr("email.check_auto")))
        self.imap_save_check.setText(escape_qt_mnemonic(i18n.tr("email.check_save")))
        self.scan_button.setText(escape_qt_mnemonic(i18n.tr("email.btn_scan")))
        self.test_button.setText(escape_qt_mnemonic(i18n.tr("email.btn_test")))
        self.forget_button.setText(escape_qt_mnemonic(i18n.tr("email.btn_forget")))
        self.output_title_label.setText(i18n.tr("email.output_title"))
        self.clear_output_button.setText(escape_qt_mnemonic(i18n.tr("email.btn_clear_output")))
        self.scan_output.setPlaceholderText(i18n.tr("email.output_placeholder"))

    def apply_theme(self, tokens: ThemeTokens) -> None:
        self._tokens = tokens
        self.form_card.apply_theme(tokens)
        self.output_card.apply_theme(tokens)
        self.info_label.setStyleSheet(f"color: {tokens.info_fg}; font-size: 12.5px; background: transparent;")
        self.scan_button.setIcon(IconRegistry.get("mail", color="#FFFFFF", size=15))


__all__ = ["EmailScanPage"]
