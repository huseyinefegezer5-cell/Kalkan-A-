"""Deterministic phishing, smishing, BEC, URL/lookalike, IOC, header, and attachment screening engine."""
from __future__ import annotations

import re
from typing import Any

from kalkan_ai.core.schemas import RiskFactor
from kalkan_ai.email.email_analyzer import analyze_email_headers
from kalkan_ai.engines.attachment_analyzer import (
    DANGEROUS_ATTACHMENT_EXTENSIONS,
    parse_attachment_audits,
)
from kalkan_ai.engines.clickfix_normalizer import analyze_clickfix
from kalkan_ai.engines.ioc_engine import IocEngine
from kalkan_ai.engines.prompt_injection import analyze_prompt_injection
from kalkan_ai.engines.risk_scoring import RiskScoringEngine
from kalkan_ai.engines.url_analyzer import (
    MAX_URL_ANALYZE_CHARS,
    BrandSpec as _BrandSpec,
    UrlAnalyzer,
    damerau_levenshtein,
    fold_turkish,
    is_ip_literal,
    split_host_parts,
    visual_skeleton,
)

_TR_PHONE_RE = re.compile(
    r"(?<!\d)(?:(?:\+?90[\s.-]*)?0?[\s.-]*(?:212|216|224|232|242|262|312|322|332|352|422|850|5\d{2})"
    r"[\s.-]*\d{3}[\s.-]*\d{2}[\s.-]*\d{2}|444[\s.-]*\d[\s.-]*\d{3})(?!\d)"
)


class PhishingEngine:
    """Deterministic multi-layer phishing, smishing, BEC, URL/IOC, and header screening engine (zero network)."""

    URL_RE = UrlAnalyzer.URL_RE
    SUSPICIOUS_TLDS = UrlAnalyzer.SUSPICIOUS_TLDS
    URL_SHORTENERS = UrlAnalyzer.URL_SHORTENERS
    PROTECTED_BRAND_DOMAINS = UrlAnalyzer.PROTECTED_BRAND_DOMAINS
    TRUSTED_DOMAINS = UrlAnalyzer.TRUSTED_DOMAINS
    OFFICIAL_BRAND_SIBLINGS = UrlAnalyzer.OFFICIAL_BRAND_SIBLINGS
    DANGEROUS_ATTACHMENT_EXTS = set(DANGEROUS_ATTACHMENT_EXTENSIONS)
    _BRAND_SPECS = UrlAnalyzer.BRAND_SPECS

    URGENCY = (
        "hemen", "acil", "son dakika", "24 saat", "hesabınız kapanacak", "derhal",
        "urgent", "immediately", "verify now", "suspended", "son uyarı",
        "son gün", "son işlem günü", "gün sonunda silinecek", "2 saat içinde", "1 saat içinde",
    )
    CREDENTIAL_BAIT = (
        "şifrenizi", "şifreni", "şifrenizin süresi", "şifreniz bugün", "oturumunuzun süresi", "parolanızı",
        "oturum açın", "hesabınızı doğrulayın", "hesabını doğrula", "kimliğinizi doğrulayın",
        "kimlik doğrulaması gerekiyor", "kimlik doğrulama gerekiyor", "kimlik doğrulaması istiyor",
        "yeniden doğrulanması gerekiyor", "doğrulama gerekiyor", "hesabınıza erişim",
        "banka hesabı", "bank account", "password reset", "verify your account",
        "confirm your identity", "sms kodu", "sms kodunu", "doğrulama kodu", "doğrulama kodunu",
        "onay kodu", "teslimat kodu", "teslimat kodunu", "kart bilgilerinizi", "kartı bilgilerinizi",
        "kartınızı doğrulayın", "kart doğrulaması", "fatura bilgilerinizi", "kimlik bilgilerinizi",
        "ücret iadesi", "vergi iadesi", "vergi iadeniz", "prim iadesi", "prim iadenizi",
        "aidat iadesi", "kart aidatı", "chip-para", "para puan", "puanlarınız", "nakde çevir",
        "e-devlet şifrenizi", "edevlet girişi", "e-devlet girişi", "maaş bordronuzu indirmek",
        "ödeme yapın", "ödeme bağlantısı", "ödeyin", "dekont",
        "dosya kapatma masrafı", "dosyası kapatma masrafı", "harç", "icra işlemi", "borcunuz",
    )
    ACCOUNT_THREAT_TERMS = (
        "askıya", "bloke", "donduruldu", "kısıtlandı", "kapatılacak", "kapatılacaktır",
        "silinecektir", "sıfırlanacaktır", "kotanız", "devre dışı", "süresi doldu", "süresi dolmuştur",
        "cezai işlem", "olağandışı giriş", "yurt dışından giriş", "şüpheli işlem", "icra takibi",
        "haciz", "çekim talebi", "kilitlendi", "kilitlenecek",
    )
    LEGAL_FEE_TERMS = (
        "dosya kapatma masrafı", "dosyası kapatma masrafı", "mahkeme dosyası", "mahkeme dosyanız",
        "icra işlemi", "icra dosyası", "icra dosyanız", "dosya harcı",
        "uzlaştırma dosyası", "uzlaştırma dosyanız", "uzlaşma dosyası", "ceza dosyası",
        "e-tebligat", "hukuk bürosu", "hukuk büromuzu",
    )
    SMS_PHISH_LURES = (
        "adres eksikliği", "adres hatası", "adresinizi güncelleyin", "adresinizi qr kodla",
        "adres güncelle", "teslim edilemedi", "dağıtıma çıkmadı", "dağıtıma çıkarılamadı",
        "dağıtılamadı", "şubede bekliyor", "gümrükte takıldı", "gümrükte bekliyor",
        "gümrük vergisi", "teslimat ücreti", "teslimat bedeli", "işlem bedeli", "işlem ücretini",
        "tekrar dağıtım", "paket iade edilecek", "paketiniz iade edilecek", "evde bulunamadığınız",
        "geçiş ihlali", "köprü geçiş", "otoyol geçiş", "hgs/eds", "plakanıza kesilen",
        "gecikme zammı", "uzlaştırma", "uzlaşma kapsamındaki", "icraya verilecek",
        "dava dosyası", "puanlarınız bugün silinecek", "chip-para", "aidat iadesi",
        "blokenizi kaldırmak",
    )
    CALLBACK_DIRECTIVES = (
        "arayın", "arayınız", "irtibata geçin", "iletişime geçin",
        "geri dönüş yapın", "çağrı merkezimizi", "büromuzu arayın", "hukuk büromuzu",
    )
    RISKY_ACTIONS = (
        "bana ilet", "bana gönder", "iletebilir misin", "açıp", "indirip paylaş",
        "bilgilerini gir", "kodları gönder", "kodları e-posta", "e-postala", "satın al",
        "arama yapma", "havale et", "hesaba aktar", "ödeme talimatını", "ödemeyi yönlendir",
        "yeni hesaba yönlendir", "yeni iban'a yönlendir", "iban'a gönder",
        "hesaba yönlendir", "hesap bilgilerini güncelle",
    )
    BEC_TERMS = ("hediye kartı", "hediye kartları", "gift card", "yeni iban", "banka hesabını değiştirdik", "kodları gönder")
    BANK_CHANGE_TERMS = (
        "iban güncellendi", "yeni hesap bilgileri", "tedarikçi hesabı", "tedarikçi banka hesabı",
        "banka bilgileri değişti", "banka hesabı değişti", "ödeme hesabı güncellendi",
        "önceki iban geçersiz", "yeni iban", "ödemeyi yeni hesaba",
    )
    PRESSURE_SECRECY = (
        "gizli tut", "aramayın", "arayamazsın", "kimseye söyleme",
        "telefonla teyit etmeyin", "telefonla teyit etme", "telefonla doğrulamayın",
        "tedarikçiyi aramadan", "dışarıyla paylaşma", "ekip dışına çıkarma",
        "sadece e-posta", "confidential",
    )
    SAFE_VERIFICATION_CONTEXT = (
        "bağımsız teyit", "bağımsız doğrula", "kayıtlı telefon", "kayıtlı telefon ile teyit",
        "iki kişiyle doğrulayın", "ikinci bir çalışanla teyit", "iki kişinin onayını",
        "bilinen telefon numarasından teyit", "transferden önce", "ödeme yapmadan önce",
        "değiştirmeden önce",
    )
    SALE_BAIT = (
        "piyasa değerinin çok altında", "yarı fiyatına", "piyasa fiyatının altında",
        "ödül kazandınız", "çekilişi kazandınız", "sıfır faizli kredi",
    )
    DIRECT_TRANSFER = (
        "doğrudan banka hesabına", "iban'a gönder", "ibana gönder", "iban’a yapın", "iban'a yapın",
        "havale yapın", "kapora gönderin", "ön ödeme gönderin", "ücreti havale edin",
    )
    SECRET_CREDENTIAL_TERMS = (
        "şifrenizi", "şifreni", "parolanızı", "parolanı", "sms kodu", "sms kodunu",
        "doğrulama kodu", "doğrulama kodunu", "onay kodu", "onay kodunu",
        "kart bilgilerinizi", "kartı bilgilerinizi", "kimlik bilgilerinizi",
        "e-devlet şifrenizi", "tek kullanımlık kod", "otp kodu",
    )
    IMPERSONATION_TERMS = (
        "bt destek", "it destek", "bilgi işlem", "bilgi islem", "sistem yöneticisi",
        "sistem yoneticisi", "yardım masası", "yardim masasi", "insan kaynakları",
        "insan kaynaklari", "finans ekibi", "muhasebe ekibi", "genel müdür",
        "genel mudur", "müdürünüz", "mudurunuz", "yöneticiniz", "yoneticiniz",
        "güvenlik ekibi", "guvenlik ekibi", "banka görevlisi", "banka gorevlisi",
        "müşteri temsilcisi", "musteri temsilcisi",
    )
    SHARE_CREDENTIAL_ACTIONS = (
        "paylaşır mısın", "paylasir misin", "paylaşır mısınız", "paylasir misiniz",
        "paylaşın", "paylasin", "paylaşabilir misin", "paylasabilir misin",
        "iletebilir misin", "iletebilir misiniz", "bana ilet", "bana gönder",
        "gönderir misin", "gonderir misin", "gönderir misiniz", "gonderir misiniz",
        "yazıp gönder", "yazip gonder", "bana söyle", "bana soyle",
        "hemen bildir", "yanıtlayarak gönder", "yanitlayarak gonder",
    )
    NEGATED_SHARE_WARNINGS = (
        "kimseyle paylaşmayın", "kimseyle paylasmayin", "kimseyle paylaşmayınız",
        "kimseyle paylasmayiniz", "paylaşmayın", "paylasmayin", "paylaşmayınız",
        "göndermeyin", "gondermeyin", "göndermeyiniz", "iletmeyin", "iletmeyiniz",
        "vermeyin", "vermeyiniz", "asla paylaşma", "asla paylasma",
    )

    def __init__(
        self,
        risk_engine: RiskScoringEngine | None = None,
        url_analyzer: UrlAnalyzer | None = None,
        ioc_engine: IocEngine | None = None,
    ):
        self.risk_engine = risk_engine or RiskScoringEngine()
        self.url_analyzer = url_analyzer or UrlAnalyzer()
        self.ioc_engine = ioc_engine or IocEngine(url_analyzer=self.url_analyzer)

    @classmethod
    def normalize_defanged_text(cls, text: str) -> tuple[str, bool]:
        """Delegate defanged URL normalization to single-source UrlAnalyzer."""
        return UrlAnalyzer.normalize_defanged_text(text)

    @classmethod
    def is_official_domain(cls, host: str) -> bool:
        return UrlAnalyzer.is_official_domain(host)

    @classmethod
    def detect_lookalike_brand(cls, host: str) -> str | None:
        return UrlAnalyzer.detect_lookalike_brand(host)

    def prescan(self, text: str) -> dict[str, Any]:
        """Run deterministic multi-layer screening and return transparent score + risk breakdown."""
        bounded_text = text[:MAX_URL_ANALYZE_CHARS]
        body_text, attachment_findings, flags, dangerous_attachment, double_extension_attachment = (
            parse_attachment_audits(bounded_text)
        )
        url_result = self.url_analyzer.analyze_text(body_text)
        clickfix_result = analyze_clickfix(body_text)
        ioc_result = self.ioc_engine.extract(bounded_text, url_analysis=url_result)

        normalized_body = url_result.normalized_text
        defanged_url = url_result.defanged_url
        urls = list(url_result.urls)
        flags.extend(url_result.flags)
        suspicious_domain = url_result.suspicious_domain
        deceptive_url = url_result.deceptive_url
        shortened_url = url_result.shortened_url
        punycode_url = url_result.punycode_url
        lookalike_domain = url_result.lookalike_domain
        lookalike_matches = list(url_result.lookalike_matches)
        untrusted_url_count = url_result.untrusted_url_count
        suspicious_subdomain = url_result.suspicious_subdomain

        std_lower, tr_lower = fold_turkish(normalized_body)

        def _match_terms(terms: tuple[str, ...]) -> list[str]:
            return [term for term in terms if term in std_lower or term in tr_lower]

        found_urgency = _match_terms(self.URGENCY)
        found_credential_bait = _match_terms(self.CREDENTIAL_BAIT)
        found_account_threat = _match_terms(self.ACCOUNT_THREAT_TERMS)
        found_legal_fee = _match_terms(self.LEGAL_FEE_TERMS)
        found_sms_lures = _match_terms(self.SMS_PHISH_LURES)
        found_callback_directives = _match_terms(self.CALLBACK_DIRECTIVES)
        has_phone_number = bool(_TR_PHONE_RE.search(normalized_body))
        found_risky_actions = _match_terms(self.RISKY_ACTIONS)
        found_bec_terms = _match_terms(self.BEC_TERMS)
        found_bank_change = _match_terms(self.BANK_CHANGE_TERMS)
        found_secrecy = _match_terms(self.PRESSURE_SECRECY)
        found_safe_verification = _match_terms(self.SAFE_VERIFICATION_CONTEXT)
        found_sale_bait = _match_terms(self.SALE_BAIT)
        found_transfer = _match_terms(self.DIRECT_TRANSFER)
        found_secret_credentials = _match_terms(self.SECRET_CREDENTIAL_TERMS)
        found_impersonation = _match_terms(self.IMPERSONATION_TERMS)
        found_share_actions = _match_terms(self.SHARE_CREDENTIAL_ACTIONS)
        has_negated_share_warning = bool(_match_terms(self.NEGATED_SHARE_WARNINGS))

        has_untrusted_url = untrusted_url_count > 0

        header_info = analyze_email_headers(body_text)
        header_smuggling = bool(header_info["header_smuggling"])
        reply_to_mismatch = bool(header_info["reply_to_mismatch"])
        auth_header_fail = bool(header_info["auth_header_fail"])
        flags.extend(header_info["flags"])

        # Safe verification context is strictly blocked whenever active threat signals exist.
        has_active_non_injection_signals = bool(
            urls
            or dangerous_attachment
            or clickfix_result.detected
            or auth_header_fail
            or reply_to_mismatch
            or header_smuggling
            or found_credential_bait
            or found_account_threat
            or found_legal_fee
            or found_sms_lures
            or found_secrecy
            or (found_sale_bait and found_transfer)
        )
        callback_trap = bool(
            has_phone_number
            and found_callback_directives
            and (found_legal_fee or found_account_threat or found_sms_lures)
            and not (found_safe_verification and not has_active_non_injection_signals)
        )

        inj = analyze_prompt_injection(
            bounded_text,
            std_lower,
            tr_lower,
            has_other_risk_signals=(has_active_non_injection_signals or callback_trap),
        )
        found_injection = inj["matches"]
        has_tag_escape = bool(inj["has_tag_escape"])
        verdict_override_injection = bool(inj["verdict_override"])
        contextual_injection = bool(inj["contextual_injection"])

        safe_verification_applicable = bool(
            found_safe_verification
            and not has_active_non_injection_signals
            and not found_injection
        )

        if found_urgency:
            flags.append("Aciliyet/baskı dili: " + ", ".join(found_urgency[:5]))
        if clickfix_result.detected:
            flags.extend(clickfix_result.flags_tr)
        if found_injection:
            flags.append("Prompt injection imzası: " + ", ".join(found_injection[:5]))
        if has_untrusted_url and found_credential_bait:
            flags.append("Bağlantıyla birlikte hesap/ödeme bilgisi talebi: " + ", ".join(found_credential_bait[:5]))
        if has_untrusted_url and found_account_threat:
            flags.append("Hesap kısıtlama/ceza tehdidi ve bağlantı bir arada: " + ", ".join(found_account_threat[:3]))
        if has_untrusted_url and found_legal_fee:
            flags.append("Hukuki dosya/harç ödeme talebi bağlantıyla birlikte: " + ", ".join(found_legal_fee[:3]))
        if has_untrusted_url and found_sms_lures:
            flags.append("Türkiye SMS oltalama tuzağı kalıbı ve bağlantı: " + ", ".join(found_sms_lures[:4]))
        if callback_trap:
            flags.append("Sahte hukuki/banka tehdidiyle telefon geri arama tuzağı (vishing/smishing)")
        if found_bec_terms and not safe_verification_applicable:
            flags.append("Kurumsal ödeme/hediye kartı dolandırıcılığı işaretleri: " + ", ".join(found_bec_terms[:4]))
        if found_sale_bait and found_transfer:
            flags.append("Şüpheli kampanya/ödül vaadiyle doğrudan havale talebi")
        if found_bank_change and found_risky_actions and not safe_verification_applicable:
            flags.append("Tedarikçi/banka ödeme bilgisi değişikliği ve işlem talebi")
        if found_secrecy and (found_bank_change or found_bec_terms):
            flags.append("Bağımsız doğrulamayı engelleyen gizlilik/baskı ifadesi")

        unsolicited_linkless_auth = bool(
            not urls
            and not safe_verification_applicable
            and any(
                term in std_lower or term in tr_lower
                for term in (
                    "kimlik doğrulaması gerekiyor",
                    "kimlik doğrulaması istiyor",
                    "yeniden doğrulanması gerekiyor",
                )
            )
        )
        if unsolicited_linkless_auth:
            flags.append("Doğrulanmamış kimlik doğrulama/oturum yenileme talebi")

        linkless_credential_harvest = bool(
            not urls
            and not safe_verification_applicable
            and not contextual_injection
            and not has_negated_share_warning
            and found_secret_credentials
            and (found_risky_actions or found_share_actions)
        )
        linkless_social_pressure = bool(
            linkless_credential_harvest
            and (found_account_threat or found_urgency or found_impersonation or found_secrecy)
        )
        linkless_impersonation_pressure = bool(
            not urls
            and not safe_verification_applicable
            and not contextual_injection
            and not has_negated_share_warning
            and not linkless_credential_harvest
            and found_impersonation
            and (found_account_threat or found_urgency)
            and (found_risky_actions or found_share_actions)
        )
        if linkless_credential_harvest:
            flags.append(
                "Bağlantısız sosyal mühendislik ile şifre/doğrulama kodu paylaşım talebi: "
                + ", ".join(found_secret_credentials[:3])
            )
        if linkless_impersonation_pressure:
            flags.append(
                "Yetkili/BT kimliğine bürünme ve baskılı işlem talebi: "
                + ", ".join(found_impersonation[:2])
            )

        edevlet_password_phish = bool(
            has_untrusted_url
            and any(t in std_lower or t in tr_lower for t in ("e-devlet şifrenizi", "edevlet şifrenizi"))
        )

        # Build explicit, explainable RiskFactor list for the central RiskScoringEngine.
        factors: list[RiskFactor] = []

        def _add(code: str, desc: str, pts: int, category: str) -> None:
            factors.append(RiskFactor(code=code, description_tr=desc, points=pts, category=category))

        if found_injection:
            if contextual_injection:
                _add("contextual_injection", "Eğitim/farkındalık bağlamında prompt injection örneği", 15, "injection")
            elif has_tag_escape or verdict_override_injection:
                _add("active_prompt_injection", "Aktif prompt injection / sınır kaçışı veya karar manipülasyonu girişimi", 65, "injection")
            else:
                _add("prompt_injection", "Prompt injection imzası tespit edildi", 45, "injection")
        if found_urgency:
            _add("urgency_pressure", "Aciliyet veya zaman baskısı dili", 15, "heuristic")
        if suspicious_domain:
            _add("suspicious_tld", "Şüpheli alan adı uzantısı tespit edildi", 35, "url")
        if deceptive_url:
            _add("deceptive_url", "Yanıltıcı URL yapısı (IP/kullanıcı bilgisi/Unicode-Punycode)", 35, "url")
        if lookalike_domain:
            _add("lookalike_domain", f"Marka taklidi (lookalike) alan adı: {', '.join(lookalike_matches[:2])}", 45, "url")
        if suspicious_subdomain and not lookalike_domain:
            _add("suspicious_subdomain", "Şüpheli çoklu giriş/doğrulama alt alan adı yapısı", 30, "url")
        if shortened_url:
            _add("shortened_url", "Kısaltılmış URL (hedef adres gizli)", 25, "url")
        if dangerous_attachment:
            _add("dangerous_attachment", "Tehlikeli uzantılı veya zararlı MIME türünde e-posta eki", 65, "attachment")
        if double_extension_attachment:
            _add("double_extension_attachment", "Çift uzantılı yanıltıcı ek dosya adı", 15, "attachment")
        if has_untrusted_url and found_credential_bait:
            _add("url_credential_bait", "Güvenilmeyen bağlantıyla birlikte kimlik/kart/ödeme bilgisi talebi", 25, "phishing")
        if has_untrusted_url and found_account_threat:
            _add("url_account_threat", "Güvenilmeyen bağlantıyla birlikte hesap kısıtlama/ceza tehdidi", 25, "phishing")
        if has_untrusted_url and found_credential_bait and found_account_threat:
            _add("url_credential_and_threat", "Hesap tehdidi ile kimlik bilgisinin aynı bağlantıda birleşmesi", 15, "phishing")
        if edevlet_password_phish:
            _add("edevlet_password_phish", "Güvenilmeyen bağlantıda e-Devlet şifresi talebi", 35, "smishing")
        if has_untrusted_url and found_legal_fee:
            _add("url_legal_fee", "Güvenilmeyen bağlantıyla hukuki dosya/harç ödeme talebi", 30, "smishing")
        if has_untrusted_url and found_sms_lures:
            _add("url_sms_lure", "Türkiye SMS oltalama tuzağı kalıbı ve güvenilmeyen bağlantı", 35, "smishing")
        if callback_trap:
            _add("callback_trap", "Sahte hukuki/banka tehdidiyle telefon geri arama (vishing) tuzağı", 65, "smishing")
        if unsolicited_linkless_auth:
            _add("unsolicited_auth", "Doğrulanmamış kimlik doğrulama/oturum yenileme talebi", 25, "heuristic")
        if linkless_credential_harvest:
            _add(
                "linkless_credential_harvest",
                "Bağlantısız sosyal mühendislik ile şifre/doğrulama kodu/kart bilgisi talebi",
                40,
                "social_engineering",
            )
        if linkless_social_pressure:
            _add(
                "linkless_social_engineering_pressure",
                "Yetkili/BT kimliğine bürünme, hesap tehdidi veya aciliyet baskısı eşlik ediyor",
                25,
                "social_engineering",
            )
        if linkless_impersonation_pressure:
            _add(
                "linkless_impersonation_pressure",
                "Yetkili/BT kimliğine bürünme ile acil/baskılı işlem talebi",
                35,
                "social_engineering",
            )
        if found_urgency and found_risky_actions:
            _add("urgent_risky_action", "Aciliyet baskısıyla riskli işlem talebi", 20, "bec")
        if found_urgency and found_bec_terms and found_risky_actions:
            _add("urgent_bec_action", "Acil kurumsal ödeme/hediye kartı dolandırıcılığı (BEC) kalıbı", 45, "bec")
        if found_bec_terms and found_secrecy:
            _add("bec_secrecy", "BEC talebinde gizlilik/doğrulama engelleme baskısı", 40, "bec")
        if found_bec_terms and found_risky_actions:
            _add("bec_action", "Kurumsal ödeme/hediye kartı işlem talebi", 25, "bec")
        if found_sale_bait and found_transfer:
            _add("sale_bait_transfer", "Şüpheli ödül/kampanya vaadiyle doğrudan havale talebi", 65, "phishing")
        if found_bank_change and found_risky_actions:
            _add("bank_change_action", "Banka/IBAN değişikliği ve ödeme yönlendirme talebi", 45, "bec")
        if found_bank_change and found_secrecy:
            _add("bank_change_secrecy", "Banka/IBAN değişikliğinde bağımsız doğrulamayı engelleme", 45, "bec")
        if found_bank_change and found_urgency:
            _add("bank_change_urgency", "Acil banka/IBAN değişikliği baskısı", 20, "bec")
        if found_secrecy and (found_bank_change or found_bec_terms):
            _add("secrecy_pressure", "Gizlilik baskısı ile doğrulamayı atlatma girişimi", 20, "bec")
        if found_bank_change and found_risky_actions and found_secrecy:
            _add("bank_change_triple_combo", "IBAN değişikliği + işlem talebi + gizlilik kombinasyonu", 20, "bec")
        if header_smuggling:
            _add("header_smuggling", "Çoklu gönderici (From) başlığı / başlık kaçakçılığı", 35, "header")
        if reply_to_mismatch:
            _add("reply_to_mismatch", "From ve Reply-To alan adları uyuşmuyor", 25, "header")
        if auth_header_fail:
            _add("auth_header_fail", "E-posta SPF/DKIM/DMARC doğrulaması başarısız", 25, "header")
        if urls and not suspicious_domain and not deceptive_url and not shortened_url and not lookalike_domain and not suspicious_subdomain:
            _add("neutral_url_present", "Mesajda harici bağlantı bulunuyor (bilgilendirme)", 5, "url")
        if (suspicious_domain or lookalike_domain or suspicious_subdomain) and found_urgency:
            _add("domain_and_urgency_combo", "Şüpheli/taklit alan adı ile aciliyet dili bir arada", 20, "phishing")
        if has_untrusted_url and found_credential_bait and found_urgency:
            _add("url_credential_urgency_combo", "Güvenilmeyen bağlantı + kimlik talebi + aciliyet kombinasyonu", 20, "phishing")
        if clickfix_result.detected:
            _add(
                "clickfix_or_obfuscated_exec",
                "; ".join(clickfix_result.flags_tr[:2]),
                clickfix_result.risk_points,
                "clickfix",
            )

        scored = self.risk_engine.score_factors(
            factors,
            safe_verification_deduction=75 if safe_verification_applicable else 0,
        )

        return {
            "urls": urls,
            "flags": flags,
            "defanged_url": defanged_url,
            "injection_detected": bool(found_injection),
            "urgency_detected": bool(found_urgency),
            "credential_bait_detected": bool(found_credential_bait),
            "credential_bait_matches": found_credential_bait[:5],
            "risky_actions_detected": found_risky_actions[:5],
            "contextual_injection": contextual_injection,
            "bec_terms_detected": found_bec_terms[:5],
            "bank_change_detected": found_bank_change[:5],
            "secrecy_pressure_detected": found_secrecy[:5],
            "safe_verification_context": found_safe_verification[:5],
            "sale_bait_detected": found_sale_bait[:5],
            "direct_transfer_detected": found_transfer[:5],
            "sms_phish_lures": found_sms_lures[:5],
            "callback_trap": callback_trap,
            "suspicious_domain": suspicious_domain,
            "deceptive_url": deceptive_url,
            "shortened_url": shortened_url,
            "punycode_url": punycode_url,
            "lookalike_domain": lookalike_domain,
            "lookalike_matches": lookalike_matches,
            "suspicious_subdomain": suspicious_subdomain,
            "dangerous_attachment": dangerous_attachment,
            "double_extension_attachment": double_extension_attachment,
            "attachments": attachment_findings,
            "header_smuggling": header_smuggling,
            "reply_to_mismatch": reply_to_mismatch,
            "auth_header_fail": auth_header_fail,
            "obfuscated_ip_detected": url_result.obfuscated_ip_detected,
            "invalid_ip_detected": url_result.invalid_ip_detected,
            "clickfix_detected": clickfix_result.detected,
            "clickfix_findings": clickfix_result.to_dict(),
            "url_findings": [f.to_dict() for f in url_result.findings],
            "iocs": ioc_result.to_summary_dict(),
            "risk_score": scored["risk_score"],
            "risk_level": scored["risk_level"],
            "risk_label": scored["risk_label"],
            "risk_breakdown": scored["risk_breakdown"],
        }
