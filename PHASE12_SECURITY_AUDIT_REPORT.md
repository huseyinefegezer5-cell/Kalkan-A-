# KALKAN AI — PHASE 12 GÜVENLİK, VERİ GİZLİLİĞİ VE PAKETLEME DENETİM RAPORU

**Tarih:** 2026-12-24  
**Kapsam:** Dalga 2 (7 güvenlik & veri gizliliği alanı) + Dalga 3–5 ek bulguları  
**Durum:** `VERIFIED` (Dalga 2: 4 P1 bulgu dar yama ile giderildi ve 10/10 güvenlik testiyle doğrulandı; 4 P2/P3 bulgu kod değiştirmeden raporlandı)

---

## 1. İncelenen 7 Güvenlik Alanı Özeti

| # | Alan | İncelenen Dosyalar | P0 | P1 (Düzeltildi) | P2/P3 (Raporlandı) | Sonuç |
|---|---|---|---:|---:|---:|---|
| 1 | SQL Injection, dinamik SQL, migration & transaction güvenliği | `database/connection.py`, `database/migrations/*.py`, `database/repositories/*.py` | 0 | 0 | 1 (P3) | `VERIFIED` |
| 2 | CSV formül enjeksiyonu (`=`, `+`, `-`, `@`, `\t`, `\r`) | `core/sanitization.py`, `services/reporting_service.py`, `ui/web/streamlit_app.py` | 0 | 0 | 0 | `VERIFIED` |
| 3 | Path traversal, dosya boyutu/uzantı & ek dosya güvenliği | `email/message_ingestion.py`, `engines/attachment_analyzer.py`, `core/config.py` | 0 | 0 | 1 (P2) | `VERIFIED` |
| 4 | PySide6 & Streamlit XSS / HTML enjeksiyonu | `ui/desktop/widgets/risk_card.py`, `glass_surface.py`, `pages/assistant_page.py`, `ui/web/streamlit_app.py` | 0 | **1** | 1 (P2) | `VERIFIED` |
| 5 | İstem dışı HTTP / DNS / SSRF / Redirect bağlantısı | `engines/url_analyzer.py`, `engines/phishing_engine.py`, `intelligence/nvd_client.py`, `intelligence/cisa_kev_client.py`, `ai/local_llm.py` | 0 | **1** | 1 (P3) | `VERIFIED` |
| 6 | Parola, OTP, IMAP, API anahtarı ve PII sızıntısı | `core/sanitization.py`, `core/logging.py`, `email/email_connector.py`, `database/repositories/analysis_repo.py`, `ui/web/streamlit_app.py` | 0 | **2** | 0 | `VERIFIED` |
| 7 | Windows envanteri `subprocess` güvenliği | `endpoint/system_inventory.py`, `endpoint/windows_security.py` | 0 | 0 | 0 | `VERIFIED` |

---

## 2. Doğrulanmış ve Dar Yama ile Giderilmiş P1 Bulguları

### W2-01 (P1) — NVD ve CISA KEV İstemcilerinde HTTP 3xx Yönlendirme Takibi (SSRF Allowlist Aşımı & `apiKey` Sızıntısı)
- **Dosya / Satır:** `kalkan_ai/intelligence/nvd_client.py:277-286`, `kalkan_ai/intelligence/cisa_kev_client.py:137-139`
- **Teknik Açıklama:** Başlangıç URL'si `ALLOWED_NVD_HOSTS` (`services.nvd.nist.gov`) ve `ALLOWED_KEV_HOSTS` (`www.cisa.gov`) ile doğrulansa da `requests.Session.get()` çağrılarında `allow_redirects=False` belirtilmemişti. `requests` varsayılan olarak 3xx yönlendirmelerini izler ve yalnızca `Authorization` başlığını sıyırır; özel `apiKey` başlığını (`nvd_client.py:279`) yönlendirilen hedefe iletebilir.
- **Tekrarlanma Koşulu:** NVD veya CISA yanıtı HTTP `301`/`302` ve farklı bir hosta `Location` döndürdüğünde.
- **Etki:** İzinli alan adı politikasının aşılması (SSRF) ve `NVD_API_KEY` başlığının üçüncü taraf sunucuya sızması riski.
- **Yapılan Dar Değişiklik:** Her iki istemcide `allow_redirects=False` zorunlu kılındı ve `300 <= status_code < 400` yanıtları açık `NvdApiError` / `CisaKevApiError` ile reddedildi (hata mesajında URL veya anahtar sızdırılmaz).
- **Doğrulama Sonucu:** `test_w2_01_nvd_client_disables_redirects_and_rejects_3xx` ve `test_w2_01_cisa_kev_client_disables_redirects_and_rejects_3xx` yama öncesi **FAIL**, yama sonrası **PASS**.
- **Kalan Risk:** Düşük. NVD veya CISA ileride kendi içinde meşru bir kalıcı URL taşıması yaparsa istemci açık hata vererek kullanıcıyı uyarır ve yerel önbelleğe güvenli şekilde döner.

### W2-02 (P1) — PySide6 Dinamik `QLabel` Bileşenlerinde `AutoText` Kaynaklı RichText/HTML Enjeksiyonu
- **Dosya / Satır:** `kalkan_ai/ui/desktop/widgets/risk_card.py:51,69,74,100,197-198`, `kalkan_ai/ui/desktop/pages/assistant_page.py:110,118`
- **Teknik Açıklama:** `SafeTextView` (`QTextBrowser`) güvenli biçimde `html.escape` + `setOpenExternalLinks(False)` + `setSource` kilidine sahipken, dinamik veya model kaynaklı metinleri gösteren `QLabel` bileşenleri (`banner_label`, `category_label`, `method_label`, `action_text`, `meta_label`, `guard_label`) Qt varsayılanı `Qt.TextFormat.AutoText` ile çalışıyordu. HTML etiketi içeren güvenilmeyen metinler Qt tarafından RichText olarak yorumlanabiliyordu.
- **Tekrarlanma Koşulu:** Prompt injection veya e-posta verisi üzerinden `<b>`, `<a href=...>`, `<img src=...>` içeren bir metnin `saldiri_kategorisi`, `onerilen_aksiyon` veya banner alanına yansıması.
- **Etki:** Arayüz manipülasyonu / sahte biçimlendirme ve RichText HTML ayrıştırma riski.
- **Yapılan Dar Değişiklik:** Söz konusu 6 dinamik `QLabel` üzerinde `setTextFormat(Qt.TextFormat.PlainText)` açıkça tanımlandı; `risk_card.py:197-198`'deki gereksiz `html.escape` çift kaçışı temizlendi.
- **Doğrulama Sonucu:** `test_w2_02_pyside6_dynamic_labels_enforce_plaintext_format` yama öncesi **FAIL**, yama sonrası **PASS**.
- **Kalan Risk:** Çok düşük. `SafeTextView` sıfır-tıklama kilidi ve `html.escape` korunmaktadır.

### W2-03 (P1) — Streamlit Oturum Günlüğünde ve CSV/JSON Dışa Aktarımında Ham PII Sızıntısı
- **Dosya / Satır:** `kalkan_ai/ui/web/streamlit_app.py:12,68`
- **Teknik Açıklama:** Masaüstü SQLite katmanı `redact_sensitive_preview()` ile IBAN, kart, telefon, TCKN ve e-posta maskelemesi uygularken, ikincil Streamlit arayüzündeki `record()` fonksiyonu `"özet": subject[:140]` değerini ham olarak oturum günlüğüne yazıyor ve CSV/JSON dışa aktarımına yansıtıyordu.
- **Tekrarlanma Koşulu:** Streamlit arayüzünde IBAN, TCKN, kart numarası, parola veya OTP içeren bir mesaj analiz edilip CSV/JSON indirildiğinde.
- **Etki:** Dışa aktarılan raporlarda maskelenmemiş hassas kişisel veri / kimlik bilgisi sızıntısı.
- **Yapılan Dar Değişiklik:** `streamlit_app.py` içinde `redact_sensitive_preview(subject, max_len=140)` kullanıldı.
- **Doğrulama Sonucu:** `test_w2_03_streamlit_source_uses_redact_sensitive_preview_for_logs` yama öncesi **FAIL**, yama sonrası **PASS**.
- **Kalan Risk:** Düşük. `sonuç` JSON alanında deterministik bayraklar ve teknik analiz bulunur; raw mesaj gövdesi saklanmaz.

### W2-04 (P1) — `redact_sensitive_preview()` Fonksiyonunda OTP, Parola, Bearer Token ve API Anahtarı Maskeleme Eksikliği
- **Dosya / Satır:** `kalkan_ai/core/sanitization.py:16,47-59`
- **Teknik Açıklama:** `analyses.redacted_preview` ve `incidents.summary` alanlarını üreten `redact_sensitive_preview()` fonksiyonu IBAN, kart, telefon, TCKN ve e-postayı maskeliyordu; ancak açıkça yazılmış `OTP / doğrulama kodu`, `Bearer <token>`, `api_key=...` ve `parola:/password:/şifre:` değerlerini maskelemeden SQLite önizlemesine bırakabiliyordu.
- **Tekrarlanma Koşulu:** "Doğrulama kodu: 482910" veya "Authorization: Bearer sk_live_..." veya "parola: Secret123" içeren bir mesaj analiz edildiğinde.
- **Etki:** Yerel SQLite önizleme satırlarında hassas kimlik doğrulama bilgilerinin açık metin kalması.
- **Yapılan Dar Değişiklik:** `_BEARER_RE`, `_APIKEY_KV_RE`, `_PASSWORD_KV_RE` ve `_OTP_CODE_RE` sınırlı kalıpları `redact_sensitive_preview()` içine eklendi (`[SECRET-MASKED]`, `[OTP-MASKED]`).
- **Doğrulama Sonucu:** `test_w2_04_redact_sensitive_preview_masks_otp_passwords_and_tokens` yama öncesi **FAIL**, yama sonrası **PASS**.
- **Kalan Risk:** Düşük. Bağlamsız çıplak 6 haneli sayılar (ör. sipariş/kargo numarası) yanlışlıkla bozulmaz; yalnızca açık OTP/kod etiketi taşıyan değerler maskelenir.

---

## 3. Kod Değiştirilmeden Raporlanan P2 / P3 Bulguları

| ID | Öncelik | Dosya / Satır | Teknik Açıklama | Etki & Öneri |
|---|---|---|---|---|
| **W2-05** | **P2** | `kalkan_ai/email/message_ingestion.py:182-186` | `extract_message()` uzantı ve 2 MB boyut kontrolü yapıyor ancak `file_path.is_file()` kontrolü yapmadığı için `.eml` adlı bir dizin/bozuk sembolik bağ verilirse `ValueError` yerine `OSError`/`IsADirectoryError` fırlatabilir. | Güvenlik sınırı aşımı yok (yalnızca yerel seçilen dosyalar okunur); PHASE 14'te `if not file_path.is_file(): raise ValueError(...)` eklenmesi önerilir. |
| **W2-06** | **P2** | `kalkan_ai/ui/web/streamlit_app.py:110-115,152-154` | Streamlit `unsafe_allow_html=False` ile ham HTML'yi engeller; ancak `st.write()` Markdown link sözdizimini (`[tıkla](http://...)`) tıklanabilir bağlantıya çevirebilir. | PySide6 ana ürünü etkilenmez (`SafeTextView` kilitli). Streamlit ikincil arayüzünde metinlerin `defang_text()` ile sunulması önerilir. |
| **W2-07** | **P3** | `kalkan_ai/database/repositories/cve_repo.py:118` | Genel anahtar kelime aramasında `LIKE ?` parametreli çalışır (SQLi yok), ancak kullanıcı `%` veya `_` girerse SQLite joker karakteri olarak değerlendirilir. | Güvenlik açığı değildir; yalnızca arama hassasiyeti notudur (`ESCAPE '\'` ile iyileştirilebilir). |
| **W2-08** | **P3** | `kalkan_ai/ai/local_llm.py:107` | `LocalLMStudioClient._raw_chat()` yalnızca localhost/özel ağa kilitlidir (`_ensure_local_lm_studio_url`), ancak `self.http.post()` çağrısında `allow_redirects=False` açıkça geçilmemiştir. | Yalnızca yerel sunucuya istek gittiği için risk düşüktür; savunma derinliği için ileride eklenebilir. |

---

## 4. Temiz Doğrulanan Güvenlik Kontrolleri (Açık Tespit Edilmedi)

1. **SQL Injection & Migration Güvenliği (`VERIFIED`):** `kalkan_ai/database/` altındaki tüm 108 `execute()` çağrısı incelendi; tüm kullanıcı girdileri `?` yer tutucularıyla bağlıdır. Dinamik tablo/sütun adları yalnızca sabit kod içi demetlerden veya `sqlite_master`'dan çift tırnak kaçışıyla gelir. `executescript()` hiçbir yerde kullanılmaz.
2. **CSV Formül Enjeksiyonu (`VERIFIED`):** `sanitize_csv_cell()` (`sanitization.py:19-26`), `=`, `+`, `-`, `@`, `\t`, `\r` öneklerini ve baştaki boşluk sonrası formül karakterlerini tek tırnak (`'`) ile etkisizleştirir; `ReportingService` ve Streamlit CSV çıktılarında eksiksiz kullanılır.
3. **Çevrimdışı URL/E-posta Analizi (`VERIFIED`):** `PhishingEngine` ve `UrlAnalyzer` sıfır DNS, sıfır socket, sıfır HTTP çağrısı yapar (`test_url_and_phishing_analysis_make_zero_network_or_dns_calls` ile doğrulandı).
4. **Ek Dosya & Path Traversal (`VERIFIED`):** `audit_mime_attachment()` (`attachment_analyzer.py:43-92`) ekleri diske yazmaz, açmaz ve çalıştırmaz; `..\..\` yol geçişlerini dosya adından sıyırarak yalnızca bellek içi SHA-256 ve uzantı denetimi yapar.
5. **Windows Envanter `subprocess` Güvenliği (`VERIFIED`):** `run_allowlisted_powershell()` (`system_inventory.py:153-230`) yalnızca 5 sabit salt okunur komut kimliğini kabul eder (`ALLOWED_READONLY_PS_COMMANDS`), `shell=False` kullanır, kullanıcı girdisi birleştirmez, zaman aşımı ve bayt sınırı uygular.
6. **IMAP Kimlik Bilgisi Güvenliği (`VERIFIED`):** `email_connector.py` yalnızca `IMAP4_SSL` + `readonly=True` + `BODY.PEEK[]` kullanır, parolayı Windows Credential Manager (`keyring`) içinde saklar ve hata mesajlarında `redact_credentials()` uygular.

---

## 5. Dalga 3 Ek Güvenlik Bulgusu (LLM JSON Ayrıştırıcı DoS)

### W3-01 (P1) — `clean_json()` İçinde Sınırsız `{` Tarama ve Boyut Sınırı Eksikliği (O(N²) CPU DoS / `RecursionError`)
- **Dosya / Satır:** `kalkan_ai/ai/response_validator.py:118-138`
- **Teknik Açıklama:** `clean_json()` gelen LLM yanıtında üst boyut sınırı uygulamıyor, her `{` karakterinde `text[match.start():]` dilimi kopyalayıp `decoder.raw_decode()` çağırıyor ve derin iç içe nesnelerde `RecursionError` yakalamıyordu.
- **Tekrarlanma Koşulu:** Modelin 50 KB (`{"a":` × 10.000) veya 200 KB bozuk/tekrarlı JSON üretmesi durumunda tek çağrı **1.937 sn** O(N²) CPU harcadı (`test_oversized_and_pathological_brace_json_fails_fast` ilk koşuda **FAIL**).
- **Etki:** Bozuk/devasa LLM çıktısında iş parçacığı donması veya `RecursionError` çökmesi.
- **Yapılan Dar Değişiklik:** `MAX_LLM_JSON_CHARS = 100_000` boyut sınırı, sıfır kopyalı `decoder.raw_decode(text, match.start())`, `MAX_JSON_BRACE_PROBES = 64` deneme sınırı ve `RecursionError` yakalama eklendi.
- **Doğrulama Sonucu:** Yama sonrası `test_oversized_and_pathological_brace_json_fails_fast` dahil 5/5 Wave 3 testi **PASS** (`0.713s` toplam).
- **Kalan Risk:** Çok düşük. Geçerli JSON çıktıları normal 700 token sınırında 100 KB'nin çok altındadır.

---

## 6. Dalga 5 Statik Paketleme ve Dağıtım Denetimi (Salt Okunur)

Setup.exe ve Portable EXE **çalıştırılmamıştır** (`NOT RUN`). Denetim yalnızca kaynak/spec/installer/hash dosyalarının statik incelemesiyle gerçekleştirilmiştir:

1. **Sürüm ve Metaveri Tutarlılığı (`VERIFIED`):**
   - `main_window.py:88-89`: `APP_USER_MODEL_ID = "KalkanAI.LocalSOC.Desktop"`, `APP_VERSION = "1.0.1"`.
   - `installer/KalkanAI.iss:8,17,45`: `MyAppVersion="1.0.1"`, `MyAppUserModelId="KalkanAI.LocalSOC.Desktop"`, `VersionInfoVersion=1.0.1.0`, `PrivilegesRequired=lowest` (yönetici izni gerektirmez).
   - `installer/version_info.txt:6-7,23,28`: `1.0.1.0` / `1.0.1`, Türkçe LCID `041f04b0`.
   - `Kalkan AI.spec:7,10,11,31,37-38`: `desktop_app.py`, `assets`, `keyring.backends.Windows`, `PySide6.QtSvg`, `console=False`, `kalkan-logo.ico`, `version_info.txt`.
2. **Kullanıcı Verisi Koruma (`VERIFIED`):**
   - `installer/KalkanAI.iss:70-84` (`CurUninstallStepChanged`): kaldırma sırasında `%LOCALAPPDATA%\KalkanAI` dizinine dokunulmaz ve kullanıcı açıkça bilgilendirilir.
   - `run_kalkan.bat`: standart kullanıcı yetkisi, `--check-only` modu, hata durumunda pencere kapanmadan duraklatma (`pause`).
3. **W5-01 (P2 — Portable Profil İzolasyonu Eksikliği, Kod Değiştirilmeden Raporlandı):**
   - `kalkan_ai/core/config.py:10-16` (`default_data_dir()`): Portable sürümdeki dondurulmuş `Kalkan AI.exe`, `LOCALAPPDATA` ortam değişkeni dışarıdan değiştirilmedikçe doğrudan aktif kullanıcının `%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3` veritabanını, `imap_profile.json` dosyasını ve Windows Credential Manager (`KalkanAI-IMAP`) kayıtlarını okur/yazar.
   - Bu nedenle Portable EXE **tam profil izolasyonuna sahip değildir**; PHASE 12 kuralı gereği canlı DB güvenliği için çalıştırılmamıştır (`NOT RUN`). PHASE 14'te `KALKAN_DATA_DIR` veya taşınabilir `.portable` işaret dosyası desteği önerilir.
4. **W5-02 (P3 — İmzalanmamış Binary / SmartScreen):** `Kalkan AI.spec:35` `codesign_identity=None` — sertifikasız Windows ikilileri yeni makinelerde SmartScreen uyarısı verebilir (PHASE 10'dan bilinen sınırlama).
5. **SHA-256 Paket Doğrulaması (`VERIFIED`):** `release\SHA256SUMS_v1.0.1.txt` içindeki hash değerleri, Wave 0'da ölçülen `KalkanAI_Setup_v1.0.1.exe` ve `KalkanAI_Portable_v1.0.1.zip` SHA-256 değerleriyle birebir eşleşmektedir.


