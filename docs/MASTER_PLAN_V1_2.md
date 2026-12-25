# KALKAN AI v1.2.0 / v1.3.0 — Kapsamlı Mimari Keşif ve Uygulama Master Planı (`MASTER_PLAN_V1_2.md`)

**Tarih:** 2026-12-25  
**Hazırlık Modu:** Salt Okunur Mimari Tasarım (`kalkan_ai/**` ve `tests/**` üzerinde sıfır değişiklik)  
**Başlangıç Baseline:** `v1.1.0` · `330/330 PASS` (tam `tests/` paketi) · `221/221 PASS` (`evaluate_prescan.py`) · `7/7 PASS` (`test_phase12_2_eval_integrity.py`) · `MIGRATION_006`  
**Temel Mimari İlkeler:**
- **Sıfır Yeni Zorunlu Dış Kütüphane:** Yalnızca Python standart kütüphanesi, mevcut `requirements.txt` paketleri (`PySide6`, `requests`, `pydantic`, `openai`, `keyring`, `pandas`), PySide6 yerleşik bileşenleri (`QGraphicsView`, `QTextDocument`, `QPrinter`, `QFileSystemWatcher`, `QSystemTrayIcon`) ve Windows yerleşik salt okunur araçları kullanılır.
- **İnce `main_window.py` (Anti-Bloat) Kuralı:** `KalkanWindow` (~1.685 satır) daha fazla şişirilmez; her yeni faz kendi `controllers/*_controller.py` koordinatörü ve bağımsız widget/servis modülleriyle eklenir. `KalkanWindow` yalnızca koordinatör örneklemesi ve üst seviye sinyal bağlaması yapar.
- **Değişmez Güvenlik Sözleşmeleri:** `Tespit != Engelleme`, `final_score = det_score`, çevrimdışı-öncelikli çalışma, `<UNTRUSTED_INPUT>` LLM izolasyonu, harici ağ isteklerinde açık kullanıcı onayı (`LookupConsentBroker`) ve `PRAGMA foreign_keys = ON` + SQLite WAL korunur.

---

## 1. Yüksek Seviye Modüler Mimari ve Paket Özeti

```mermaid
flowchart LR
    MW["KalkanWindow (İnce Kabuk)"]
    C1["DemoModeController (3B)"]
    C2["AnalysisToolsController (3C, 3D)"]
    C3["EndpointSocController (3E, 3F)"]
    C4["ActiveSentinelController (3G)"]
    C5["IncidentIntelController (3H, 3I)"]
    I18N["I18nManager (3A · core/i18n.py)"]

    MW --> C1
    MW --> C2
    MW --> C3
    MW --> C4
    MW --> C5
    I18N -. "language_changed" .-> MW
```

| Faz | Hedef Sürüm | Paket | Özellikler | DB Migration | Yeni Dış Paket |
|---|---|---|---|---|---|
| **Faz 1** | `v1.2.0-alpha` | `PAKET 3A` | TR / EN Çoklu Dil (`i18n`) Altyapısı | Yok (`settings` tablosu) | Yok |
| **Faz 1** | `v1.2.0-alpha` | `PAKET 3B` | Tek Tıkla İzole Demo / Örnek Veri Modu | Yok (geçici SQLite) | Yok |
| **Faz 2** | `v1.2.0-beta` | `PAKET 3C` | Güvenli Link Çözücü (SSRF Korumalı + SSL) & Punycode/Kiril Homograph Dedektörü | Yok | Yok |
| **Faz 2** | `v1.2.0-beta` | `PAKET 3D` | Sürükle-Bırak Dosya & `.eml` Statik Analizi + Yerel Desen Kural Motoru | Yok | Yok |
| **Faz 3** | `v1.2.0` | `PAKET 3E` | Canlı Bağlantı & Süreç Avcısı | Yok | Yok |
| **Faz 3** | `v1.2.0` | `PAKET 3F` | Windows Event Log "Son 24 Saat" Özetleyici + Yerel LLM Özeti | Yok | Yok |
| **Faz 3** | `v1.2.0` | `PAKET 3G` | Aktif Nöbetçi (Sistem Tepsisi İndirilenler + Periyodik IMAP İzleme) | Yok (`settings` tablosu) | Yok |
| **Faz 4** | `v1.3.0` | `PAKET 3H` | MITRE ATT&CK Otomatik Eşleme & SOC Müdahale Playbook Kartları | `MIGRATION_007` (eklemeli) | Yok |
| **Faz 4** | `v1.3.0` | `PAKET 3I` | İnteraktif Olay İlişki Grafiği (`QGraphicsView`) & HTML/PDF Rapor Dışa Aktarımı | Yok | Yok |

---

## 2. FAZ 1 — Temel ve Vitrin (`PAKET 3A`, `PAKET 3B`)

### `PAKET 3A` — TR / EN Çoklu Dil (`i18n`) Altyapısı
- **Mimari Tasarım:**
  - `kalkan_ai/core/i18n.py` (`I18nManager`, `tr(key, **kwargs)`): JSON sözlük dosyalarını (`kalkan_ai/locales/tr.json`, `kalkan_ai/locales/en.json`) belleğe yükler; eksik anahtarlarda güvenli fallback sırası: `aktif dil → tr → anahtar adı`.
  - Dil tercihi mevcut `SettingsRepository` (`key="ui_language"`, varsayılan `"tr"`) üzerinden kalıcı saklanır (`ThemeManager` + `SettingsRepository` kalıbıyla birebir aynı).
  - Qt katmanında `I18nController(QObject)` (`language_changed = Signal(str)`) çalışma zamanında yeniden başlatma gerekmeden `retranslate_ui()` kancasını tetikler.
  - **Aşamalı Geçiş Stratejisi (Mevcut Testleri Kırmadan):**
    - İlk adımda kabuk (`TopStatusBar` dil seçici TR/EN pill, `SidebarNav`, `KalkanWindow` başlık/tray menüsü) ve ortak etiket yardımcıları (`helpers.py` — varsayılan `lang="tr"` korunduğu için tüm mevcut Türkçe doğrulayan 330 test %100 geçer!) `i18n`'e bağlanır.
    - Sayfalar (`PhishingPage`, `AlertsPage`, `CveIntelPage`, `EndpointPage`, `EmailScanPage`, `LogsPage`, `AssistantPage`) opsiyonel `retranslate_ui(i18n)` protokolünü uygular; yeni eklenecek tüm Faz 2–4 ekranları ilk günden `tr(...)` anahtarlarıyla yazılır.
- **Yeni Modüller:**
  - `kalkan_ai/core/i18n.py`
  - `kalkan_ai/locales/tr.json`
  - `kalkan_ai/locales/en.json`
  - `kalkan_ai/ui/desktop/controllers/i18n_controller.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/widgets/topbar.py` (TR/EN dil geçiş butonu + `retranslate_ui()`)
  - `kalkan_ai/ui/desktop/widgets/sidebar.py` (`retranslate_ui()`)
  - `kalkan_ai/ui/desktop/main_window.py` (`I18nController` bağlantısı — ~10 satır)
  - `Kalkan AI.spec` *(yalnızca sürüm paketleme öncesi `kalkan_ai/locales/*.json` veri dosyası ekleme notu)*
- **DB Migration:** Gerektirmez (`settings` tablosu kullanılır).
- **Riskler & Önlemler:**
  - *Mevcut Türkçe metin doğrulayan testlerin kırılması:* Varsayılan dil daima `"tr"` olarak açılır ve Türkçe sözlük değerleri mevcut UI metinleriyle birebir eşlenir.
  - *Format string enjeksiyonu:* `tr()` içinde `str.format_map()` hata yakalamalı (`_SafeFormatDict`) çalışır; eksik/bozuk placeholder asla `KeyError`/`ValueError` ile UI'ı çökertmez.

### `PAKET 3B` — Tek Tıkla İzole Demo / Örnek Veri Modu
- **Mimari Tasarım:**
  - Gerçek kullanıcı veritabanına (`%LOCALAPPDATA%\KalkanAI\kalkan.sqlite3`) **tek bir bayt bile yazmamak** için Demo Modu `tempfile.TemporaryDirectory(prefix="kalkan_demo_")` içinde izole geçici bir `DatabaseManager` + `MigrationRunner(DEFAULT_MIGRATIONS)` oluşturur.
  - `DemoSeedService` (`kalkan_ai/services/demo_seed_service.py`) bu izole SQLite içine deterministik, zararsız RFC 2606/5737 test göstergeleri (`evil.example`, `198.51.100.42`, `203.0.113.77`), örnek oltalama analizleri, `NEW`/`INVESTIGATING`/`RESOLVED` alarmları, yerel CVE/KEV kayıtları, örnek çevrimdışı feed ve harici önbellek kayıtları yazar.
  - `DemoModeController` (`kalkan_ai/ui/desktop/controllers/demo_controller.py`):
    - **Demo Moduna Gir:** Aktif `email_timer` durdurulur; gerçek DB/repository/service referansları `_live_bundle` olarak yedeklenir; geçici demo bundle bağlanır; `TopStatusBar` üzerinde belirgin **"DEMO MODU — İzole Örnek Veri (Gerçek Veritabanı Korunuyor) · [Demo'dan Çık]"** şeridi açılır; harici canlı ağ/IMAP yazımları demo modunda kapalı tutulur.
    - **Demo'dan Çık / Pencere Kapanışı (`closeEvent`):** Gerçek `_live_bundle` geri yüklenir, `_reload_all_views()` çağrılır ve geçici demo dizini temizlenir.
- **Yeni Modüller:**
  - `kalkan_ai/services/demo_seed_service.py`
  - `kalkan_ai/ui/desktop/controllers/demo_controller.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/widgets/topbar.py` (Demo Modu aç/kapa düğmesi + banner şeridi)
  - `kalkan_ai/ui/desktop/main_window.py` (`DemoModeController` başlatma + `closeEvent` cleanup)
- **DB Migration:** Gerektirmez.
- **Riskler & Önlemler:**
  - *Gerçek DB kirlenmesi / WAL kilidi:* Demo girişi öncesi aktif `AsyncRunner` işlerinin boş olması kontrol edilir (`any_busy()` ise uyarı toast'ı ile engellenir); demo SQLite ayrı dizindedir.
  - *Çıkışta geçici dosya artığı:* `DemoModeController.exit_demo()` `atexit` + `KalkanWindow.closeEvent()` içine bağlanır.

#### Faz 1 Test Kapsamı ve Çıkış Kapısı
- **Yeni Testler (`tests/unit/test_pkg3a_i18n.py`, `tests/unit/test_pkg3b_demo_mode.py`):**
  - TR↔EN çalışma zamanı geçişi, `SettingsRepository` kalıcılığı, eksik anahtar fallback, format güvenliği.
  - Demo moduna giriş/çıkış sonrası gerçek SQLite dosyasının SHA-256 hash'inin birebir değişmediğinin kanıtı; tüm ekranların (Alerts, Logs, CVE/IOC, Phishing overview) demo verisiyle dolması; `closeEvent` sonrası geçici klasörün silinmesi.
- **Çıkış Kapısı:** `py_compile` + yeni Faz 1 testleri + tam `tests/` (`330+` test %100 PASS) + `evaluate_prescan.py` (`221/221`).

---

## 3. FAZ 2 — Derin Analiz Motorları (`PAKET 3C`, `PAKET 3D`)

### `PAKET 3C` — Güvenli Link Çözücü (URL Unshortener + SSL Özeti) & Punycode/Kiril Homograph Dedektörü
- **Mimari Tasarım:**
  1. **Homograph & Punycode Dedektörü (`kalkan_ai/engines/homograph_detector.py` — %100 Çevrimdışı):**
     - Mevcut `url_analyzer.py` içindeki `_CYRILLIC_HOMOGLYPH_MAP`, `visual_skeleton()`, `damerau_levenshtein()` ve `split_host_parts()` fonksiyonlarını yeniden kullanarak zenginleştirilmiş rapor üretir:
       - `xn--` Punycode çözümleme (`codecs.decode(..., "idna")`),
       - Karma alfabe (Latin + Kiril / Yunan) tespiti ve tam karakter konumu vurgusu (`confusable_chars`),
       - Korunan marka listesine görsel iskelet yakınlık skoru.
     - Mevcut `PhishingEngine` skorlamasına dokunmadan ek açıklayıcı analiz kartı olarak çalışır (**221/221 baseline %100 korunur**).
  2. **Güvenli URL Unshortener & SSL Özeti (`kalkan_ai/intelligence/url_unshortener.py` — Açık Kullanıcı Onayı Zorunlu):**
     - **SSRF / Yerel IP Koruması (Kritik Savunma):**
       - Her yönlendirme adımından (`hop 1..MAX_HOPS=6`) önce `socket.getaddrinfo(host, port)` ile tüm A/AAAA IP'leri çözülür.
       - Her IP `url_analyzer.classify_ip_host()` + `ipaddress` ile kontrol edilir: `loopback (127.0.0.0/8, ::1)`, `private (10/8, 172.16/12, 192.168/16, fc00::/7)`, `link_local (169.254/16, fe80::/10 — bulut metadata dahil)`, `multicast`, `reserved`, `unspecified` veya CGNAT (`100.64.0.0/10`) tespit edilirse **bağlantı açılmadan reddedilir**.
       - **DNS Rebinding Koruması:** İstek doğrulanmış IP'ye sabitlenir (SNI/Host başlığı korunarak); `allow_redirects=False` ile `Location` başlığı adım adım manuel izlenir; yalnızca `http`/`https` şemaları ve `80`/`443` portları kabul edilir; `HEAD` (gerekirse `Range: bytes=0-0` + `stream=True`, 0 gövde okuma) ve `timeout=5s` kullanılır.
     - **SSL Sertifika Özeti:** Son HTTPS hop için Python stdlib `ssl.create_default_context()` ile salt okunur el sıkışma yapılarak `subject CN`, `issuer`, `notBefore`/`notAfter`, `SAN` sayısı ve sertifika süresi durumu çıkarılır (içerik indirilmez).
     - **Onay Kapısı:** Tıpkı VirusTotal/AbuseIPDB gibi açık kullanıcı onayı diyaloğu ile çalışır; çevrimdışı modda yalnızca Homograph/Punycode analizi çalışır (sıfır ağ çağrısı).
- **Yeni Modüller:**
  - `kalkan_ai/engines/homograph_detector.py`
  - `kalkan_ai/intelligence/url_unshortener.py`
  - `kalkan_ai/ui/desktop/widgets/url_inspector_dialog.py` (veya `PhishingPage` içi ek sekme/panel)
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/pages/phishing_page.py` ("Link Çözücü & Homograph İncele" aksiyonu)
  - `kalkan_ai/ui/desktop/controllers/analysis_tools_controller.py` (yeni koordinatör)
  - `kalkan_ai/ui/desktop/main_window.py` (`AnalysisToolsController` bağlama — ~5 satır)
- **DB Migration:** Gerektirmez.
- **Riskler & Önlemler:**
  - *SSRF / DNS Rebinding / Sonsuz Yönlendirme:* Her hop'ta IP doğrulaması + maksimum 6 hop + döngü tespiti (`visited_urls`) + toplam 15 sn bütçe + `trust_env=False` (proxy sızıntısı engeli).
  - *UI Donması:* `AsyncRunner` üzerinde çalışır, `BusyStateRegistry("url_unshorten")` ile korunur.

### `PAKET 3D` — Sürükle-Bırak Dosya & `.eml` Statik Analizi + Yerel Desen Kural Motoru
- **Mimari Tasarım:**
  - **Sürükle-Bırak Widget (`kalkan_ai/ui/desktop/widgets/drop_analyzer_panel.py`):** `setAcceptDrops(True)` ile dosya sürükle-bırak + dosya seçici; tek dosya üst sınırı `25 MB` (dosya stat + bounded read, asla çalıştırılmaz/açılmaz).
  - **Statik Dosya Analizörü (`kalkan_ai/engines/file_static_analyzer.py`):**
    - SHA-256 & MD5/SHA-1 özeti (yalnızca salt okunur `rb` akış), dosya magic bytes (PE `MZ`, ZIP/Office `PK`, PDF `%PDF`, ELF, script) ile uzantı uyuşmazlığı (masquerading) kontrolü.
    - **Shannon Entropisi (`math.log2`):** `0.0–8.0` ölçeği (`> 7.2` paketlenmiş/şifrelenmiş/obfuscated uyarısı).
    - **Gömülü IOC Çıkarımı:** Sınırlı ASCII/UTF-16 string taraması (`max 512 KB` örnek) → mevcut `IocEngine` ile URL/domain/IP çıkarımı.
    - **`.eml` Desteği:** Mevcut `message_ingestion.py` + `attachment_analyzer.py` (`audit_mime_attachment`) ile `From`/`Reply-To`/`Return-Path`, `Authentication-Results` (`SPF`/`DKIM`/`DMARC`), gövde IOC'leri ve ek SHA-256 özeti.
  - **Yerel Desen Kural Motoru (`kalkan_ai/engines/local_rule_engine.py` — YARA-Benzeri, Sıfır C Bağımlılığı):**
    - `kalkan_ai/data/local_static_rules.json` içindeki derlenmiş regex + byte-dizisi kurallarını (ör. encoded PowerShell `-enc`, macro auto-exec `AutoOpen`/`Document_Open`, şüpheli JS/HTA eval/WScript.Shell, şüpheli PE API dizgileri `VirtualAlloc`/`CreateRemoteThread`) eşler.
    - *Dış kütüphane notu:* `yara-python` C derlemesi gerektirdiği ve Python 3.15 + PyInstaller paketlemesinde ABI kırılganlığı oluşturduğu için tercih edilmemiştir; saf Python desen motoru sıfır bağımlılıkla aynı şema formatını (kural adı, önem, etiket, MITRE ID) sunar.
  - **IOC İstihbaratı Çapraz Kontrolü:** Dosya SHA-256 + çıkarılan tüm IOC'ler salt okunur olarak `IocRepository.lookup_indicators()` + `ThreatIntelRepository.list_feed_entries_for_indicator()` + `list_enrichments_for_indicator()` üzerinden çapraz kontrol edilir.
- **Yeni Modüller:**
  - `kalkan_ai/engines/file_static_analyzer.py`
  - `kalkan_ai/engines/local_rule_engine.py`
  - `kalkan_ai/data/local_static_rules.json`
  - `kalkan_ai/ui/desktop/widgets/drop_analyzer_panel.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/pages/phishing_page.py` (veya yeni alt sekme "Dosya & .eml Statik Analiz")
  - `kalkan_ai/ui/desktop/controllers/analysis_tools_controller.py`
- **DB Migration:** Gerektirmez.
- **Riskler & Önlemler:**
  - *Büyük/kilitli dosya & ReDoS:* `25 MB` sert dosya boyutu sınırı (`O_RDONLY` / bounded read), kural taraması ilk `2 MB` ile sınırlı, geri izlemesiz (backtracking-safe) sabit desenler, `PermissionError`/`OSError` temiz Türkçe hata mesajına çevrilir.

#### Faz 2 Test Kapsamı ve Çıkış Kapısı
- **Yeni Testler (`tests/unit/test_pkg3c_url_homograph.py`, `tests/unit/test_pkg3d_file_static.py`):**
  - SSRF engeli (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`, `::1`, `100.64.0.1`, IPv4-mapped IPv6), yönlendirme döngüsü, max hop sınırı, mock HTTP redirect zinciri + mock SSL sertifika ayrıştırma; Kiril/Punycode homograph tespiti.
  - Sentetik PE/Office/EML/yüksek entropili rastgele bayt dosyaları, 25 MB sınır reddi, yerel kural eşleme ve SQLite IOC çapraz kontrolü (gerçek ağ çağrısı = `0`).
- **Çıkış Kapısı:** `py_compile` + Faz 2 testleri + tam `tests/` %100 PASS + `evaluate_prescan.py` (`221/221`).

---

## 4. FAZ 3 — Aktif Windows SOC (`PAKET 3E`, `PAKET 3F`, `PAKET 3G`)

### `PAKET 3E` — Canlı Bağlantı & Süreç Avcısı
- **Mimari Tasarım:**
  - `kalkan_ai/endpoint/network_process_hunter.py` (`NetworkProcessHunter`):
    - Mevcut `system_inventory.py` içindeki `ALLOWED_READONLY_PS_COMMANDS` ve `run_allowlisted_powershell()` güvenlik kalıbını genişleterek 2 yeni sabit, kullanıcı girdisiz, salt okunur PowerShell komutu ekler (`shell=False`, `timeout=8s`, `256 KB` çıktı sınırı):
      1. `active_tcp_connections`: `Get-NetTCPConnection -State Established,Listen | Select-Object -First 200 LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json -Compress`
      2. `process_paths`: `Get-CimInstance Win32_Process | Select-Object -First 250 ProcessId,Name,ExecutablePath,ParentProcessId | ConvertTo-Json -Compress`
    - *Dış kütüphane notu:* `psutil` olmadan Windows yerleşik PowerShell/CIM ile %100 salt okunur çalışır (yönetici yetkisi olmayan sistem süreçlerinde `ExecutablePath` boş kalabilir — dürüstçe `"Yetki Gerekli / Sistem Süreci"` olarak işaretlenir, asla uydurulmaz).
    - **Yerel IOC & Kara Liste Çapraz Kontrolü:** Yalnızca dış (`public`) uzak IP adresleri `IocRepository.lookup_indicators()` ve `ThreatIntelRepository.list_feed_entries_for_indicator()` / `list_enrichments_for_indicator()` ile çapraz kontrol edilir; bilinen zararlı/şüpheli eşleşmeler üstte vurgulanır.
    - **Kesin Kural:** Süreç sonlandırma (`kill`) veya güvenlik duvarı kuralı yazma **ASLA** yapılmaz (`Tespit != Engelleme`).
- **Yeni Modüller:**
  - `kalkan_ai/endpoint/network_process_hunter.py`
  - `kalkan_ai/ui/desktop/controllers/endpoint_soc_controller.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/endpoint/system_inventory.py` (`ALLOWED_READONLY_PS_COMMANDS` içine 2 sabit salt okunur komut ekleme)
  - `kalkan_ai/ui/desktop/pages/endpoint_page.py` (yeni alt sekme veya kart: "Canlı Bağlantı & Süreç Avcısı")
  - `kalkan_ai/ui/desktop/main_window.py` (`EndpointSocController` bağlama — ~5 satır)
- **DB Migration:** Gerektirmez.
- **Riskler & Önlemler:**
  - *Standart kullanıcı izinleri / Windows dışı platform:* `CollectionStatus` (`collected`, `permission_denied`, `not_supported`, `error`) aynen kullanılır.
  - *UI donması:* `AsyncRunner` + `BusyStateRegistry("net_hunter")` ile arka planda çalışır; tablo `setUpdatesEnabled(False)` + `sanitize_ui_text()` ile doldurulur.

### `PAKET 3F` — Windows Event Log "Son 24 Saat" Özetleyici
- **Mimari Tasarım:**
  - `kalkan_ai/endpoint/event_log_summarizer.py` (`WindowsEventLogSummarizer`):
    - Yalnızca sabit allowlist salt okunur `Get-WinEvent` komutları (`MaxEvents 200`, son 24 saat penceresi):
      - `eventlog_system_24h`: System log Event ID `7045` (yeni servis kurulumu), `7040`, `104` (log temizleme — standart kullanıcı tarafından okunabilir).
      - `eventlog_powershell_24h`: `Microsoft-Windows-PowerShell/Operational` Event ID `4104` (şüpheli script blokları — `-enc`, `IEX`, `DownloadString` ön filtreli).
      - `eventlog_security_24h`: Security log Event ID `4625` (başarısız oturum), `4720` (yeni hesap), `1102` (denetim günlüğü temizleme) — **standart kullanıcıda `PERMISSION_DENIED` döndüğünde güvenli degrade**: uyarı bandı ile `"Security günlüğü için yönetici yetkisi gerekir; System ve PowerShell günlükleri özetlendi"` gösterilir, uygulama asla yönetici izni (UAC) zorlamaz.
    - **Deterministik + Yerel LLM Özeti:** Önce deterministik istatistik/anomali özeti (olay sayıları, yüksek riskli göstergeler) üretilir; kullanıcı isterse mevcut `LocalLMStudioClient` üzerinden `<UNTRUSTED_INPUT>` + `escape_untrusted_tags()` + `redact_sensitive_preview()` ile Türkçe özet alır (LM Studio kapalıysa deterministik özet gösterilir).
- **Yeni Modüller:**
  - `kalkan_ai/endpoint/event_log_summarizer.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/endpoint/system_inventory.py` (3 sabit salt okunur `eventlog_*` komutu)
  - `kalkan_ai/ai/prompt_manager.py` (`build_event_log_summary_prompt` — `<UNTRUSTED_INPUT>` izole)
  - `kalkan_ai/ui/desktop/pages/endpoint_page.py` ("Son 24 Saat Olay Günlüğü Özeti" bölümü)
  - `kalkan_ai/ui/desktop/controllers/endpoint_soc_controller.py`
- **DB Migration:** Gerektirmez.
- **Riskler & Önlemler:**
  - *Event Log Prompt Injection:* Saldırgan kontrollü kullanıcı adı/PowerShell komut satırı `escape_untrusted_tags()` + `redact_sensitive_preview()` + zero-width/BiDi temizliğinden geçmeden LLM'e gitmez.
  - *Büyük Event Log performans/zaman aşımı:* `-FilterHashtable @{StartTime=(Get-Date).AddHours(-24); Id=...} -MaxEvents 100` + `10s` sert timeout.

### `PAKET 3G` — Aktif Nöbetçi (Sistem Tepsisi Arka Plan İzleme)
- **Mimari Tasarım:**
  - Varsayılan olarak **KAPALI** (opt-in); kullanıcı ayarı `SettingsRepository` (`sentinel_downloads_enabled`, `sentinel_imap_enabled`, `sentinel_downloads_dir`) içinde saklanır.
  - `ActiveSentinelService` (`kalkan_ai/services/active_sentinel.py`) & `ActiveSentinelController` (`kalkan_ai/ui/desktop/controllers/sentinel_controller.py`):
    - **İndirilenler Klasörü İzleme:** PySide6 `QFileSystemWatcher` + `2 sn` yazım tamamlanma debounce (`QTimer`) ile yeni inen dosyaları izler (`.crdownload`, `.part`, `.tmp` geçici uzantıları dosya tamamlanana kadar atlanır); tamamlanan dosya `FileStaticAnalyzer` (`PAKET 3D`) ile salt okunur taranır.
    - **Periyodik IMAP Kontrolü:** Mevcut `main_window.py` `email_timer` mekanizmasını `ActiveSentinelController` ile koordine eder (çift taramayı önlemek için `BusyStateRegistry.is_busy("imap_scan")` kilidi paylaşılır).
    - **Bildirim & Olay Kaydı:** Yüksek/kritik bulgularda mevcut `NotificationService` + `QSystemTrayIcon.showMessage()` + `ToastNotificationOverlay` bildirimi üretilir; yüksek riskli dosya tespiti isteğe bağlı olarak `IncidentManager` üzerinden olay kaydeder.
- **Yeni Modüller:**
  - `kalkan_ai/services/active_sentinel.py`
  - `kalkan_ai/ui/desktop/controllers/sentinel_controller.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/main_window.py` (tray menüsüne "Aktif Nöbetçi" durumu + `closeEvent` watcher/timer durdurma)
  - `kalkan_ai/ui/desktop/pages/endpoint_page.py` (veya `TopStatusBar` / `SidebarNav` üzerinde Nöbetçi açık/kapalı kontrolü)
- **DB Migration:** Gerektirmez (`settings` tablosu).
- **Riskler & Önlemler:**
  - *Dosya kilidi (tarayıcı indirirken okuma):* 2 sn debounce + `PermissionError` durumunda 1 kez 3 sn sonra yeniden deneme, başarısızsa atla (asla sonsuz döngüye girme).
  - *Demo Modu / Kapanış:* Demo Moduna girildiğinde ve `closeEvent()` sırasında `QFileSystemWatcher` + tüm timer'lar anında durdurulur.
  - *Offscreen Test Uyumu:* `QSystemTrayIcon` mevcut olmadığında (`enable_tray=False`) sessizce `NotificationService` dinleyicisine düşer.

#### Faz 3 Test Kapsamı ve Çıkış Kapısı
- **Yeni Testler (`tests/unit/test_pkg3e_network_hunter.py`, `tests/unit/test_pkg3f_event_log.py`, `tests/unit/test_pkg3g_active_sentinel.py`):**
  - Mock PowerShell çıktılarıyla TCP bağlantı + süreç eşleme, yerel IOC çapraz kontrolü, non-Windows / `permission_denied` durumları.
  - Security log `PERMISSION_DENIED` iken System/PowerShell günlüklerinden güvenli degrade özetleme, Event Log prompt-injection izolasyonu.
  - Geçici klasöre dosya yazma simülasyonuyla `.crdownload` atlama, 2 sn debounce sonrası analiz tetikleme, `closeEvent` watcher/timer temizliği.
- **Çıkış Kapısı:** `py_compile` + Faz 3 testleri + tam `tests/` %100 PASS + `evaluate_prescan.py` (`221/221`).

---

## 5. FAZ 4 — Kurumsal Zekâ ve Raporlama (`PAKET 3H`, `PAKET 3I`)

### `PAKET 3H` — MITRE ATT&CK Otomatik Eşleme & SOC Müdahale Playbook Kartları
- **DB Şema / Migration (`MIGRATION_007` — `m007_mitre_and_playbooks.py`, %100 Eklemeli):**
  - `MigrationRunner` mevcut `DatabaseManager.create_verified_backup()` ile yükseltme öncesi doğrulanmış yedek alır; eski `m001`–`m006` tablolarına hiç dokunmaz.
  - Yeni Tablolar:
    1. `incident_mitre_links` (`id`, `incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE`, `technique_id TEXT NOT NULL`, `technique_name TEXT NOT NULL`, `tactic TEXT NOT NULL`, `source_rule TEXT NOT NULL`, `confidence REAL NOT NULL DEFAULT 0.8`, `created_at TEXT NOT NULL`, `UNIQUE(incident_id, technique_id)`) + `idx_inc_mitre_incident`.
    2. `incident_playbook_steps` (`id`, `incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE`, `playbook_id TEXT NOT NULL`, `step_key TEXT NOT NULL`, `step_title TEXT NOT NULL`, `completed INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0,1))`, `updated_by TEXT NOT NULL DEFAULT ''`, `updated_at TEXT NOT NULL`, `UNIQUE(incident_id, playbook_id, step_key)`) + `idx_inc_playbook_incident`.
  - `AnalysisRepository.anonymize_sensitive_fields()` kapsamına `incident_playbook_steps.updated_by` eklenir (FK bütünlüğü korunur).
- **Mimari Tasarım:**
  1. **MITRE ATT&CK Eşleyici (`kalkan_ai/intelligence/mitre_mapper.py` + `kalkan_ai/data/mitre_attack_lite.json`):**
     - Deterministik bulgu/taktik kodlarından (ör. `phishing_url` → `T1566.002 Spearphishing Link`, `dangerous_attachment` → `T1566.001 Spearphishing Attachment` & `T1204.002 Malicious File`, `prompt_injection` → `AML.T0051 LLM Prompt Injection`, `event_7045` → `T1543.003 Windows Service`, `event_4625` → `T1110 Brute Force`, `event_4104_enc` → `T1059.001 PowerShell`) otomatik teknik ID etiketi üretir.
     - Olay oluşturulduğunda/güncellendiğinde `IncidentManager` atomik işlem içinde teknikleri kaydeder; `AlertsPage` üzerinde teknik rozetleri (ör. `T1566.002 · Initial Access`) gösterilir.
  2. **SOC Müdahale Playbook Kartları (`kalkan_ai/incidents/playbook_engine.py` + `kalkan_ai/data/soc_playbooks.json`):**
     - Olay kategorisine göre (`phishing_credential`, `malicious_attachment`, `suspicious_process_network`, `bruteforce_eventlog`, `cve_kev_exposure`) hazır Türkçe/İngilizce adım-adım müdahale kartı sunar.
     - Analist her adımı işaretlediğinde `incident_playbook_steps` güncellenir ve `audit_logs` içine `incident_playbook_step_toggled` kaydı atomik olarak yazılır.
- **Yeni Modüller:**
  - `kalkan_ai/database/migrations/m007_mitre_and_playbooks.py`
  - `kalkan_ai/intelligence/mitre_mapper.py`
  - `kalkan_ai/incidents/playbook_engine.py`
  - `kalkan_ai/data/mitre_attack_lite.json`
  - `kalkan_ai/data/soc_playbooks.json`
  - `kalkan_ai/ui/desktop/controllers/incident_intel_controller.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/database/migrations/__init__.py` (`MIGRATION_007` kaydı)
  - `kalkan_ai/database/repositories/incident_repo.py` (MITRE & playbook CRUD)
  - `kalkan_ai/database/repositories/analysis_repo.py` (`anonymize_sensitive_fields` uyumu)
  - `kalkan_ai/incidents/incident_manager.py` (atomik playbook toggle + audit + MITRE kaydı)
  - `kalkan_ai/ui/desktop/pages/alerts_page.py` (MITRE rozet şeridi + Playbook kartları bölümü)
  - `kalkan_ai/ui/desktop/main_window.py` (`IncidentIntelController` bağlama)

### `PAKET 3I` — İnteraktif Olay İlişki Grafiği (`QGraphicsView`) & Tek Tıkla Kurumsal HTML/PDF Rapor Dışa Aktarımı
- **Mimari Tasarım:**
  1. **İnteraktif Olay İlişki Grafiği (`kalkan_ai/ui/desktop/widgets/incident_graph_view.py`):**
     - Saf PySide6 `QGraphicsView` + `QGraphicsScene` (sıfır dış kütüphane); seçili olay merkezde olmak üzere katmanlı (radial/layered) düğüm düzeni:
       `Kaynak (E-posta / Dosya) → IOC'ler (URL / Alan Adı / IP / SHA-256) → İlişkili Olaylar / CVE'ler / MITRE Teknikleri`.
     - Yakınlaştırma/kaydırma, düğüm seçildiğinde salt okunur özet kartı, IOC/Olay düğümüne çift tıklayınca ilgili sekmeye/olaya geçiş, Light/Dark `ThemeTokens` uyumu ve tüm düğüm etiketlerinde `sanitize_ui_text()` + `defang_text()`.
     - Performans güvenliği: Grafik düğüm sayısı `MAX_GRAPH_NODES = 60` ile sınırlanır (aşarsa "+N düğüm" özet düğümü gösterilir; `QGraphicsView` asla donmaz).
  2. **Kurumsal HTML & PDF Olay Raporu Dışa Aktarımı (`kalkan_ai/services/incident_report_exporter.py`):**
     - `ReportingService` ile uyumlu, tek bir olayın eksiksiz kurumsal raporunu üretir: Yönetici Özeti, Risk Skoru & Kanıt Dökümü, MITRE ATT&CK Teknikleri, İlişkili IOC (defanged) & CVE (KEV ayrımlı), Çevrimdışı Feed / Harici İtibar özeti, Playbook Durumu, Analist Notları ve Denetim Geçmişi.
     - **HTML Çıktısı:** %100 `html.escape()` korumalı, harici CDN/font/script çağrısı olmayan (sıfır ağ, sıfır XSS) tek dosya HTML.
     - **PDF Çıktısı:** PySide6 `QtGui.QTextDocument` + `QtPrintSupport.QPrinter(QPrinter.OutputFormat.PdfFormat)` (`A4`, kenar boşluklu) — sıfır `reportlab`/`weasyprint` bağımlılığı ve `QT_QPA_PLATFORM=offscreen` üzerinde doğrudan test edilebilir!
- **Yeni Modüller:**
  - `kalkan_ai/ui/desktop/widgets/incident_graph_view.py`
  - `kalkan_ai/services/incident_report_exporter.py`
- **Dokunulacak Mevcut Dosyalar:**
  - `kalkan_ai/ui/desktop/pages/alerts_page.py` (5. detay sekmesi: "İlişki Grafiği" + "Rapor Dışa Aktar (HTML / PDF)" aksiyonu)
  - `kalkan_ai/ui/desktop/controllers/incident_intel_controller.py`

#### Faz 4 Test Kapsamı ve Çıkış Kapısı
- **Yeni Testler (`tests/unit/test_pkg3h_mitre_playbooks.py`, `tests/unit/test_pkg3i_graph_and_pdf.py`):**
  - `MIGRATION_007` (v6 → v7) yedekleme, idempotency, rollback, FK cascade, `anonymize_sensitive_fields()` doğrulaması.
  - Deterministik MITRE eşleme doğruluğu; playbook adım toggle atomikliği + `audit_logs` kaydı.
  - `IncidentGraphView` offscreen render, 60-düğüm sınırı, XSS/BiDi defang, Light/Dark tema geçişi.
  - HTML çıktısında sıfır ham `<script>`/`<img ` (XSS kaçışı), defanged IOC'ler; `QPrinter` ile geçici dizine gerçek `%PDF-` başlıklı (>0 bayt) PDF üretimi doğrulaması.
- **Çıkış Kapısı:** `py_compile` + Faz 4 testleri + tam `tests/` %100 PASS + `evaluate_prescan.py` (`221/221`) + `test_phase12_2_eval_integrity.py` (`7/7`).

---

## 6. Risk Özeti ve Offscreen Test Uyum İlkeleri

| Risk Alanı | Etkilenen Paketler | Zorunlu Koruma Kuralı |
|---|---|---|
| **SSRF & DNS Rebinding** | `3C` | Her hop öncesi DNS çözümle + RFC1918/loopback/link-local/CGNAT/ULA reddet + `allow_redirects=False` + max 6 hop + açık kullanıcı onayı. |
| **Dosya Kilidi & Büyük Dosya** | `3D`, `3G` | `25 MB` sert boyut sınırı, `.crdownload`/`.part`/`.tmp` atlama, 2 sn debounce, salt okunur bounded read. |
| **UI Donması & Sinyal Fırtınası** | `3C`, `3D`, `3E`, `3F`, `3I` | Tüm ağ/disk/PowerShell/LLM işleri `AsyncRunner` üzerinde; tablolarda `setUpdatesEnabled(False)` + `blockSignals(True)`; grafik max 60 düğüm. |
| **Standart Kullanıcı Yetkileri** | `3E`, `3F` | Asla UAC/admin zorlanmaz; eksik erişim `CollectionStatus.PERMISSION_DENIED` ile dürüstçe degrade edilir. |
| **Offscreen Test & Modal Kilidi** | Tümü (`3A`–`3I`) | Tüm `QFileDialog`, `QMessageBox` ve onay diyalogları mock'lanır; `QSystemTrayIcon` `enable_tray=False` iken güvenli no-op; `cleanup_qt_widgets()` ile timer/watcher temizliği zorunludur. |
| **221/221 Baseline & 330 Test Bütünlüğü** | Tümü (`3A`–`3I`) | `PhishingEngine` ve `RiskScoringEngine` mevcut deterministik puanlama kuralları değiştirilmez; varsayılan dil `"tr"` korunur. |

---

## 7. Faz 1 — `PAKET 3A` (İlk Paket) İçin Önerilen Başlangıç Kapsamı

Uygulamaya geçildiğinde ilk adım olarak **`PAKET 3A` (TR / EN `i18n` Altyapısı)** en düşük riskli ve sonraki 8 paketin tamamının üzerine inşa edeceği temeldir:
1. `kalkan_ai/core/i18n.py` (`I18nManager`, güvenli `tr(key, **kwargs)`, `SUPPORTED_LANGUAGES = ("tr", "en")`) + `kalkan_ai/locales/tr.json` ve `kalkan_ai/locales/en.json`.
2. `kalkan_ai/ui/desktop/controllers/i18n_controller.py` (`SettingsRepository` `ui_language` kalıcılığı + `language_changed` sinyali).
3. `TopStatusBar` (TR/EN geçiş düğmesi + `retranslate_ui()`), `SidebarNav` (`retranslate_ui()`) ve `KalkanWindow` bağlantısı (varsayılan `"tr"`, tüm mevcut 330 testle %100 uyumlu).
4. `tests/unit/test_pkg3a_i18n.py` (çalışma zamanı TR↔EN geçişi, kalıcılık, eksik anahtar fallback, format güvenliği).
