# KALKAN AI v1.1 — Kapsamlı Mimari, Güvenlik, Test ve Uygulama Master Planı (`MASTER_PLAN_V1_1.md`)

**Tarih:** 2026-12-25  
**Hazırlık Modu:** Salt Okunur Derin Kod Tabanı Analizi (`kalkan_ai/**` ve `tests/**` üzerinde sıfır değişiklik)  
**Mevcut Baseline:** `PAKET 2C-2` + `CR-01`/`CR-02`/`CR-03` kapalı · `161/161 PASS` (`tests/unit`, `QT_QPA_PLATFORM=offscreen`, `0` hata, `0` `expectedFailure`) · `MIGRATION_006` (`m006_threat_intelligence.py`)

---

## BÖLÜM 1 — Tam Kod Tabanı Envanteri ve Mevcut Durum Röntgeni

### 1.1 Katmanlı Mimari Haritası ve Veri Akışı

Kalkan AI 7 ana katmandan oluşan, **yerel-öncelikli (offline-first)** ve **salt okunur tespit odaklı (Tespit != Engelleme)** bir masaüstü SOC uygulamasıdır:

```mermaid
flowchart TD
    UI["Masaüstü UI (PySide6)<br/>main_window.py · 7 Sayfa · controllers/ · widgets/ · theme/"]
    CTRL["UI Durum & Asenkron Katman<br/>AsyncRunner (QThread) · BusyStateRegistry · ModelStatusController · ThemeManager"]
    SVC["Servis & Olay Yönetimi<br/>AnalysisService · ReportingService · NotificationService · IncidentManager · CorrelationEngine"]
    ENG["Deterministik Motorlar<br/>PhishingEngine · RiskScoringEngine · IocEngine · UrlAnalyzer · AttachmentAnalyzer · prompt_injection"]
    INTEL["Tehdit İstihbaratı & Uç Nokta<br/>CveAnalyzer · NvdClient · CisaKevClient · OfflineFeedImporter · IocEnrichmentService · LookupConsentBroker · ExternalReputationClient · ThreatIntelCredentialStore · EndpointHealthAnalyzer"]
    AI["Yerel LLM & SOC Asistanı<br/>LocalLMStudioClient · prompt_manager · response_validator · SocAssistant · SocReadOnlyToolbox"]
    DB["SQLite WAL & Repository Katmanı<br/>DatabaseManager · UnitOfWork · MigrationRunner (m001..m006) · 8 Repository"]
    GUARD["Çalışma Zamanı & İzolasyon<br/>SingleInstanceGuard (single_instance.py) · AppConfig (core/config.py) · sanitization.py"]

    UI --> CTRL
    CTRL --> SVC
    CTRL --> INTEL
    CTRL --> AI
    SVC --> ENG
    SVC --> DB
    INTEL --> DB
    AI --> DB
    GUARD -.-> UI
```

#### Katman Bazlı Gerçek Modül Envanteri
1. **Masaüstü UI (`kalkan_ai/ui/desktop/`):**
   - **Kabuk:** `main_window.py` (`KalkanWindow`, `APP_VERSION = "1.0.2"`, `APP_USER_MODEL_ID`), `widgets/sidebar.py` (`SidebarNav`), `widgets/topbar.py` (`TopStatusBar`), `widgets/toast.py` (`ToastNotificationOverlay`), `widgets/glass_surface.py` (`GlassCanvasWidget`, `GlassCard`, `SafeTextView`), `widgets/data_table.py` (`KalkanTableWidget`, `BadgeDelegate`), `widgets/dialogs.py` (`ExternalLookupConsentDialog`, `ThreatSourceApiKeyDialog`, `ConfirmSystemImpactDialog`, `MarkSafeAllowlistDialog`, `AllowlistManagerDialog`).
   - **Sayfalar (`pages/`):** `phishing_page.py` (`PhishingPage`), `email_page.py` (`EmailScanPage`), `alerts_page.py` (`AlertsPage`), `cve_page.py` (`CveIntelPage` — 4 sekme), `logs_page.py` (`SocLogsPage`), `assistant_page.py` (`AssistantPage`), `endpoint_page.py` (`EndpointPage`).
   - **Denetleyiciler (`controllers/`):** `async_runner.py` (`AsyncRunner`, `Worker`, `_MainThreadRelay`), `ui_state.py` (`ModelStatusController`, `BusyStateRegistry`, `ModelConnectionState`).
   - **Tema (`theme/`):** `theme_manager.py` (`ThemeManager`), `tokens.py` (`LIGHT_TOKENS`, `DARK_TOKENS`, `ThemeTokens`), `stylesheet.py`, `icons.py` (`IconRegistry`).
   - **İkincil Web Arayüzü:** `kalkan_ai/ui/web/streamlit_app.py`.
2. **Servis, Olay ve E-posta Katmanı:**
   - `services/analysis_service.py` (`AnalysisService`), `services/reporting_service.py` (`ReportingService`), `services/notification_service.py` (`NotificationService`).
   - `incidents/incident_manager.py` (`IncidentManager`), `incidents/correlation_engine.py` (`CorrelationEngine`).
   - `email/email_connector.py` (salt okunur IMAP + Windows Credential Manager), `email/message_ingestion.py` (`.eml`/`.txt` ayrıştırma), `email/email_analyzer.py`.
3. **Deterministik Analiz Motorları (`kalkan_ai/engines/`):**
   - `phishing_engine.py`, `risk_scoring.py` (`final_score = det_score` taban kilidi), `ioc_engine.py`, `url_analyzer.py`, `attachment_analyzer.py`, `prompt_injection.py` (`escape_untrusted_tags`, `analyze_prompt_injection`).
4. **Tehdit İstihbaratı ve Uç Nokta (`kalkan_ai/intelligence/`, `kalkan_ai/endpoint/`):**
   - `cve_analyzer.py` (`CveAnalyzer`), `nvd_client.py` (`NvdClient`), `cisa_kev_client.py` (`CisaKevClient`), `inventory_matcher.py`.
   - `offline_feed_importer.py` (`OfflineFeedImporter` — CSV/STIX 2.1, 10 MB / 5.000 kayıt / derinlik 12 sınırı).
   - `ioc_enrichment_service.py` (`IocEnrichmentService`), `consent_broker.py` (`LookupConsentBroker`, `ConsentGrant` — 256-bit tek kullanımlık nonce, 60 sn monotonic TTL), `external_reputation.py` (`ExternalReputationClient`, `VirusTotalAdapter`, `AbuseIpdbAdapter`), `credential_store.py` (`ThreatIntelCredentialStore`).
   - `endpoint/security_health.py` (`EndpointHealthAnalyzer`), `endpoint/system_inventory.py` (`SystemInventoryCollector`), `endpoint/windows_security.py` (`WindowsSecurityCollector`).
5. **Yerel AI ve SOC Asistanı (`kalkan_ai/ai/`):**
   - `local_llm.py` (`LocalLMStudioClient` — yalnızca `127.0.0.1:1234/v1`), `prompt_manager.py` (`<UNTRUSTED_INPUT>` izolasyonu), `response_validator.py`, `soc_assistant.py` (`SocAssistant`, `SocReadOnlyToolbox` — `ALLOWED_TOOLS`: 10 salt okunur araç).
6. **Veritabanı & Kalıcılık (`kalkan_ai/database/`):**
   - `connection.py` (`DatabaseManager`, `UnitOfWork` — SQLite WAL, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 10000`, Online Backup API doğrulaması).
   - `migrations/runner.py` (`MigrationRunner`) ve `m001`–`m006`.
   - 8 parametreli repository: `analysis_repo.py`, `incident_repo.py`, `ioc_repo.py`, `cve_repo.py`, `email_repo.py`, `inventory_repo.py`, `settings_repo.py`, `threat_intel_repo.py`.
7. **Çekirdek & İzolasyon (`kalkan_ai/core/`, `kalkan_ai/single_instance.py`):**
   - `config.py` (`AppConfig`), `schemas.py` (`IocType`, `RiskLevel`, `IncidentStatus`, Pydantic v2 modelleri), `sanitization.py` (`sanitize_csv_cell`, `redact_credentials`, `redact_url_secrets`, `redact_sensitive_text`, `redact_sensitive_preview`), `logging.py`, `exceptions.py`, `single_instance.py` (`SingleInstanceGuard`, `bring_existing_window_to_front`).

---

### 1.2 Mevcut Teknik Borç ve Açık Bulgular Envanteri

> `CODE_REVIEW_2C2.md` içindeki `CR-01`, `CR-02` ve `CR-03` **Çözüldü** durumundadır. Aşağıdaki tablo kalan düşük bulguları (`CR-04..CR-06`) ve tüm kod tabanı taramasında tespit edilen yeni mimari/bakım borçlarını içerir.

| ID | Seviye | Dosya ve Satır Aralığı | Bulgu / Teknik Borç | Etki |
|---|---|---|---|---|
| **TD-01** | **Orta** | `cve_page.py:45-52`, `core/schemas.py:31-35`, `main_window.py:1367-1375` | `cve_page._IOC_TYPE_CHOICES` içinde `("email", "E-posta")` seçeneği var; ancak `IocType` enum yalnızca `url`, `domain`, `ip`, `sha256` değerlerini tanımlıyor. Kullanıcı "E-posta" filtresini seçtiğinde `_parse_ioc_type_filter("email")` `ValueError` yakalayıp `None` dönüyor ve sessizce **tüm türleri** listeliyor. | Yanıltıcı filtre davranışı (kullanıcı e-posta filtrelediğini sanırken tüm IOC'leri görür). |
| **TD-02** | **Orta** | `cve_page.py:854-925`, `alerts_page.py:878-915` | `CR-01`/`CR-02` ile sertleştirilen `_sanitize_ioc_ui_text()`, `_safe_confidence_pct()` ve `_safe_tags_text()` yalnızca 4. sekmede (`IOC İstihbarat Arama`) kullanılıyor; 2. sekme (`set_feed_imports`, `set_feed_entries`), 3. sekme (`set_threat_sources`) ve `alerts_page.set_ioc_intel()` hâlâ doğrudan `defang_text()` ve ham `float()` dönüşümü kullanıyor. | Sekmeler arası tutarsız sanitizasyon ve bozuk şema dayanıklılığı. |
| **TD-03** | **Orta** | `theme/theme_manager.py:79-91` | `ThemeManager.apply()` her `KalkanWindow.__init__()` çağrısında mevcut `QApplication.styleSheet()` aynı olsa bile `target_app.setStyleSheet(build_stylesheet(tokens))` çalıştırarak tüm widget ağacını yeniden polish ediyor. | Açılış ve offscreen test paketinde gereksiz CPU yükü (`349s` test süresinin ana etkenlerinden biri). |
| **TD-04** | **Orta** | `database/repositories/threat_intel_repo.py:242-322` | `AnalysisRepository.purge_older_than()` mevcut olmasına karşın süresi dolmuş `ioc_enrichments` (`expires_at`) kayıtları için isteğe bağlı temizlik/sıkıştırma metodu yok; uzun kullanımda önbellek tablosu sınırsız büyüyebilir (eski önbellek gösterimi korunarak yapılandırılabilir saklama süresi gerekir). | Uzun vadede SQLite dosya büyümesi. |
| **CR-04** | **Düşük** | `main_window.py:1380-1467` | `load_ioc_search_detail()` ve `_list_linked_incidents_for_indicator()` içindeki N+1 `incident_repo.get(lnk.incident_id)` döngüsü ana Qt UI iş parçacığında senkron çalışıyor (benzer şekilde `load_indicator_intel` satır `1270` ve `_load_incident_evidence_and_audit` satır `926`). | Çok sayıda ilişkili olay veya eşzamanlı WAL yazımı altında kısa UI takılması (50–150 ms). |
| **CR-05** | **Düşük** | `cve_page.py:55-66`, `ui/desktop/helpers.py:42-48` | Şemasız özel TLD alan adları (`.invalid`, `.local`, `.onion`) `helpers._BARE_URL_RE` listesinde olmadığı için nokta ayrımı (`[.]`) uygulanmıyor. | Kopyala-yapıştır sırasında düşük seviye analist tıklama riski. |
| **CR-06** | **Düşük** | `cve_page.py:387-395, 1277-1302` | `ioc_detail_scroll` ve `detail_container` inline şeffaf stil kullanıyor; tema geçişinde scrollbar kontrastı global QSS'e bağımlı. | Koyu/açık temada scrollbar kontrast riski (manuel QA gerekli). |
| **TD-05** | **Düşük** | `single_instance.py:9, 68-72, 110-140` | `CreateMutexW` `Local\` öneki veya portable veri dizini hash'i olmadan sabit `"KalkanAI_Desktop_SingleInstance"` adını kullanıyor; `bring_existing_window_to_front()` yalnızca pencere başlığıyla eşleştiriyor. | Farklı klasörlerden taşınabilir (portable) iki bağımsız örnek aynı anda çalıştırılamaz; aynı başlıklı başka pencereye odaklanma ihtimali. |
| **TD-06** | **Düşük** | `controllers/async_runner.py:60-118` | `AsyncRunner.run()` her çağrıda yeni `QThread` üretir; iş iptali (cooperative cancellation token) veya görev sınıfı başına eşzamanlılık sınırı yoktur. | Çok hızlı ardışık IOC aramalarında eski DB sorguları iptal edilmeden tamamlanana kadar arka planda çalışmaya devam eder. |
| **TD-07** | **Düşük** | `main_window.py:1-1660` | `KalkanWindow` 1.660 satıra ulaşmış olup 7 sayfanın tüm iş akış koordinasyonunu tek sınıfta topluyor. | Bakım karmaşıklığı ve yeni özellik eklerken regresyon yüzeyi genişlemesi. |

---

## BÖLÜM 2 — PAKET 2C-3 ve Kalan 2C Kapanışı (Mikro-Seviye Teknik Tasarım)

### 2.1 Hedef ve Kapsam
`PAKET 2C-3`, mevcut `PAKET 2C-2` üzerine **geriye dönük uyumlu**, sıfır DB şema değişikliği (`MIGRATION_007` gerektirmez) içeren hedefli bir olgunlaştırma paketidir:
- **TD-01:** `cve_page.py` içindeki `_IOC_TYPE_CHOICES` listesinin `IocType` enum ile birebir hizalanması (`("", "Tüm Türler")`, `("ip", "IP Adresi")`, `("domain", "Alan Adı")`, `("url", "URL")`, `("sha256", "SHA-256")`).
- **TD-02:** `_sanitize_ioc_ui_text()`, `_safe_int()`, `_safe_confidence_pct()`, `_safe_tags_text()` yardımcılarının `ui/desktop/helpers.py` içine tek kaynak olarak taşınması ve `cve_page.py` (Tab 1, 2, 3) ile `alerts_page.py` (`set_ioc_intel`) tarafından ortak kullanılması.
- **CR-04:** `load_ioc_search_detail()` çağrısının `AsyncRunner` ile arka plana alınması + `IncidentRepository.get_many_by_ids()` ile N+1 sorgunun tek parametreli `IN (...)` sorgusuna indirilmesi.
- **CR-05 & CR-06:** `ioc_type in {"domain", "url"}` için nokta-defang desteği ve manuel QA sonrası gerekirse `QScrollArea` scrollbar tema cilası.

### 2.2 Dosya Bazlı Tam Değişiklik Haritası

| Dosya | Sınıf / Modül | Eklenecek / Güncellenecek Metot ve İmza | Açıklama |
|---|---|---|---|
| `kalkan_ai/ui/desktop/helpers.py` | Modül seviyesi | `sanitize_ui_text(raw: Any, *, max_len: int = 0, defang_all_dots: bool = False) -> str`<br>`safe_int(raw: Any, default: int = 0) -> int`<br>`safe_confidence_pct(raw: Any) -> str`<br>`safe_tags_text(raw: Any) -> str` | `cve_page.py` içindeki `CR-01`/`CR-02` yardımcıları ortak modüle terfi ettirilir; `defang_all_dots=True` şemasız `.invalid`/`.local`/`.onion` domainleri de `[.]` ile ayırır. |
| `kalkan_ai/database/repositories/incident_repo.py` | `IncidentRepository` | `get_many_by_ids(self, incident_ids: list[str], *, limit: int = 100) -> list[IncidentRecord]` | Tek parametreli `SELECT * FROM incidents WHERE id IN (?, ...) ORDER BY created_at DESC, id DESC LIMIT ?` sorgusu ile N+1 `get()` döngüsünü kaldırır. |
| `kalkan_ai/ui/desktop/pages/cve_page.py` | `CveIntelPage` | `_IOC_TYPE_CHOICES` (4 geçerli `IocType` + Tümü)<br>`set_ioc_detail_busy(self, busy: bool) -> None`<br>`set_ioc_detail_error(self, indicator_id: int, message: str, *, request_generation: int | None = None) -> None` | Tab 1 (`set_feed_imports`, `set_feed_entries`), Tab 2 (`set_threat_sources`) ve Tab 3 (`set_ioc_search_results`, `set_ioc_search_detail`) ortak `helpers.sanitize_ui_text` / `safe_confidence_pct` kullanır. |
| `kalkan_ai/ui/desktop/pages/alerts_page.py` | `AlertsPage` | `set_ioc_intel(...)` *(iç uygulama güncellemesi, imza değişmez)* | `helpers.sanitize_ui_text` ve `helpers.safe_confidence_pct` kullanımıyla Tab 3 ile %100 parite. |
| `kalkan_ai/ui/desktop/main_window.py` | `KalkanWindow` | `_list_linked_incidents_for_indicator(self, indicator_id: int) -> list[dict[str, Any]]`<br>`load_ioc_search_detail(self, indicator_id: int, request_generation: int | None = None) -> None` | `_list_linked_incidents_for_indicator` `get_many_by_ids()` kullanır; `load_ioc_search_detail` `AsyncRunner` ile arka planda çalışır, `_ioc_detail_inflight_count` + `request_generation` ile eski yanıtları eler. |

### 2.3 Qt Sinyal/Slot Akışı, Generation Koruması ve UI Durum Makinesi

```mermaid
stateDiagram-v2
    [*] --> Bos: İlk açılış (0 sorgu)
    Bos --> Araniyor: _emit_ioc_search() [list_gen++, detail_gen++]
    Araniyor --> SonucListelendi: set_ioc_search_results(gen == list_gen)
    Araniyor --> AramaHatasi: set_ioc_search_error(gen == list_gen)
    Araniyor --> Araniyor: Yeni arama [list_gen++, eski yanıt düşer]
    SonucListelendi --> DetayYukleniyor: Satır seçimi [detail_gen++]
    DetayYukleniyor --> DetayHazir: set_ioc_search_detail(id & detail_gen eşleşir)
    DetayYukleniyor --> DetayHatasi: set_ioc_detail_error(id & detail_gen eşleşir)
    DetayHazir --> ZenginlestirmeOnay: VT / AbuseIPDB butonu
    ZenginlestirmeOnay --> DetayHazir: Onay reddi veya kaynak kapalı (0 ağ)
    ZenginlestirmeOnay --> ZenginlestirmeCalisiyor: Onay + LookupConsentBroker nonce
    ZenginlestirmeCalisiyor --> DetayHazir: Tamamlandı / Hata [detail_gen korunur]
```

- **Asenkron Detay & Zenginleştirme Yarış Koruması:**
  - `load_ioc_search_detail(indicator_id, request_generation)` artık `AsyncRunner.run(worker, done, failed)` kullanır.
  - `done` yalnızca `(indicator_id == page.selected_ioc_indicator_id and gen == page.current_ioc_search_detail_generation)` ise 3 tabloyu doldurur.
  - `failed` aynı generation kontrolüyle `page.set_ioc_detail_error()` çağırır; eski seçimin hatası yeni seçilen IOC'nin detayını asla bozmaz.
  - `run_external_ioc_enrichment` tamamlandığında hem `AlertsPage` (`alerts_generation`) hem `CveIntelPage` (`cve_detail_generation`) güncellenir.
- **Veri Şeması & Geriye Dönük Uyumluluk:**
  - `PAKET 2C-3` hiçbir tablo/sütun değişikliği yapmaz (`MIGRATION_006` değişmez). Mevcut tüm veritabanları ek migration olmadan çalışmaya devam eder.

---

## BÖLÜM 3 — Güvenlik Sertleştirme ve Yerel SOC Tehdit Modeli

### 3.1 Tehdit Yüzeyi Matrisi (STRIDE Uyarlamalı — Yerel Masaüstü SOC)

| Saldırı Yüzeyi | Mevcut Savunma (Gerçek Kod) | Açık / Güçlendirme Hedefi (v1.1) |
|---|---|---|
| **Girdi & Gösterim (XSS / RichText / BiDi / Homoglyph / Uzun Payload)** | `cve_page.py`: `_ZERO_WIDTH_AND_BIDI_RE`, `_UNSAFE_CTRL_RE`, `_MAX_SANITIZE_INPUT_LEN=1024`, `defang_text()`, `elide_text()`, `plain_tooltip_text()`, `PlainText` etiketler, `NoEditTriggers` tablolar. | `TD-02` & `CR-05`: Aynı sanitizasyon boru hattını `helpers.sanitize_ui_text()` altında birleştirip `cve_page.py` Tab 1–2 (`set_feed_imports`, `set_feed_entries`, `set_threat_sources`) ve `alerts_page.py` (`set_ioc_intel`) üzerinde uygulamak; özel TLD'lerde (`domain`/`url`) nokta-defang eklemek. |
| **CSV / JSON / Log Enjeksiyonu** | `core/sanitization.py:78-85` (`sanitize_csv_cell` — `=,+,-,@,\t,\r` öneki `'` ile etkisizleştirilir), `ReportingService.export_analyses_csv` & `export_incidents_csv`, `redact_sensitive_text` / `redact_url_secrets`. | `ReportingService.export_soc_report_json()` ve log dosyalarında kontrol karakteri/CRLF kaçışı sürekliliğini korumak; gelecekte IOC/feed CSV dışa aktarımı eklenirse istisnasız `sanitize_csv_cell()` zorunlu kılmak. |
| **LLM & Prompt Injection İzolasyonu** | `ai/prompt_manager.py`: `<UNTRUSTED_INPUT>` & `<UNTRUSTED_SCAN_DATA>` + `escape_untrusted_tags()`. `ai/soc_assistant.py`: 10 salt okunur araç (`ALLOWED_TOOLS`), `details_json` dışlaması, `untrusted_intel_notice`, deterministik risk tabanı kilidi (`floor`), anti-halüsinasyon doğrulaması (`unverified_references`), `detect_narrative_downgrade`. | `SocReadOnlyToolbox.lookup_ioc_intelligence()` içinde `offline_feed_entries` ve `external_enrichments` özetlerine `sanitize_ui_text()` benzeri zero-width/BiDi temizliği uygulayarak görünmez prompt-injection gizlemelerini (smuggling) kaynağında kesmek. |
| **Harici Ağ & Onay Kapıları** | `intelligence/consent_broker.py`: 256-bit tek kullanımlık nonce, 60 sn monotonic TTL, `hmac.compare_digest` 4-alan kapsam kilidi. `intelligence/external_reputation.py`: yalnızca HTTPS GET, host allowlist (`www.virustotal.com`, `api.abuseipdb.com`), `allow_redirects=False`, 2 MB response & derinlik 16 sınırı, API anahtarı yalnızca header'da. `CveAnalyzer`: NVD/KEV bağımsız toggle ve kapalıyken sıfır HTTP isteği. | Çevrimdışı-öncelikli garanti korunur: `AnalysisService`, `PhishingEngine`, `RiskScoringEngine` ve `SocAssistant` asla `LookupConsentBroker` veya `ExternalReputationClient` referansı almaz. Yeni harici kaynak eklenirse aynı allowlist + broker sözleşmesi zorunludur. |
| **SQLite Dosya & Sorgu Güvenliği** | `database/connection.py`: `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 10000`, Online Backup API + SHA-256 + `PRAGMA integrity_check` doğrulaması. `ioc_repo.search_indicators`: `\` / `%` / `_` `ESCAPE '\'` kaçışı + parametreli SQL. | `IncidentRepository.get_many_by_ids()` eklendiğinde yalnızca dinamik `"?"` placeholder listesi (`",".join("?" for _ in clean_ids)`) ve `limit` üst sınırı (1..200) kullanılacak; ham string birleştirme yasaktır. |
| **Tekil Örnek (`single_instance`) & IPC Sınırı** | `single_instance.py`: Windows Named Mutex (`KalkanAI_Desktop_SingleInstance`) + `FindWindowW`/`EnumWindows` ile mevcut pencereyi öne getirme. | `TD-05`: v1.1 güvenlik sertleştirmesinde mutex adına `Local\KalkanAI_Desktop_<data_dir_sha256_8>` kapsamı eklenmesi (portable kurulum izolasyonu) ve `bring_existing_window_to_front()` içinde `QueryFullProcessImageNameW` ile aynı yürütülebilir dosya doğrulaması (opsiyonel Faz 3). |
| **Hassas Veri Maskeleme & Anonimleştirme** | `core/sanitization.py`: `redact_credentials`, `redact_url_secrets`, `redact_sensitive_text` (Bearer, JWT, GitHub/API/AWS anahtarları, şifre, OTP, IBAN, kart, telefon, TCKN, e-posta). `AnalysisRepository.anonymize_sensitive_fields()` tüm `m006` tablolarını atomik temizler. | Yeni eklenen `set_ioc_search_error` / `set_ioc_detail_error` metinleri daima `_format_user_error()` + `sanitize_ui_text()` üzerinden geçirilerek API anahtarı veya yerel dosya yolu sızıntısı önlenir. |

---

## BÖLÜM 4 — Performans, Ölçeklenebilirlik ve Qt Yaşam Döngüsü Planı

### 4.1 Büyük Veri Senaryoları (1.000 – 10.000 Satır IOC / CVE / Alert)
1. **Mevcut Durum:**
   - `cve_page.py` Tab 3 `set_ioc_search_results()` 1.000 satırı `blockSignals(True)` + `setUpdatesEnabled(False)` + `setSortingEnabled(False)` ile offscreen ortamda `< 1s` içinde ve `0` istenmeyen sinyalle dolduruyor (`test_large_dataset_1000_iocs_performance_and_zero_signal_storm`).
   - `ioc_repo.search_indicators()` DB seviyesinde `LIMIT` (varsayılan `100`, üst sınır `200`) uyguluyor; `main_window._reload_all_views()` ise `analysis_repo.list_recent(limit=300)` ve `incident_repo.list_incidents(limit=300)` ile sınırlı.
2. **Ölçeklenebilirlik Stratejisi (10.000+ Kayıt İçin):**
   - **Sunucu/SQLite Tarafı Sayfalama (Faz 2/3):** `ioc_repo.search_indicators(..., offset: int = 0)` ve toplam eşleşme sayacı (`count_indicators_filtered`) eklenerek 10.000 IOC'lik yerel veritabanında yalnızca sayfa başına `100` satır render edilir; kullanıcıya `"İlk 100 / 1.420 kayıt gösteriliyor"` bilgisi ve `"Daha Fazla Yükle"` butonu sunulur.
   - **UI Filtreleme Debounce:** `AlertsPage.search_input.textChanged` (`alerts_page.py:106`) her tuş vuruşunda tüm tabloyu yeniden çiziyor. 300+ olayda `120 ms` tek-atımlık `QTimer` debounce eklenmesi gereksiz yeniden çizimleri ortadan kaldırır.
   - **Tab 1 & Tab 2 Toplu Doldurma:** `cve_page.py` içindeki `set_feed_imports()`, `set_feed_entries()` ve `set_threat_sources()` metodlarına da Tab 3'teki `blockSignals(True)` + `setUpdatesEnabled(False)` + `setSortingEnabled(False)` + `try/finally` kalıbı uygulanır.

### 4.2 Qt Bellek Sızıntısı, Sinyal Hijyeni ve Tema Geçişi Performansı
1. **Parent-Child Sahipliği ve Dinamik Widget Temizliği:**
   - `KalkanWindow` altındaki tüm 7 sayfa `QStackedWidget(self.canvas)` sahipliğinde, `AsyncRunner` `QThread`/`Worker`/`_MainThreadRelay` üçlüsü `_release()` içinde `deleteLater()` ile serbest bırakılıyor (`async_runner.py:72-76`).
   - `KalkanWindow.closeEvent()` (`main_window.py:345-351`) `email_timer.stop()`, `async_runner.shutdown(wait_ms=2000)` ve `tray_icon.hide()` çağırır.
   - **Denetim Kuralı:** `QDialog` türevleri (`ExternalLookupConsentDialog`, `ThreatSourceApiKeyDialog` vb.) her zaman `parent=self` ile oluşturulmalı; geçici `QTimer` kullanılırsa `parent=self` verilerek pencere kapanışında otomatik yok edilmesi sağlanmalıdır.
2. **Tema Geçişi Optimizasyonu (`TD-03` — `theme/theme_manager.py:79-91`):**
   - `build_stylesheet(tokens)` çıktısı `ThemeMode` bazında (`LIGHT`/`DARK`) önbelleğe alınabilir ve `ThemeManager.apply()` içinde `if target_app.styleSheet() != qss: target_app.setStyleSheet(qss)` kontrolü eklenebilir.
   - **Beklenen Kazanç:** Aynı temayla açılan ardışık `KalkanWindow` örneklerinde (özellikle `tests/unit` offscreen testlerinde) gereksiz global QSS repolish tamamen ortadan kalkar; gerçek kullanıcı tema değiştirdiğinde (`LIGHT ↔ DARK`) davranış %100 aynı kalır.

### 4.3 Önbellek TTL / Temizlik Politikası ve Test Paketi Hızlandırma Planı
1. **Önbellek TTL ve Temizlik (`TD-04`):**
   - `ioc_enrichments` tablosunda `expires_at` geçmiş kayıtlar **çevrimdışı görünürlük için hemen silinmez** (`Eski Önbellek` etiketiyle gösterilir). Ancak `ThreatIntelRepository.purge_expired_enrichments(older_than_days: int = 90)` metodu eklenip `KalkanWindow.__init__` içinde `analysis_repo.purge_older_than(self.config.retention_days)` ile paralel çalıştırılarak 90 günden eski ölü önbellek satırları temizlenebilir.
   - `cve_repo` için `CveAnalyzer.cache_ttl_hours` (24 saat) tazelik göstergesi korunur; API hatasında mevcut önbellek asla silinmez.
2. **Otomatik Test Süresi Optimizasyonu (`349s` → Hedef `< 120s`):**
   - Mevcut `tests/unit` paketi 161 testte ~349s sürüyor; bunun ~%80'i her UI testinin `setUp()` içinde sıfırdan `KalkanWindow` oluşturup `ThemeManager.apply()` → `QApplication.setStyleSheet(...)` ve `MigrationRunner` (6 migration + WAL) çalıştırmasından kaynaklanıyor.
   - **Güvenli Optimizasyonlar (sıfır test kapsamı kaybıyla):**
     1. `TD-03` (`ThemeManager.apply()` idempotent QSS kontrolü) tek başına her `KalkanWindow` kurulumunda tam QSS repolish maliyetini düşürür.
     2. Yalnızca salt okunur widget testi yapan yeni test sınıflarında tam `KalkanWindow` yerine doğrudan `CveIntelPage()` / `AlertsPage()` örnekleme (mevcut `KalkanWindow` entegrasyon testlerini koruyarak).
     3. Hızlı geliştirme döngüsünde 2 kademeli koşu: hedefli paket (`~10–25s`) + kapı geçişinde tam `tests/unit` (`161+` test).

---

## BÖLÜM 5 — Test Stratejisi, Manuel QA Kapıları ve v1.1 Sürüm / Dağıtım Planı

### 5.1 Çok Katmanlı Test Matrisi

| Faz | Birim Testleri (`tests/unit`) | Entegrasyon Testleri (`tests/integration`) | Güvenlik & Fuzz / Stres (`tests/security`, `test_pkg2c2_deep_qa.py`) | Offscreen UI (`QT_QPA_PLATFORM=offscreen`) |
|---|---|---|---|---|
| **Faz 1 (PAKET 2C-3)** | `helpers.sanitize_ui_text` / `safe_int` / `safe_confidence_pct` / `safe_tags_text`, `IncidentRepository.get_many_by_ids()` | `KalkanWindow` asenkron `load_ioc_search_detail()` + SQLite WAL eşzamanlılık | Tab 1, Tab 2, Tab 3 ve `AlertsPage.set_ioc_intel()` zero-width/BiDi/bozuk tip parite fuzz testleri | `_IOC_TYPE_CHOICES` 4-tür filtresi, asenkron detay stale-generation yarışı, `set_ioc_detail_error()` |
| **Faz 2 (Performans & Önbellek)** | `ThreatIntelRepository.purge_expired_enrichments(90)`, `ThemeManager.apply()` idempotent QSS testi | `KalkanWindow` açılışında 90 gün üstü ölü önbellek temizliği + taze/son 90 gün koruma | Anonimleştirme (`anonymize_sensitive_fields`) + FK bütünlük doğrulaması | 1.000+ satır Tab 1/2/3 toplu doldurma sıfır sinyal fırtınası + `AlertsPage` arama debounce |
| **Faz 3 (v1.1 Sertleştirme & Sürüm)** | `SingleInstanceGuard` portable mutex kapsam testi (`Local\...`) | `tests/integration/test_*.py` tam akış + `evaluate_prescan.py` (221/221 baseline) | `tests/security/test_*.py` tam set + `test_phase12_2_eval_integrity.py` (SHA-256) | `tests/regression/test_phase8_ui_workflows.py`, `test_phase11_v1_0_1.py`, `test_phase10_packaging.py` |

### 5.2 Manuel Masaüstü QA Kapıları (Otomatik Testlerin Yakalayamadıkları)
Her sürüm adayında bilgisayar başında doğrulanması gereken görsel/etkileşimli kapılar:
1. **DPI & Ölçekleme:** Windows %100, %125 ve %150 ekran ölçeklemelerinde `980×660` minimum pencere ve `1920×1080` tam ekranda `QSplitter`, `QScrollArea`, `BadgeDelegate` rozetleri ve kırpma (`elide_text`) doğruluğu.
2. **Tema Kontrastı (`LIGHT_TOKENS` ↔ `DARK_TOKENS`):** Tüm 7 sayfada ve özellikle `cve_page.py` 4. sekme `QScrollArea` dikey kaydırma çubuğu, seçili satır vurgusu ve tooltip okunabilirliği.
3. **Gerçek Ağ Kesintisi & Çevrimdışı Geçiş:** Wi-Fi/Ethernet kapalıyken NVD/KEV yenileme, harici IOC zenginleştirme (mevcut önbelleğin silinmemesi ve butonların kilitli kalmaması).
4. **LM Studio Açık ↔ Kapalı Geçişi:** `TopStatusBar` ve `SidebarNav` durum rozetlerinin (`ModelStatusController`) toasts tarafından ezilmeden doğru güncellenmesi ve SOC Asistanı deterministik yedek özetinin sorunsuz çalışması.
5. **Temiz Kapanış & Tekil Örnek:** İkinci kez başlatmada mevcut pencerenin öne gelmesi, sistem tepsisinden (tray) çıkışta arka plan `QThread` veya SQLite WAL kilidi kalmaması.

### 5.3 v1.1 Sürüm Hazırlık ve Dağıtım Kontrol Listesi
- **Ön Kontroller (Paketleme Öncesi):**
  - `APP_VERSION` (`kalkan_ai/ui/desktop/main_window.py`) sürüm numarası güncellemesi (`1.0.2` → `1.1.0`).
  - Tüm `tests/unit` + `tests/integration` + `tests/security` + `tests/regression` tam PASS (`0` hata, `0` `expectedFailure`).
  - `evaluate_prescan.py` **221/221 PASS** ve `test_phase12_2_eval_integrity.py` **6/6 PASS**.
  - `py_compile` tüm proje `.py` dosyaları **%100 PASS**.
- **Temiz Windows Ortamı Doğrulaması:**
  - Boş veri dizini (sıfırdan `m001`–`m006` kurulumu) ve mevcut `v1.0.2` SQLite veritabanı kopyası üzerinde yükseltme testi (Online Backup doğrulaması dahil).
- **Sürüm Notları Şablonu (`v1.1.0`):**
  - Yeni Özellikler (4. sekme `IOC İstihbarat Arama`, bağımsız NVD/KEV yönetimi, SOC Asistanı salt okunur TI araçları).
  - Güvenlik Sertleştirmeleri (`CR-01..CR-03`, zero-width/BiDi/XSS/100K IOC koruması, tek kullanımlık `LookupConsentBroker`).
  - Performans & Kararlılık (`AsyncRunner` asenkron detay yükleme, `ThemeManager` QSS optimizasyonu, 90 günlük önbellek temizliği).
- **Geri Dönüş (Rollback) Prosedürü:**
  - Her faz öncesi yedek klasör/arşiv alınır (`..\KalkanAI_yedek_*`).
  - Veritabanı değişikliği (olması halinde) öncesi `DatabaseManager.create_verified_backup()` SHA-256 doğrulamalı yedeği otomatik oluşturur; regresyon durumunda önceki sürüm + doğrulanmış `.bak` dosyasına geri dönülür.

---

## BÖLÜM 6 — Faz Bazlı İcra Yol Haritası, Bağımlılıklar ve Hazır İş Paketleri

### Faz 1 — `PAKET 2C-3`: Sanitizasyon Paritesi, `IocType` Hizalaması ve Asenkron Detay Yükleme
1. **Hedef ve Kapsam:** `TD-01` (`_IOC_TYPE_CHOICES` 4-tür hizalaması), `TD-02` (`helpers.py` ortak sanitizasyon/tip yardımcıları → Tab 1–3 + `AlertsPage.set_ioc_intel`), `CR-04` (`load_ioc_search_detail` → `AsyncRunner` + `IncidentRepository.get_many_by_ids` N+1 giderimi), `CR-05` (`defang_all_dots` desteği), `CR-06` (manuel QA bulgusuna göre scrollbar stil cilası).
2. **Ön Koşullar / Bağımlılıklar:** `docs/QA_CHECKLIST_2C2.md` üzerindeki bilgisayar başı manuel QA'nın tamamlanması.
3. **İzinli Dosya Sınırı:**
   - `kalkan_ai/ui/desktop/helpers.py`
   - `kalkan_ai/database/repositories/incident_repo.py`
   - `kalkan_ai/ui/desktop/pages/cve_page.py`
   - `kalkan_ai/ui/desktop/pages/alerts_page.py`
   - `kalkan_ai/ui/desktop/main_window.py`
   - `tests/unit/test_pkg2c2_deep_qa.py`
   - `tests/unit/test_pkg2c_threat_intel_integration.py`
   - `docs/HANDOFF.md`, `docs/CODE_REVIEW_2C2.md`
4. **Risk Seviyesi ve Geri Dönüş Planı:** **Düşük** — DB şeması değişmez, mevcut public API imzaları korunur; sorun çıkarsa yalnızca bu 5 kaynak dosya yedekten geri alınır.
5. **Giriş / Çıkış Kriterleri:**
   - *Giriş:* `161/161 PASS` baseline + manuel QA onayı.
   - *Çıkış:* Tüm yeni testler + tam `tests/unit` **%100 PASS**, `0` `expectedFailure`, `py_compile` temiz.
6. **Doğrulama Komutu:**
   ```powershell
   $env:QT_QPA_PLATFORM='offscreen'; & 'C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe' -m unittest discover -s tests/unit -p 'test_*.py'
   ```

### Faz 2 — Performans, Önbellek Yaşam Döngüsü ve Qt Optimizasyonu (`PAKET 2D`) — **[TAMAMLANDI — 2026-12-25]**
> **Çıkış Metrikleri:** `170/170 PASS` (`tests/unit`, `QT_QPA_PLATFORM=offscreen`, `0` hata, `0` `expectedFailure`) · Süre: **`515.278s` → `152.889s`** (**%70,3 hızlanma / 3,37x**) · Yeni testler: `tests/unit/test_pkg2d_perf_and_lifecycle.py` (`4/4 PASS`).
1. **Hedef ve Kapsam:** `TD-03` (`ThemeManager.apply()` idempotent QSS + `ThemeMode` cache), `TD-04` (`ThreatIntelRepository.purge_stale_external_reputation(max_age_days=90)`), `cve_page.py` Tab 1–2 toplu tablo doldurma (`setUpdatesEnabled(False)`), `AlertsPage` arama input 200 ms debounce.
2. **Ön Koşullar / Bağımlılıklar:** Faz 1 (`PAKET 2C-3`) tamamlanmış ve %100 PASS.
3. **İzinli Dosya Sınırı:**
   - `kalkan_ai/ui/desktop/theme/theme_manager.py`
   - `kalkan_ai/database/repositories/threat_intel_repo.py`
   - `kalkan_ai/database/repositories/ioc_repo.py` *(yalnızca sayfalama eklenirse)*
   - `kalkan_ai/ui/desktop/pages/cve_page.py`
   - `kalkan_ai/ui/desktop/pages/alerts_page.py`
   - `kalkan_ai/ui/desktop/main_window.py`
   - `tests/unit/test_pkg2c2_deep_qa.py`, `docs/HANDOFF.md`
4. **Risk Seviyesi ve Geri Dönüş Planı:** **Düşük–Orta** — Tema geçişi ve test süresi doğrudan etkilenir; tüm UI testleri (`tests/unit` + `tests/regression/test_phase8_ui_workflows.py`) ile doğrulanır.
5. **Giriş / Çıkış Kriterleri:**
   - *Giriş:* Faz 1 çıkışı temiz.
   - *Çıkış:* `tests/unit` %100 PASS, `tests/regression` %100 PASS, `tests/unit` çalışma süresinde ölçülebilir düşüş.
6. **Doğrulama Komutu:**
   ```powershell
   $env:QT_QPA_PLATFORM='offscreen'; & 'C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe' -m unittest discover -s tests -p 'test_*.py'
   ```

### Faz 3 — v1.1 Güvenlik Cilası, Portable İzolasyon ve Sürüm Hazırlığı — **[TAMAMLANDI — 2026-12-25]**
> **Çıkış Metrikleri:** Tam `tests/` paketi **330/330 PASS** (`243.544s`, `0` hata, `0` `expectedFailure`) · `evaluate_prescan.py` **221/221 PASS** · `test_phase12_2_eval_integrity.py` **7/7 PASS** · Yeni testler: `tests/unit/test_v1_1_0_release.py` (`4/4 PASS`).
1. **Hedef ve Kapsam:** `TD-05` (`single_instance.py` `Local\KalkanAI_Desktop_<hash8>` mutex kapsamı + yürütülebilir dosya doğrulaması), `SocReadOnlyToolbox.lookup_ioc_intelligence()` özetlerinde zero-width/BiDi temizliği, `APP_VERSION = "1.1.0"`, tam güvenlik/regresyon/baseline kapısı (`evaluate_prescan.py` 221/221 + SHA-256 manifestleri).
2. **Ön Koşullar / Bağımlılıklar:** Faz 2 tamamlanmış ve tam test paketi yeşil.
3. **İzinli Dosya Sınırı:**
   - `kalkan_ai/single_instance.py`
   - `kalkan_ai/ai/soc_assistant.py`
   - `kalkan_ai/ui/desktop/main_window.py` *(yalnızca `APP_VERSION` ve mutex çağrısı)*
   - `tests/unit/test_v1_0_2_hardening.py` *(veya yeni `tests/unit/test_v1_1_0_release.py`)*
   - `docs/HANDOFF.md`
4. **Risk Seviyesi ve Geri Dönüş Planı:** **Orta** — Tekil örnek davranışı ve sürüm paketlemesi etkilenir; `test_phase12_1_portable_isolation.py` ve `test_phase10_packaging.py` zorunlu kapıdır.
5. **Giriş / Çıkış Kriterleri:**
   - *Giriş:* Faz 2 çıkışı temiz.
   - *Çıkış:* Tam `tests/` paketi **%100 PASS**, `evaluate_prescan.py` **221/221 PASS**, `test_phase12_2_eval_integrity.py` **6/6 PASS**, Bölüm 5.2 Manuel QA kapısı onaylı.
6. **Doğrulama Komutu:**
   ```powershell
   $env:QT_QPA_PLATFORM='offscreen'; & 'C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe' -m unittest discover -s tests -p 'test_*.py'; & 'C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe' evaluate_prescan.py
   ```

---

## BÖLÜM 7 — Faz 1 (`PAKET 2C-3`) İçin Kopyala-Yapıştır Hazır Uygulama Promptu

> Bilgisayar başında `docs/QA_CHECKLIST_2C2.md` manuel QA doğrulamasını tamamladıktan sonra aşağıdaki promptu doğrudan kullanabilirsiniz:

```markdown
# GÖREV: Faz 1 — PAKET 2C-3 Uygulaması (Sanitizasyon Paritesi, IocType Hizalaması ve Asenkron Detay Yükleme)

`docs/MASTER_PLAN_V1_1.md` Bölüm 2 ve Bölüm 6 (Faz 1) tasarımına harfiyen uyarak `PAKET 2C-3` paketini uygula.

## Kesin Kurallar ve Yasaklar
- `git` komutu kullanma. Yeni paket kurma; `pyproject.toml` veya `requirements*.txt` dosyalarına dokunma.
- Paketleme / build / EXE / installer üretme. Yeni DB migration (`MIGRATION_007`) oluşturma.
- Mevcut public API imzalarını kırma; gerçek dış ağ çağrısı yapma.
- Tüm UI/birim testlerini `QT_QPA_PLATFORM=offscreen` ile çalıştır ve tüm modal diyalogları mock'la.

## İzinli Dosya Sınırı (Başka Hiçbir Dosyaya Dokunma)
1. `kalkan_ai/ui/desktop/helpers.py`
2. `kalkan_ai/database/repositories/incident_repo.py`
3. `kalkan_ai/ui/desktop/pages/cve_page.py`
4. `kalkan_ai/ui/desktop/pages/alerts_page.py`
5. `kalkan_ai/ui/desktop/main_window.py`
6. `tests/unit/test_pkg2c2_deep_qa.py`
7. `tests/unit/test_pkg2c_threat_intel_integration.py`
8. `docs/HANDOFF.md` ve `docs/CODE_REVIEW_2C2.md`

## Uygulama Kapsamı
1. `helpers.py`: `sanitize_ui_text(raw, *, max_len=0, defang_all_dots=False)`, `safe_int(raw, default=0)`, `safe_confidence_pct(raw)`, `safe_tags_text(raw)` yardımcılarını tek kaynak olarak tanımla.
2. `cve_page.py`: `_IOC_TYPE_CHOICES` listesini `IocType` ile hizala (`email` seçeneğini kaldır — `TD-01`); Tab 1, Tab 2 ve Tab 3'ü ortak `helpers` yardımcılarına geçir (`TD-02`, `CR-05`); `set_ioc_detail_busy()` ve `set_ioc_detail_error(indicator_id, message, *, request_generation=None)` ekle.
3. `alerts_page.py`: `set_ioc_intel()` içinde ortak `helpers.sanitize_ui_text` ve `helpers.safe_confidence_pct` kullan (`TD-02`).
4. `incident_repo.py`: `get_many_by_ids(incident_ids: list[str], *, limit: int = 100) -> list[IncidentRecord]` parametreli `IN (...)` metodunu ekle (`CR-04`).
5. `main_window.py`: `_list_linked_incidents_for_indicator()` metodunu `get_many_by_ids()` kullanacak şekilde güncelle ve `load_ioc_search_detail()` metodunu `AsyncRunner` ile arka plana al (`request_generation` + `set_ioc_detail_error` korumalı).
6. Testler: `test_pkg2c2_deep_qa.py` ve `test_pkg2c_threat_intel_integration.py` içinde `TD-01`, `TD-02`, `CR-04` ve `CR-05` için deterministik offscreen testler ekle.

## Doğrulama ve Çıkış Kapısı
Sırasıyla `py_compile`, hedefli testler (`test_pkg2c2_deep_qa.py`, `test_pkg2c_threat_intel_integration.py`, `test_pkg2a_threat_intel.py`, `test_pkg2b_ioc_enrichment.py`) ve tam `tests/unit` paketini `QT_QPA_PLATFORM=offscreen` ile çalıştır; %100 PASS (`0` hata, `0` expectedFailure) olduğunda `docs/HANDOFF.md` ve `docs/CODE_REVIEW_2C2.md` dosyalarını güncelle.
```
