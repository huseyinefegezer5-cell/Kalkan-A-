# Kalkan AI v1.5.0 — Gece Otonom Geliştirme Sabah Raporu

**Tarih:** 26 Aralık 2026  
**Temel Sürüm:** `v1.4.0` (`4323db7`) → **Hedef Sürüm:** `v1.5.0`  
**Genel Durum:** **TÜM FAZLAR VE 5 ÇIKIŞ KAPISI + DAĞITIM PAKETLEMESİ `%100 PASS`**  
**Git Durumu:** Çalışma ağacı temiz bırakıldı; `git push`, `git tag` veya `git reset` çalıştırılmadı (`v1.4.0` ile doğrudan diff incelenebilir).

---

## 1. Faz Bazlı Özet Durum Tablosu

| Faz | Paket | Kapsam | Ara Kapı Sonucu | Durum |
|---|---|---|---|---|
| **Faz 1** | **PAKET 4F** | Vaka Takibi & Analist Notları (`m008`, `incident_notes`, `case_audit_log`, Uyarı Merkezi UI/filtre) | 43/43 test PASS (`9.44s`), `py_compile` exit 0 | **PASS** |
| **Faz 2** | **PAKET 4E** | SQLite FTS5 + BM25 Yerel RAG (5 kaynak, sorgu temizleyici, `<UNTRUSTED_LOCAL_CONTEXT>`, Asistan UI) | 24/24 test PASS (`2.16s`), `py_compile` exit 0 | **PASS** |
| **Faz 3** | **PAKET 4H** | OASIS STIX 2.1 JSON & Vaka Paketi (`.zip`) + `MANIFEST_SHA256.json` + Uyarı Merkezi dışa aktarım | 19/19 test PASS (`2.45s`), `py_compile` exit 0 | **PASS** |
| **Faz 4** | **PAKET 4G** | Sistem Tepsisi (`TrayManager`) & Akıllı Bildirim Motoru (cooldown, spam sınırı, `closeEvent` matrisi) | 23/23 test PASS (`5.98s`), `py_compile` exit 0 | **PASS** |
| **Faz 5** | **v1.5.0 Release** | Wiring Audit, Sürüm Hizalaması (`1.5.0`), 5 Zorunlu Çıkış Kapısı, PyInstaller/Inno Setup Paketleme | 5/5 Kapı PASS + Setup/Portable/SHA256 doğrulandı | **PASS** |

---

## 2. Eklenen ve Değiştirilen Dosyalar

### Yeni Eklenen Dosyalar (16 dosya)
- `kalkan_ai/database/migrations/m008_case_management.py` — İdempotent ve geriye dönük uyumlu Migration 008 (`case_status`, `case_priority`, `case_tags`, `case_updated_at`, `incident_notes`, `case_audit_log`).
- `kalkan_ai/database/migrations/m009_local_rag_fts5.py` — İdempotent Migration 009 (`rag_documents` + `rag_documents_fts` FTS5 sanal tablosu; FTS5 yoksa güvenli degrade).
- `kalkan_ai/database/repositories/rag_repo.py` — Yerel RAG şema/CRUD/BM25/LIKE repository katmanı (servis katmanında sıfır DDL).
- `kalkan_ai/services/local_rag_index.py` — Sıfır dış bağımlılıklı SQLite FTS5 + BM25 Yerel RAG servisi (sorgu temizleyici, Türkçe katlamalı fallback, 3.000 karakterlik `<UNTRUSTED_LOCAL_CONTEXT>` oluşturucu).
- `kalkan_ai/reporting/stix_exporter.py` — Saf Python `stdlib` OASIS STIX 2.1 bundle üreticisi ve yerleşik çevrimdışı `validate_stix21_bundle()` doğrulayıcısı.
- `kalkan_ai/reporting/case_bundle_exporter.py` — Zip Slip korumalı `.zip` Vaka Paketi üreticisi ve `MANIFEST_SHA256.json` bütünlük doğrulayıcısı.
- `kalkan_ai/ui/tray_manager.py` — `QSystemTrayIcon` tabanlı `TrayManager` (offscreen-safe) ve `SmartNotificationEngine` (yüksek/kritik eşik, cooldown, kayan pencere spam sınırı).
- `docs/RELEASE_NOTES_v1.5.0.md` — v1.5.0 Türkçe sürüm notları.
- `docs/V1_5_0_AUDIT_FINDINGS.md` — Salt okunur genel denetim bulguları ve yama yol haritası.
- `docs/OVERNIGHT_V1_5_0_REPORT.md` — Bu sabah ve final yama raporu.
- `tests/unit/test_pkg4f_case_management.py`
- `tests/unit/test_pkg4e_local_rag_fts5.py`
- `tests/unit/test_pkg4h_stix21_case_bundle.py`
- `tests/unit/test_pkg4g_system_tray_notifications.py`
- `tests/unit/test_v1_5_0_audit_wiring.py`
- `tests/unit/test_v1_5_0_release.py`

### Değiştirilen Mevcut Dosyalar (30 dosya)
- **Çekirdek & Veritabanı:** `kalkan_ai/__init__.py`, `kalkan_ai/core/schemas.py`, `kalkan_ai/database/migrations/__init__.py`, `kalkan_ai/database/repositories/incident_repo.py`, `kalkan_ai/database/repositories/analysis_repo.py`, `kalkan_ai/incidents/incident_manager.py`, `kalkan_ai/services/__init__.py`, `kalkan_ai/services/demo_seed_service.py`, `kalkan_ai/reporting/__init__.py`, `kalkan_ai/engines/file_static_analyzer.py` (döngüsel import giderimi).
- **Yapay Zekâ & RAG:** `kalkan_ai/ai/prompt_manager.py`, `kalkan_ai/ai/soc_assistant.py`.
- **Masaüstü Arayüzü & Denetleyiciler:** `kalkan_ai/ui/desktop/helpers.py`, `kalkan_ai/ui/desktop/main_window.py`, `kalkan_ai/ui/desktop/pages/alerts_page.py`, `kalkan_ai/ui/desktop/pages/assistant_page.py`, `kalkan_ai/ui/desktop/widgets/settings_dialog.py`, `kalkan_ai/ui/desktop/controllers/__init__.py`, `kalkan_ai/ui/desktop/controllers/ui_state.py`, `kalkan_ai/ui/desktop/controllers/demo_controller.py`, `kalkan_ai/ui/desktop/controllers/sentinel_controller.py`.
- **Dil Katalogları (100% TR/EN paritesi):** `kalkan_ai/locales/tr.json`, `kalkan_ai/locales/en.json`.
- **Derleme & Kurulum Metaverisi:** `build_installer.bat`, `installer/KalkanAI.iss`, `installer/version_info.txt`.
- **Tarihsel Sürüm/Migration Test Güncellemeleri:** `tests/unit/test_pkg3h_mitre_playbooks.py`, `tests/unit/test_v1_3_0_release.py`, `tests/unit/test_v1_4_0_audit_wiring.py`, `tests/unit/test_v1_4_0_release.py`.

---

## 3. 5 Zorunlu Çıkış Kapısı — Gerçek Komut Sonuçları

1. **Kapı 1 — `py_compile` (Tüm değişen ve yeni `.py` dosyaları):**
   - Sonuç: **PASS** — `36` Python dosyası hatasız derlendi (`exit code 0`).
2. **Kapı 2 — v1.5.0 Wiring Audit + Release + 4 Yeni Paket Testi (`4F`, `4E`, `4H`, `4G`):**
   - Komut: `QT_QPA_PLATFORM=offscreen python -m unittest tests.unit.test_v1_5_0_audit_wiring tests.unit.test_v1_5_0_release tests.unit.test_pkg4f_case_management tests.unit.test_pkg4e_local_rag_fts5 tests.unit.test_pkg4h_stix21_case_bundle tests.unit.test_pkg4g_system_tray_notifications`
   - Sonuç: **PASS** — `Ran 19 tests in 3.419s · OK` (`exit code 0`).
3. **Kapı 3 — Tam Birim Test Paketi (`tests/unit`):**
   - Komut: `QT_QPA_PLATFORM=offscreen python -m unittest discover -s tests/unit -p "test_*.py"`
   - Sonuç: **PASS** — `Ran 291 tests in 36.496s · OK` (0 hata, 0 atlama, asılı kalmadan temiz çıkış, `exit code 0`).
4. **Kapı 4 — Deterministik Ön Tarama Değerlendirmesi (`evaluate_prescan.py`):**
   - Komut: `python evaluate_prescan.py`
   - Sonuç: **PASS** — **`221/221`** (`main=53/53`, `holdout=28/28`, `pro_100=100/100`, `independent_realistic=40/40`, `accuracy=1.0`, `fpr=0.0`, `exit code 0`).
5. **Kapı 5 — Çekirdek Smoke, Paketleme, Regresyon ve Güvenlik Kapısı:**
   - Komut: `QT_QPA_PLATFORM=offscreen python -m unittest tests.test_basics tests.regression.test_phase10_packaging tests.regression.test_phase8_ui_workflows tests.regression.test_post_phase8_qa_fixes tests.security.test_phase12_1_ui_safety tests.security.test_phase12_1_sanitization`
   - Sonuç: **PASS** — `Ran 60 tests in 4.116s · OK` (`exit code 0`).

---

## 4. Dağıtım Paketlemesi (`build_installer.bat --rebuild-exe --no-pause`)

`IOC & CVE` sekmesi mini UI yaması dahil tüm kapılar `%100` yeşil geçtikten sonra temiz yeniden derleme tamamlandı (`Duration: 1m29s`, `exit code 0`) ve `test_v1_5_0_release.py` + `test_v1_5_0_audit_wiring.py` paketleme sonrası tekrar çalıştırılarak (`4/4 OK`, `0.855s`) SHA-256 doğrulaması yapıldı:

| Dosya | Boyut | SHA-256 |
|---|---|---|
| `release/KalkanAI_Setup_v1.5.0.exe` | 55,208,559 bayt (~52.6 MB) | `C62009E9A16CD710C713829C5CF7D6014120A1BBDE8193E82F249C8E3778D9C4` |
| `release/KalkanAI_Portable_v1.5.0.zip` | 74,130,435 bayt (~70.7 MB) | `A5FC9D0AD0FE4E82A887883E17B8D1105E14EA3F27C460F80F5D34E7CEC3EC21` |
| `release/SHA256SUMS_v1.5.0.txt` | Doğrulama manifesti | `test_v1_5_0_release.py` ile birebir doğrulandı |

---

## 4B. Genel Denetim Sonrası Yama, Canlı QA UI Cilalama ve Final Doğrulama Özeti

- **Final Kapı Sonuçları (Son Derleme):**
  - **Kapı 1 (`py_compile`):** `207/207` `.py` dosyası PASS (`exit code 0`).
  - **Kapı 2 (Tam Test Ağacı — `tests/` kökü):** **`Ran 452 tests in 69.401s · OK`** (**0 FAIL, 0 ERROR, 0 RuntimeWarning**, temiz kapanış, `exit code 0`).
  - **Kapı 3 (`evaluate_prescan.py`):** **`221/221 PASS`** (`accuracy=1.0`, `fpr=0.0`, `exit code 0`).
  - **Kapı 4 (i18n Eşitliği + Wiring & Release):** `tr.json` (`651`) == `en.json` (`651`), `0` eksik/boş/placeholder farkı; `test_v1_5_0_audit_wiring.py` & `test_v1_5_0_release.py` `4/4 PASS`.
  - **Kapı 5 (Final Paketleme):** `build_installer.bat --rebuild-exe --no-pause` (`exit code 0`) + paketleme sonrası `test_v1_5_0_release.py` `PASS`.
- **Canlı Windows QA UI Cilalama Düzeltmeleri:**
  - **Uyarı Merkezi (`alerts_page.py`, `data_table.py`, `stylesheet.py`):** `Özet` sütunu `QHeaderView.Stretch`, rozet sütunları (`Önem`, `Durum`, `Öncelik`) `BadgeDelegate.sizeHint()` + `ResizeToContents` ile kırpılmasız/yatay kaydırmasız hâle getirildi; 6 detay sekmesi kompakt başlıklar ve daraltılmış `QTabBar::tab` padding ile `980px`'te kaydırma oksuz (`setUsesScrollButtons(False)`) sığıyor; **İş Akışı & Notlar** sekmesinde vaka üst çubuğu sadeleştirilip **Analist Notları** doğrudan üstte scroll olmadan görünür kılındı; alttaki 7 buton 2 kompakt `QMenu` açılır menüde (`Durum İşlemleri` / `Status Actions`, `Dışa Aktar` / `Export`) geriye dönük uyumlu `QAction` referanslarıyla toplandı.
  - **Yerel SOC Asistanı (`assistant_page.py`, `soc_assistant.py`, `prompt_manager.py`):** `UNTRUSTED_INPUT` / `UNTRUSTED_LOCAL_CONTEXT` / `UNTRUSTED_SCAN_DATA` içsel etiketlerinin `dayanak_kayitlar` listesine sızması hem sistem/kullanıcı prompt kuralıyla hem kesin regex filtresiyle kapatıldı; 3 hızlı soru çipi TR/EN kısa etiket + tam soru tooltip/tıklama ile kırpılmasız sığdırıldı; `QFrame#ragSourcesFrame` kapsamlı QSS ile **Kullanılan Yerel Kaynaklar (RAG)** başlığındaki istenmeyen kutu çerçevesi kaldırıldı.
- **Kapatılan P1 Bulguları (4/4):**
  - `P1-01`: Tüm RAG DDL ifadeleri `m009_local_rag_fts5.py` + `rag_repo.py` katmanına taşındı; `test_phase4_service_security.py` kuralına dokunulmadan PASS.
  - `P1-02`: `test_phase4_service_security.py` `incidents` sütun listesi `m008` 16 sütuna hizalandı ve `filter_incidents` SQLi koruması eklendi.
  - `P1-03`: `sanitize_fts5_tokens()` sorgu/token uzunluk sınırı (`1024`/`64`) ve `_search_like_fallback()` `OperationalError` koruması eklendi (`100.000` karakterlik sorguda çökme yok).
  - `P1-04`: `stix_exporter.py` içinde `redact_url_secrets()` ile URL SCO `value` ve `indicator.pattern` sır sızıntısı kapatıldı.
- **Kapatılan P2 Bulguları (10/10):**
  - `P2-01`: `bm25(rag_documents_fts, 0.0, 0.0, 2.0, 1.0)` ile `title > body` ağırlıklandırması düzeltildi ve testle kanıtlandı.
  - `P2-02`: `verify_case_bundle_zip()` ekstra/tekrarlı arşiv dosyalarını ve tip dışı `size_bytes` değerlerini kontrollü hata ile reddediyor.
  - `P2-03`: `delete_incident_note()` silinen notu legacy `incidents.analyst_notes` alanıyla atomik senkronize ediyor.
  - `P2-04`: `delete_all_operational_data()` ve `clear_logs()` `rag_documents` / `rag_documents_fts` indeksini ve asistan önbelleğini temizliyor.
  - `P2-05`: `assistant_page.py`, `alerts_page.py` ve `main_window.py` içindeki sabit Türkçe / `LM Studio` metinleri `tr.json`/`en.json` anahtarlarına ve dinamik backend adına taşındı.
  - `P2-06`: FTS5 boş dönüş davranışı, Türkçe `fold_turkish` fallback eşleştirmesi ve açık `rule_engine_provider` varken `demo_mode=True` kural motoruna düşmeme düzeltildi.
  - `P2-07`: `_on_service_notification()` benzersiz `event_key` (`incident_id` / `analysis_id` / içerik SHA-1 özeti) ile farklı olayların aynı cooldown kovasında bastırılmasını önledi.
  - `P2-08`: `AlertsPage` `workflow_tab` `QScrollArea` içine alındı ve `filter_row` iki satıra bölünerek `980x660` taşma/kırpılma giderildi.
  - `P2-09`: Geçersiz IP IOC'leri reddediliyor/atlanıyor; `validate_stix21_bundle()` `modified >= created` ve `last_observed >= first_observed` kontrollerini yapıyor.
  - `P2-10`: `AlertsPage.retranslate_ui()` sekme 1–3 sayaçlarını (`(N)`) koruyor.
- **Kapatılan Düşük Riskli P3 Bulguları (9/10):** `P3-01` (Windows ayrılmış dosya adları & `\x00`), `P3-02` (güvenli `risk_score` int dönüşümü), `P3-03` (`replace_all_documents` toplu insert), `P3-04` (`_last_by_key` sert 256 üst sınırı), `P3-05` (`demo_controller`/`i18n_controller` 3 `RuntimeWarning` giderildi), `P3-06` (Demo çıkışında `TrayPreferencesController` yenileme), `P3-07` (`"sn"`/`"s"` cooldown son eki), `P3-09` (`main_window.py` kullanılmayan import temizliği), `P3-10` (vaka/not değişiminde artımlı RAG + `soc_assistant.clear_cache()`).
- **Bilinçli Olarak Ertelenen P3 (1/10):** `P3-08` (`incident_report.html` şablonuna 4F yapılandırılmış vaka alanlarının eklenmesi — `IncidentReportData` dış arayüzünü genişleten şablon değişikliği gerektirdiği için v1.5.0 dondurma kapsamında dokunulmadı; tüm 4F meta verisi ve notlar paketteki `case_metadata_and_notes.json` ve `stix21_bundle.json` içinde eksiksiz yer almaktadır).

---

## 5. Dikkat Edilmesi Gereken Noktalar

- **Sıfır Harici Bağımlılık:** Yeni hiçbir `pip` paketi eklenmedi; tüm özellikler Python 3.15 standart kütüphanesi (`sqlite3` FTS5 3.53.4, `zipfile`, `hashlib`, `uuid`, `json`) ve mevcut `PySide6` ile geliştirildi.
- **Kapanış Varsayılanı:** *Pencere kapatıldığında sistem tepsisine küçült* ayarı varsayılan olarak **kapalı** (`False`) tutulur; mevcut kapanış alışkanlığını ve otomatik testleri etkilemeden kullanıcı Ayarlar'dan açtığında aktifleşir.
- **Döngüsel Import İyileştirmesi:** `kalkan_ai/engines/file_static_analyzer.py` içinde `extract_email_text` import'u gecikmeli hale getirilerek `tests/test_basics.py` ve `test_phase12_1_portable_isolation.py` modüllerindeki erken import çakışması kalıcı olarak giderildi.
- **Demo Modu İzolasyonu:** Vaka notları, FTS5 RAG indeksi, STIX 2.1 / `.zip` dışa aktarımları (`demo-mode` etiketi ve demo afişi ile) ve tepsi tercihleri Demo Modunda gerçek `soc_logs.sqlite3` veritabanından tamamen izole çalışır.

---

## 6. Sabah Canlı Arayüz İçin 5 Dakikalık QA Kontrol Listesi

1. **Vaka Takibi & Notlar (1 dk) — Demo Modu → Uyarı Merkezi:**
   - Sağ üstten **Ayarlar → Demo & Veri Yönetimi → Demo Moduna Gir** seçin.
   - `INC-DEMO-001` olayını açın, üst filtreden **Vaka: Tümü / Öncelik: Tümü** kombinasyonlarını deneyin.
   - **İş Akışı & Notlar** sekmesinde vaka durumunu **Kapsam Altında**, önceliği **Kritik** yapıp **Vaka Kaydet**'e basın; yeni bir analist notu ekleyip tablo + zaman damgasını ve **Seçili Notu Sil** işlemini doğrulayın.
2. **Yerel FTS5 RAG (1 dk) — SOC Asistanı:**
   - **SOC Asistanı** sayfasında **Yerel Bilgi Tabanı (RAG)** onay kutusunun açık olduğunu ve **İndeksi Yenile** düğmesiyle belge sayısının (`FTS5`) güncellendiğini görün.
   - Bir soru sorun (LM Studio/Ollama kapalı olsa bile); yanıt altındaki **Kullanılan Yerel Kaynaklar (RAG)** rozetlerinden `[INC-DEMO-001]` rozetine tıklayınca Uyarı Merkezi'ndeki ilgili olaya zıpladığını doğrulayın.
3. **STIX 2.1 & Vaka Paketi (`.zip`) Dışa Aktarımı (1 dk) — Uyarı Merkezi:**
   - `INC-DEMO-001` seçiliyken **STIX 2.1 JSON Dışa Aktar** ve **Vaka Paketi (.zip) Dışa Aktar** düğmelerini test edin.
   - Oluşan `.zip` içinde 5 dosyanın (`stix21_bundle.json`, `incident_report.html`, `timeline.json`, `case_metadata_and_notes.json`, `MANIFEST_SHA256.json`) bulunduğunu doğrulayın.
4. **Sistem Tepsisi & Akıllı Bildirimler (1 dk) — Ayarlar → Genel & Görünüm:**
   - *Pencere kapatıldığında sistem tepsisine küçült* seçeneğini açın, pencerenin `X` düğmesine basınca pencerenin gizlenip Windows sistem tepsisinde kaldığını doğrulayın.
   - Tepsi simgesine sağ tıklayıp **Göster / Gizle**, **Olaylar**, **Aktif Nöbetçi Durumu** ve **Tamamen Çık** öğelerini kontrol edin.
5. **Canlı Dil & Tema Geçişi (1 dk):**
   - `TR ↔ EN` ve `Açık ↔ Koyu Tema` geçişlerini yapıp Uyarı Merkezi vaka filtreleri, Asistan RAG rozetleri, dışa aktarım düğmeleri ve sistem tepsisi menüsünün eksiksiz güncellendiğini doğrulayın.
   - Demo Modundan çıkıp gerçek veritabanında `INC-DEMO-001` kalıntısı olmadığını teyit edin.
