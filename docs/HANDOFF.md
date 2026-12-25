# KALKAN AI — Teknik Devam Notu (`HANDOFF.md`)

**Tarih:** 2026-12-25  
**Son Tamamlanan Aşama:** `v1.1.0` Faz 3 Tamamlandı (Portable Tekil Örnek İzolasyonu `TD-05`, SOC Asistanı BiDi/Zero-Width Temizliği ve Tam Proje Çıkış Kapısı)  
**Sonraki Aşama:** Kullanıcı tarafından `v1.1.0` final EXE/Installer derlemesi ve GitHub Release yayını

---

## 1. PAKET 2C-2 Kapsamında Yapılan Değişiklikler

1. **`CveIntelPage` 4. Sekme — `IOC İstihbarat Arama` (`kalkan_ai/ui/desktop/pages/cve_page.py`):**
   - Mevcut 3 sekme (`CVE & NVD / KEV`, `Çevrimdışı Feed'ler`, `İstihbarat Kaynakları`) ve tüm `CveIntelPage` public API'si korunarak 4. sekme (`IOC İstihbarat Arama`) eklendi.
   - İlk açılışta sıfır otomatik sorgu (boş durum); çift generation stale-response koruması (`_ioc_search_list_generation`, `_ioc_search_detail_generation`).
   - Dikey `QSplitter` + alt detay alanında `QScrollArea` içinde 4 ayrı salt okunur `KalkanTableWidget` (`ioc_search_table`, `ioc_search_feed_table`, `ioc_search_external_table`, `ioc_search_incidents_table`).
   - Gerçek DB `incident_id` (`Qt.ItemDataRole.UserRole`) ile `AlertsPage.select_incident_by_id()` navigasyonu (`alerts_page.py` değiştirilmedi).
   - `_sanitize_ioc_ui_text()`, `defang_text()`, `plain_tooltip_text()`, `PlainText`, `blockSignals(True)` + `setUpdatesEnabled(False)` + `setSortingEnabled(False)` ve `apply_theme(tokens)`.
2. **`KalkanWindow` Servis Enjeksiyonları ve 4. Sekme Bağlantıları (`kalkan_ai/ui/desktop/main_window.py`):**
   - `CveAnalyzer(..., threat_intel_repo=self.threat_intel_repo)` ve `SocReadOnlyToolbox(..., threat_intel_repo=self.threat_intel_repo)` enjeksiyonları tamamlandı.
   - 4. sekme arama, detay, olay navigasyonu ve ortak onay kapılı harici zenginleştirme (`request_external_ioc_enrichment` / `run_external_ioc_enrichment`) bağlantıları eklendi.
3. **Derin Denetim, İzole Stres Testleri ve Tasarım Dokümanları (Üretim Koduna Dokunulmadan):**
   - `docs/CODE_REVIEW_2C2.md`: `CR-01`..`CR-06` bulgularının tamamı **Çözüldü** (`0` açık bulgu).
   - `tests/unit/test_pkg2c2_deep_qa.py`: 11 offscreen fuzz/stres/şema/asenkron detay/tema QSS testi (**11/11 PASS**, `0` `expectedFailure`).
   - **PAKET 2C-3 Özeti:**
     - `helpers.py`: Ortak `sanitize_ui_text(..., defang_all_dots=...)`, `safe_int()`, `safe_confidence_pct()`, `safe_tags_text()` tanımlandı; `cve_page.py` (Tab 1–3) ve `alerts_page.py` (`set_ioc_intel`) tek kaynağa geçirildi (`TD-02`, `CR-05`).
     - `cve_page.py`: `_IOC_TYPE_CHOICES` 4 geçerli `IocType` ile hizalandı (`"email"` kaldırıldı, placeholder güncellendi — `TD-01`), üst alt başlık `wordWrap=True` yapıldı, `set_ioc_detail_busy()` ve `set_ioc_detail_error()` eklendi.
     - `incident_repo.py` & `main_window.py`: `get_many_by_ids()` (boş-güvenli, tekilleştirilmiş, `1..200` sınırlı parametreli `IN (...)`) ile N+1 sorgu kaldırıldı; `load_ioc_search_detail()` `AsyncRunner` + `_ioc_detail_inflight_count` + `request_generation` ile arka plana alındı (`CR-04`).
     - `stylesheet.py`: `ThemeTokens` tabanlı `QTabWidget::pane`, `QTabBar::tab`, `QTabBar::tab:selected`, `QLabel[role="section-title"]`, `QScrollArea` viewport, `QTableCornerButton::section` ve kontrastlı `QScrollBar` kuralları ile koyu tema beyaz-üstüne-beyaz hatası giderildi (`CR-06`).
   - **PAKET 2D Özeti (Faz 2):**
     - `theme_manager.py`: `_STYLESHEET_CACHE` + idempotent `apply()` / `apply_theme(app, mode, *, force=False)` ile gereksiz global QSS repolish kaldırıldı (`TD-03`; tam `tests/unit` süresi `515.278s → 152.889s`, **%70,3 hızlanma**).
     - `threat_intel_repo.py` & `main_window.py`: `purge_stale_external_reputation(max_age_days=90)` (`1..3650` clamp) eklendi ve açılışta hata-yutucu loglu temizlik bağlandı (`TD-04`).
     - `cve_page.py`: Tab 1–2 (`set_feed_imports`, `set_feed_entries`, `set_threat_sources`) `try/finally` ile `setUpdatesEnabled(False)` + `blockSignals(True)` + `setSortingEnabled(False)` korumasına alındı.
     - `alerts_page.py`: 200ms tek-atımlı `QTimer` arama debounce, Enter anında flush ve `closeEvent`/`stop_timers()` temizliği eklendi.
     - `tests/unit/test_pkg2d_perf_and_lifecycle.py`: 4 yeni deterministik offscreen test eklendi (**4/4 PASS**).
   - **Faz 3 Özeti (`v1.1.0` Güvenlik Cilası & Tam Çıkış Kapısı):**
     - `single_instance.py` & `main_window.py`: `build_scoped_mutex_name(data_dir)` (`Local\KalkanAI_Desktop_<sha256_8>`) ile portable/kurulu örnek izolasyonu ve `bring_existing_window_to_front()` yürütülebilir dosya doğrulaması (yetki hatasında güvenli fallback) eklendi (`TD-05`).
     - `soc_assistant.py`: `SocReadOnlyToolbox.lookup_ioc_intelligence()` özetlerinden zero-width/BiDi karakterleri LLM bağlamına girmeden temizlendi.
     - `tests/unit/test_v1_1_0_release.py`: 4 yeni sürüm hazır olma & güvenlik testi eklendi (**4/4 PASS**).
   - `docs/QA_CHECKLIST_2C2.md`: Bilgisayar başında uygulanacak 16 maddelik masaüstü manuel QA kontrol listesi.
   - `docs/DESIGN_NEXT_PACKAGE.md`: `PAKET 2C-3` için kod yazmadan teknik tasarım, risk analizi ve uygulama planı.
   - `docs/MASTER_PLAN_V1_1.md`: Kalkan AI v1.1 için salt okunur 6 bloklu kapsamlı mimari envanter, teknik borç röntgeni (`TD-01`..`TD-07`, `CR-04`..`CR-06`), STRIDE yerel SOC tehdit modeli, performans/Qt yaşam döngüsü planı, test/QA/sürüm matrisi, 3 fazlı icra yol haritası ve Faz 1 (`PAKET 2C-3`) hazır uygulama promptu.

---

## 2. Değiştirilen ve Oluşturulan Dosyalar

- **PAKET 2C-2 Üretim ve Mevcut Test Dosyaları (ilk tur):**
  - `kalkan_ai/ui/desktop/pages/cve_page.py`
  - `kalkan_ai/ui/desktop/main_window.py`
  - `tests/unit/test_pkg2a_threat_intel.py`
  - `tests/unit/test_pkg2c_threat_intel_integration.py`
- **Derin QA & Tasarım Turu Yeni Dosyaları (üretim koduna dokunulmadı):**
  - `docs/CODE_REVIEW_2C2.md`
  - `tests/unit/test_pkg2c2_deep_qa.py`
  - `docs/QA_CHECKLIST_2C2.md`
  - `docs/DESIGN_NEXT_PACKAGE.md`
- **Güncellenen Dokümanlar:**
  - `docs/HANDOFF.md`
  - `docs/OVERNIGHT_REPORT.md`
- **Dokunulmayanlar:** `alerts_page.py`, `m001`–`m006`, `PhishingEngine`, `RiskScoringEngine`, `AnalysisService`, değerlendirme veri setleri ve `release/SHA256SUMS*.txt`.

---

## 3. Çalışma Ortamı ve Yapılandırma Bilgileri

- **Python Sürümü:** `Python 3.15.0 (tags/v3.15.0:d220409, Oct 9 2026) [MSC v.1951 64 bit (AMD64)]`
- **Kullanılan Python Yorumlayıcısı:** `C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe`
- **Varsayılan LM Studio Model Kimliği (`kalkan_ai/core/config.py`):** `qwen/qwen3.5-9b` (`LM_STUDIO_BASE_URL`: `http://127.0.0.1:1234/v1`)
- **Son Veritabanı Migration Numarası:** `MIGRATION_006` (`m006_threat_intelligence.py`)

---

## 4. Test ve Doğrulama Sonuçları (2026-12-25)

| Kontrol | Komut | Sonuç |
|---|---|---|
| **Tam Proje Test Paketi (`tests/` — unit+integration+security+regression+eval)** | `QT_QPA_PLATFORM=offscreen` + `unittest discover -s tests -p 'test_*.py'` | **330/330 PASS (`243.544s`, `0` hata, `0` `expectedFailure`, `0` regresyon)** |
| **Deterministik Baseline (`evaluate_prescan.py`)** | `python evaluate_prescan.py` | **221/221 PASS (`core 53/53`, `holdout 28/28`, `pro_100 100/100`, `independent_realistic 40/40`)** |
| **Eval SHA-256 Bütünlük Testi (`test_phase12_2_eval_integrity.py`)** | `python -m unittest tests/unit/test_phase12_2_eval_integrity.py` | **7/7 PASS** |

### Bilgisayar Başında Kısa Doğrulama Adımları
1. Aşağıdaki tek satırlık komutla tüm birim testlerini doğrulayın:
   ```powershell
   $env:QT_QPA_PLATFORM='offscreen'; & 'C:\Users\husey\AppData\Local\Python\pythoncore-3.15-64\python.exe' -m unittest discover -s tests/unit -p 'test_*.py'
   ```
2. Uygulamayı başlatıp `docs/QA_CHECKLIST_2C2.md` içindeki 5 bölümü (boş açılış, arama/4 tablo, XSS/uzun girdi, çevrimdışı/onay kapısı, `AlertsPage` navigasyonu ve Koyu/Açık tema) tıklayarak doğrulayın.
3. Manuel QA sonrası `docs/CODE_REVIEW_2C2.md` ve `docs/DESIGN_NEXT_PACKAGE.md` üzerinden `PAKET 2C-3` (`CR-01`..`CR-04`) için onay verin.
