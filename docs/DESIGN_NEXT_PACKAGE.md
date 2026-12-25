# Sonraki Geliştirme Paketi — Teknik Tasarım Taslağı (`DESIGN_NEXT_PACKAGE.md`)

**Tarih:** 2026-12-25  
**Önerilen Paket Adı:** `PAKET 2C-3` (Threat Intelligence UI Sertleştirme, Asenkron Detay Yükleme & Operasyonel Cilalama)  
**Ön Koşul:** `docs/QA_CHECKLIST_2C2.md` üzerindeki bilgisayar başı manuel QA doğrulamasının tamamlanması.

---

## 1. Kapsam ve Hedefler

Blok 1 salt okunur derin incelemesi (`docs/CODE_REVIEW_2C2.md`) ve Blok 2 izole stres/fuzz testleri (`tests/unit/test_pkg2c2_deep_qa.py`) sonucunda tespit edilen 3 Orta ve 3 Düşük bulgunun kapatılması ile 4. sekmenin tam asenkron ve şema-dayanıklı hale getirilmesi hedeflenir:

1. **Sanitizasyon Sertleştirmesi (`CR-01`, `CR-05`):**
   - Zero-width karakterler (`\u200b`, `\u200c`, `\u200d`, `\u2060`), Arapça Harf İşareti (`\u061c`) ve C1 kontrol bloğu (`\x80-\x9f`) temizliğinin `_sanitize_ioc_ui_text()` içine eklenmesi.
   - `ioc_type in {"domain", "url"}` kayıtları için özel TLD'ler (`.invalid`, `.local`, `.onion`) dahil tutarlı defang seçeneği.
2. **Bozuk/Eksik Şema Dayanıklılığı (`CR-02`):**
   - `set_ioc_search_results()` ve `set_ioc_search_detail()` içinde sayısal olmayan `id`/`seen_count`/`confidence`, `NaN`/`inf` float değerleri, `None` koleksiyonlar ve liste olmayan `tags` alanları için güvenli dönüştürücü yardımcılar (`_safe_int`, `_safe_confidence_pct`).
3. **Arama Hatası Durum Etiketi & Asenkron Detay Yükleme (`CR-03`, `CR-04`):**
   - `CveIntelPage.set_ioc_search_error(message, *, request_generation=None)` ile hata yolunda durum etiketinin `"aranıyor…"` metninde kalmasının önlenmesi.
   - `main_window.py` içindeki `load_ioc_search_detail()` çağrısının `AsyncRunner` ile arka plana alınması ve `_list_linked_incidents_for_indicator()` içindeki N+1 `incident_repo.get()` döngüsünün tek parametreli SQL sorgusuna indirilmesi.
4. **Görsel & Tema Cilası (`CR-06`):**
   - Manuel QA sırasında koyu/açık temada `QScrollArea` kaydırma çubuğu kontrastında eksiklik görülürse `apply_theme(tokens)` üzerinden stil bağlanması.

---

## 2. Etkilenecek Dosyalar ve Önerilen Mimari Değişiklikler

| Dosya | Önerilen Değişiklik (Kod Yazmadan Tasarım) |
|---|---|
| `kalkan_ai/ui/desktop/pages/cve_page.py` | - `_ZERO_WIDTH_AND_BIDI_RE` (silinecekler) ve `_CTRL_CHAR_RE` (boşluğa çevrilecekler) ayrımı (`CR-01`).<br>- `_safe_int()`, `_safe_confidence_pct()` (`math.isfinite` + `[0, 100]` clamp) ve `list(x or ())` korumaları (`CR-02`).<br>- `set_ioc_search_error(message, *, request_generation=None)` public metodu (`CR-03`). |
| `kalkan_ai/ui/desktop/main_window.py` | - `search_ioc_intelligence.failed()` içinde `cve_page.set_ioc_search_error(..., request_generation=gen)` çağrısı (`CR-03`).<br>- `load_ioc_search_detail()` metodunun `AsyncRunner` ile arka plan iş parçacığında çalışması (`_ioc_search_detail_generation` koruması zaten hazır) (`CR-04`). |
| `kalkan_ai/database/repositories/incident_repo.py` *(isteğe bağlı)* | - `get_many_by_ids(incident_ids: list[str]) -> list[IncidentRecord]` salt okunur parametreli `IN (...)` yardımcı metodu ile N+1 sorgunun kaldırılması (`CR-04`). |
| `tests/unit/test_pkg2c2_deep_qa.py` | - `CR-01` ve `CR-02` düzeltildiğinde `@unittest.expectedFailure` dekoratörlerinin kaldırılıp normal `PASS` olarak kilitlenmesi.<br>- Asenkron `load_ioc_search_detail()` hata ve yarış durumu testlerinin eklenmesi. |

---

## 3. Güvenlik ve Regresyon Risk Analizi

- **Risk 1 (Düşük) — Asenkron `load_ioc_search_detail()` + SQLite Eşzamanlılık:**
  - *Azaltma:* `DatabaseManager` WAL modunda çalışır ve her `with self.db.connection()` kısa ömürlü salt okunur bağlantı açar. `cve_page.set_ioc_search_detail()` zaten `indicator_id` + `request_generation` çift kontrolü uyguladığı için eski iş parçacığı yanıtları arayüzü ezemez.
- **Risk 2 (Düşük) — Zero-Width Silmenin Normal Metinlere Etkisi:**
  - *Azaltma:* Yalnızca görünmez format/BiDi kontrol kodları (`\u200b-\u200f`, `\u2060`, `\u202a-\u202e`, `\u2066-\u2069`, `\u061c`, `\ufeff`) kaldırılır; Türkçe karakterler (`ç, ğ, ı, İ, ö, ş, ü`) ve normal boşluklar etkilenmez.
- **Risk 3 (Sıfır Etki Hedefi) — Korumalı Değişmezler:**
  - `PhishingEngine`, `RiskScoringEngine`, `AnalysisService`, `MIGRATION_001`–`006`, `final_score = det_score`, onay kapılı `LookupConsentBroker` ve mevcut `CveIntelPage` 0–2. sekme public API'si kesinlikle değiştirilmez.

---

## 4. Uygulama ve Test Planı (Önerilen Sıra)

1. **Adım 0 (Ön Koşul):** `docs/QA_CHECKLIST_2C2.md` manuel QA maddelerini Windows masaüstünde uygula; çıkan görsel/UX notlarını bu taslağa ekle.
2. **Adım 1:** `cve_page.py` içinde `CR-01`, `CR-02`, `CR-03` düzeltmelerini uygula.
3. **Adım 2:** `test_pkg2c2_deep_qa.py` içindeki 2 `@unittest.expectedFailure` dekoratörünü kaldır ve hedefli testleri (`test_pkg2c2_deep_qa.py` + `test_pkg2c_threat_intel_integration.py`) çalıştır.
4. **Adım 3:** `main_window.py` içinde `load_ioc_search_detail()` asenkron dönüşümü ve (gerekirse) `incident_repo.py` toplu okuma iyileştirmesini (`CR-04`) uygula.
5. **Adım 4:** Tam `tests/unit` offscreen regresyon paketi + `evaluate_prescan.py` (221/221 baseline) + `test_phase12_2_eval_integrity.py` doğrulamasını çalıştırıp `docs/HANDOFF.md` dosyasını güncelle.
