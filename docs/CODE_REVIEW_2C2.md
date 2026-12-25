# PAKET 2C-2 — Salt Okunur Derin Kod, Güvenlik ve Qt Yaşam Döngüsü İncelemesi (`CODE_REVIEW_2C2.md`)

**Tarih:** 2026-12-25  
**İncelenen Kapsam (Salt Okunur):**
- `kalkan_ai/ui/desktop/pages/cve_page.py` (satır 1–1305)
- `kalkan_ai/ui/desktop/main_window.py` (satır 180–360, 1240–1500)
- `kalkan_ai/ui/desktop/pages/alerts_page.py` (`select_incident_by_id` ve ortak zenginleştirme akışı)
- `kalkan_ai/ui/desktop/helpers.py` (`defang_text`, `elide_text`, `plain_tooltip_text`)

> **Not:** Bu inceleme tamamen salt okunurdur. Hiçbir üretim dosyası (`kalkan_ai/**`) değiştirilmemiştir.

---

## 1. Özet Tablo

| ID | Seviye | Dosya ve Satır | Kategori | Kısa Özet |
|---|---|---|---|---|
| **CR-01** | **Orta** *(Çözüldü)* | `cve_page.py:42-66` | Güvenlik / Sanitizasyon | Zero-width (`\u200b-\u200d`, `\u2060`), ALM (`\u061c`) ve C1 kontrol (`\x80-\x9f`) karakterleri `_ZERO_WIDTH_AND_BIDI_RE` + `_UNSAFE_CTRL_RE` ile temizlendi |
| **CR-02** | **Orta** *(Çözüldü)* | `cve_page.py:1066-1230` | Dayanıklılık / Şema | `_safe_int()`, `_safe_confidence_pct()` (`math.isfinite`, `bool` reddi), `_safe_tags_text()` ve `None`/non-dict korumaları eklendi |
| **CR-03** | **Orta** *(Çözüldü)* | `main_window.py:1445-1449` | Yarış / UX | `CveIntelPage.set_ioc_search_error(..., request_generation=gen)` ile hata yolunda durum etiketi generation korumalı güncellendi |
| **CR-04** | **Düşük** *(Çözüldü)* | `main_window.py:1380-1467` | Performans / Qt | `IncidentRepository.get_many_by_ids()` ile N+1 sorgu kaldırıldı ve `load_ioc_search_detail()` `AsyncRunner` ile arka plana alındı |
| **CR-05** | **Düşük** *(Çözüldü)* | `cve_page.py:55-66` | Güvenlik / Defang | `helpers.sanitize_ui_text(..., defang_all_dots=True)` ile özel TLD'ler (`.invalid`, `.local`, `.onion`) dahil nokta ayrımı uygulandı |
| **CR-06** | **Düşük** *(Çözüldü)* | `cve_page.py:387-395, 1277-1302` | Tema / Stil | `QTabWidget::pane`, `QTabBar::tab`, `QScrollArea` viewport ve `QScrollBar` koyu/açık tema QSS kuralları eklendi; alt başlık `wordWrap=True` yapıldı |
| **CR-07** | **Bilgi** | `cve_page.py:1020-1240`, `main_window.py:298-305` | Qt Yaşam Döngüsü | Parent-child sahipliği, `try/finally` ile `blockSignals`/`setUpdatesEnabled`/`setSortingEnabled` ve tekil slot bağlantıları temiz |
| **CR-08** | **Bilgi** | `cve_page.py:1106-1126` | Veri Bütünlüğü | `UserRole` ile `indicator_id` ve gerçek DB `incident_id` taşınması sıralama değişimlerine karşı güvenli |

---

## 2. Ayrıntılı Bulgular

### [CR-01] Orta *(Çözüldü — 2026-12-25)* — Eksik Zero-Width, ALM ve C1 Kontrol Karakteri Temizliği
- **Durum:** Çözüldü (`cve_page.py` içinde `_ZERO_WIDTH_AND_BIDI_RE` ile `""` silme ve `_UNSAFE_CTRL_RE` ile `" "` temizliği eklendi; `test_zero_width_chars_stripped_cr01` PASS).
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:42-66` (`_UNSAFE_CTRL_AND_BIDI_RE`, `_sanitize_ioc_ui_text`)
- **Analiz:** `_UNSAFE_CTRL_AND_BIDI_RE` şu an `[\x00-\x1f\x7f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]` karakterlerini boşluğa çeviriyor. Sıfır genişlikli karakterler (`\u200b` ZWSP, `\u200c` ZWNJ, `\u200d` ZWJ, `\u2060` Word Joiner), Arapça Harf İşareti (`\u061c`) ve C1 kontrol bloğu (`\x80-\x9f`) kapsam dışında kalıyor. Örneğin `https://pay\u200bpal.com` gibi bir IOC görsel olarak `paypal.com` gibi görünürken görünmez karakter taşımaya devam edebilir.
- **Önerilen Düzeltme (Gelecek Paket):**
  - Sıfır genişlikli/BiDi karakterleri `""` ile tamamen silmek (boşluk yerine), C0/C1 kontrol karakterlerini (`\x00-\x1f\x7f-\x9f`) `" "` ile değiştirmek.

### [CR-02] Orta *(Çözüldü — 2026-12-25)* — Bozuk veya Eksik Şema Verilerinde Tür Dönüşüm Dayanıklılığı
- **Durum:** Çözüldü (`cve_page.py` içinde `_safe_int()`, `_safe_confidence_pct()`, `_safe_tags_text()` ve `None`/non-dict korumaları eklendi; `test_malformed_non_numeric_confidence_and_tags_type_cr02` PASS).
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:1066-1096` (`set_ioc_search_results`) ve `1145-1230` (`set_ioc_search_detail`)
- **Analiz:**
  - `set_ioc_search_results()` içinde `list(results)` (`results=None` ise `TypeError`), `int(rec.get("id") or 0)` ve `int(rec.get("seen_count") or 0)` (`"abc"` gibi bozuk değerlerde `ValueError`) savunmasız.
  - `set_ioc_search_detail()` içinde `float(entry.get('confidence') or 0.0)` (`"bad"` → `ValueError`; `float("nan")` / `float("inf")` → `round()` / `int()` `ValueError`/`OverflowError`) ve `tags_list = entry.get("tags") or []` (`tags="single_str"` veya `tags=123` → string harf harf parçalanır veya `TypeError` verir) savunmasız.
  - `offline_feed_entries=None`, `external_enrichments=None`, `linked_incidents=None` geçirilirse `len(...)` `TypeError` üretir.
- **Önerilen Düzeltme (Gelecek Paket):**
  - Küçük `_safe_int(val, default=0)` ve `_safe_confidence_pct(val)` (`math.isfinite` kontrollü, `[0, 100]` aralığına sabitlenmiş) yardımcıları eklemek; koleksiyon parametrelerini `list(x or ())` ve `tags` alanını `isinstance(tags_list, (list, tuple))` ile korumak.

### [CR-03] Orta *(Çözüldü — 2026-12-25)* — Asenkron Arama Hatasında Durum Etiketi Senkronizasyonu
- **Durum:** Çözüldü (`cve_page.py` içine `set_ioc_search_error(message, *, request_generation=None)` ve `main_window.py` `search_ioc_intelligence.failed()` çağrısı eklendi; `test_ioc_search_error_updates_status_label_with_generation_guard_cr03` PASS).
- **Konum:** `kalkan_ai/ui/desktop/main_window.py:1445-1449` (`search_ioc_intelligence.failed`) ve `cve_page.py:1041-1047` (`_emit_ioc_search`)
- **Analiz:** `_emit_ioc_search()` çalıştığında `ioc_search_status_label` metni `"Yerel IOC kayıtları aranıyor…"` olur. Eğer arka plan sorgusu hata verirse `failed()` toast bildirimi gösterir ve progress bar'ı gizler, ancak `ioc_search_status_label` eski `"aranıyor…"` metninde kalır.
- **Önerilen Düzeltme (Gelecek Paket):**
  - `CveIntelPage` üzerine `set_ioc_search_error(message: str, *, request_generation: int | None = None)` ekleyip `failed()` içinde yalnızca aktif generation eşleşiyorsa durum etiketini güncellemek.

### [CR-04] Düşük *(Çözüldü — 2026-12-25, PAKET 2C-3)* — `load_ioc_search_detail()` Senkron SQLite Okuması ve N+1 Olay Sorgusu
- **Durum:** Çözüldü (`IncidentRepository.get_many_by_ids()` eklendi; `load_ioc_search_detail()` `AsyncRunner` + `_ioc_detail_inflight_count` + `request_generation` + `set_ioc_detail_error()` ile arka plana taşındı).
- **Konum:** `kalkan_ai/ui/desktop/main_window.py:1380-1392` ve `1451-1467`
- **Analiz:** `load_ioc_search_detail()` ana UI iş parçacığında çalışır ve `_list_linked_incidents_for_indicator()` içinde her `incident_ioc_links` kaydı için ayrı `self.incident_repo.get(lnk.incident_id)` çağrısı (N+1) yapar. Lokal SQLite'ta genelde birkaç milisaniye sürer, ancak yüksek sayıda ilişkili olay veya eşzamanlı WAL yazımı altında kısa UI takılmasına neden olabilir.
- **Önerilen Düzeltme (Gelecek Paket):**
  - `load_ioc_search_detail()` metodunu `AsyncRunner` ile arka plana almak (`_ioc_search_detail_generation` koruması zaten mevcut) ve ilişkili olayları tek parametreli `IN (...)` sorgusuyla çekmek.

### [CR-05] Düşük *(Çözüldü — 2026-12-25, PAKET 2C-3)* — Şemasız Özel TLD Alan Adlarında Defang Kapsamı
- **Durum:** Çözüldü (`helpers.sanitize_ui_text(..., defang_all_dots=True)` eklendi ve `domain`/`url` IOC gösterimlerinde etkinleştirildi).
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:55-66` ve `kalkan_ai/ui/desktop/helpers.py:42-48`
- **Analiz:** `https://evil.invalid` URL'si `hxxps://evil[.]invalid` olarak defang edilir; ancak şemasız `evil.invalid`, `host.local` veya `site.onion` gibi TLD'ler `helpers._BARE_URL_RE` listesinde yer almadığından nokta ayrımı uygulanmaz. Tablolar salt okunur olduğu için tıklanabilirlik riski yoktur, ancak kopyalama güvenliği açısından geliştirilebilir.
- **Önerilen Düzeltme (Gelecek Paket):**
  - `ioc_type in {"domain", "url"}` durumunda ek defang seçeneği veya `_BARE_URL_RE` TLD listesinin genişletilmesi.

### [CR-06] Düşük *(Çözüldü — 2026-12-25, PAKET 2C-3)* — Tema Geçişlerinde `QScrollArea` Görsel Tutarlılığı
- **Durum:** Çözüldü (`stylesheet.py` içine `ThemeTokens` tabanlı `QTabWidget::pane`, `QTabBar::tab`, `QTabBar::tab:selected`, `QScrollArea` viewport, `QTableCornerButton::section` ve yüksek kontrastlı `QScrollBar` kuralları eklendi; `cve_page.py` alt başlık etiketine `wordWrap=True` eklendi).
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:387-395` ve `1277-1302`
- **Analiz:** `ioc_detail_scroll` ve `detail_container` inline `background: transparent; border: none;` kullanır. `apply_theme(tokens)` tüm `GlassCard` ve `KalkanTableWidget` bileşenlerini yeniler; kontrast sorunu yoktur, ancak Windows koyu/açık tema geçişlerinde dikey kaydırma çubuğu (scrollbar) kontrastı manuel QA sırasında kontrol edilmelidir.

### [CR-07] Bilgi — Qt Bellek, Sinyal Hijyeni ve Çift Generation Değerlendirmesi
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:330-496, 1020-1240`, `main_window.py:298-305, 1317-1363`
- **Analiz:**
  - Çift generation koruması (`_ioc_search_list_generation`, `_ioc_search_detail_generation`) arama başlangıcında her iki sayacı da artırdığı için eski liste veya detay yanıtları mevcut görünümü ezemez.
  - Harici zenginleştirme (`request_external_ioc_enrichment`) onay diyaloğu sonrası hem `alerts_page.current_intel_generation` hem `cve_page.current_ioc_search_detail_generation` değerlerini yakalar; tamamlandığında iki sayfa da kendi stale korumasıyla güncellenir.
  - Tüm yeni widget'lar layout/splitter/scroll-area hiyerarşisiyle sahipliğe sahiptir; `blockSignals`, `setUpdatesEnabled`, `setSortingEnabled` çağrıları `try/finally` içindedir; slot bağlantıları tekildir.

### [CR-08] Bilgi — Prompt-Injection ve HTML/XSS Gösterim Güvenliği
- **Konum:** `kalkan_ai/ui/desktop/pages/cve_page.py:368-485, 1066-1230`
- **Analiz:** Tüm 4 tablo `KalkanTableWidget` (`NoEditTriggers`), tüm dinamik `QLabel`'lar `Qt.TextFormat.PlainText`, tüm tooltip'ler `plain_tooltip_text()` (`html.escape` korumalı) ve uzunluk sınırları (`_MAX_SANITIZE_INPUT_LEN = 1024`, hücre `elide_text`, tooltip `320`) ile korunmaktadır. 4. sekme salt okunur olup hiçbir LLM çağrısı tetiklemez; feed özetlerindeki prompt-injection metinleri yalnızca düz metin olarak gösterilir.
