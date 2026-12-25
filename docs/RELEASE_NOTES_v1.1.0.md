# Kalkan AI v1.1.0 — Sürüm Notları

**Yayın Tarihi:** 2026-12-25  
**Platform:** Windows 10 / 11 (x64 · Yerel-Öncelikli Masaüstü SOC)

Kalkan AI `v1.1.0`, Tehdit İstihbaratı çalışma alanına tam donanımlı **IOC İstihbarat Arama** sekmesini ekler; arayüz sanitizasyonu, koyu tema görsel tutarlılığı, asenkron detay yükleme ve Qt performansında kapsamlı iyileştirmeler sunar.

---

## Yenilikler

### Tehdit İstihbaratı — 4. Sekme: `IOC İstihbarat Arama` (`PAKET 2C-2`)
- **Yerel IOC Arama:** SQLite üzerinde saklanan IP, Alan Adı, URL ve SHA-256 göstergelerinde büyük/küçük harf duyarsız, SQL `LIKE` özel karakter (`%`, `_`, `\`) kaçışlı ve tam-eşleşme öncelikli arama.
- **Sıfır Otomatik Sorgu & Çift Generation Koruması:** Sekme açılışında otomatik sorgu yapılmaz; ardışık aramalarda ve hızlı satır geçişlerinde eski yanıtlar `_ioc_search_list_generation` ve `_ioc_search_detail_generation` sayaçlarıyla elenir.
- **Ayrıştırılmış Salt Okunur 3 Detay Tablosu:** Seçili IOC için **Çevrimdışı Feed Bulguları**, **Harici İtibar Önbelleği** ve **İlişkili Olaylar** ayrı `KalkanTableWidget` (`NoEditTriggers`) tablolarında gösterilir.
- **Doğrudan Olay Navigasyonu:** İlişkili olay satırına çift tıklayarak veya **Seçili Olaya Git** düğmesiyle doğrudan Uyarı Merkezi (`AlertsPage`) üzerindeki ilgili olay açılır.
- **Bağımsız NVD / CISA KEV & SOC Asistanı Entegrasyonu:** `CveAnalyzer` ve `SocReadOnlyToolbox` yerel tehdit istihbaratı deposuna (`ThreatIntelRepository`) bağlandı; kapalı kaynaklara sıfır canlı HTTP isteği garantisi korunur.

---

## Güvenlik, Arayüz ve Mimari İyileştirmeler (`PAKET 2C-3`)

- **Tek Kaynak Sanitizasyon & Tip Güvenliği:** `sanitize_ui_text()` (XSS/HTML, BiDi override, zero-width `\u200b-\u200d`/`\u2060`, C0/C1 kontrol karakterleri, 10K+ uzunluk sınırı ve özel TLD'ler için `defang_all_dots`), `safe_int()`, `safe_confidence_pct()` ve `safe_tags_text()` yardımcıları `helpers.py` altında birleştirilerek Tehdit İstihbaratı (Sekme 1–3) ve Uyarı Merkezi (`AlertsPage`) genelinde eşitlendi.
- **Asenkron IOC Detay Yükleme & Toplu Olay Sorgusu:** `IncidentRepository.get_many_by_ids()` ile N+1 olay sorgusu kaldırıldı; 4. sekme detay yüklemesi `AsyncRunner` ile arka plan iş parçacığına taşınarak arayüz akıcılığı güvence altına alındı.
- **Portable Tekil Örnek İzolasyonu (`TD-05`):** `SingleInstanceGuard`, veri dizinine göre kapsamlandırılmış `Local\KalkanAI_Desktop_<hash8>` mutex adıyla kurulu ve taşınabilir (portable) örneklerin birbirini kilitlemesini önler; `bring_existing_window_to_front()` pencere odaklamadan önce yürütülebilir dosya doğrulaması yapar.
- **SOC Asistanı LLM Bağlam Sertleştirmesi:** `SocReadOnlyToolbox.lookup_ioc_intelligence()` içindeki çevrimdışı feed ve harici önbellek özetlerinden zero-width/BiDi kontrol karakterleri yerel LLM bağlamına girmeden temizlenir.
- **Koyu Tema & Düzen Düzeltmeleri:** `QTabWidget::pane`, `QTabBar::tab`, `QTabBar::tab:selected`, `QScrollArea` viewport, `QTableCornerButton` ve `QScrollBar` bileşenleri `ThemeTokens` ile tam uyumlu hale getirildi; Tehdit İstihbaratı alt başlık kesilmesi `wordWrap=True` ile giderildi ve tür filtresi 4 geçerli `IocType` ile hizalandı.

---

## Performans ve Yaşam Döngüsü (`PAKET 2D`)

- **`ThemeManager` İdempotent QSS Önbellekleme:** Açık/Koyu tema QSS çıktısı bellekte önbelleğe alınıp aynı tema tekrar uygulandığında gereksiz global `setStyleSheet()` repolish işlemi atlandı. Bu iyileştirme tam birim test süresini **`515.278s` → `152.889s`** seviyesine indirerek **%70,3 (3,37x)** hızlanma sağladı.
- **90 Günlük Harici İtibar Önbelleği Temizliği:** `ThreatIntelRepository.purge_stale_external_reputation(max_age_days=90)` eklendi ve uygulama açılışında güvenli biçimde devreye alındı.
- **Tablo ve Arama Akıcılığı:** Tehdit İstihbaratı 1–2. sekmelerde toplu tablo doldurma (`setUpdatesEnabled(False)` / `blockSignals(True)`), `AlertsPage` arama kutusunda `200 ms` tek-atımlı `QTimer` debounce (Enter ile anında arama ve kapanışta otomatik timer durdurma) uygulandı.

---

## Doğrulama ve Test Özeti

- **Tam Proje Test Paketi (`tests/` — unit + integration + security + regression + evaluation, `QT_QPA_PLATFORM=offscreen`):** **330/330 PASS** (`243.544s`, `0` hata, `0` `expectedFailure`, `0` regresyon)
- **Deterministik Baseline (`evaluate_prescan.py`):** **221/221 PASS** (`core 53/53`, `holdout 28/28`, `pro_100 100/100`, `independent_realistic 40/40`)
- **Değerlendirme Veri Seti SHA-256 Bütünlüğü (`test_phase12_2_eval_integrity.py`):** **7/7 PASS**

---

## İndirme Dosyaları ve SHA-256 Doğrulama Özetleri

Doğrulama dosyası: `release/SHA256SUMS_v1.1.0.txt`

```text
CD81BB6A49CAECBB58000B0AAFDE30BDE9FA58FCE31BFC1FFEEB2AA4D5FE20F2  KalkanAI_Setup_v1.1.0.exe
9134920BACE76418FB791EAE2D3000781756EFD4BDC577398D20DC43BB475FDB  KalkanAI_Portable_v1.1.0.zip
```

> **Kurulum Notu:** Yükseltme ve kaldırma işlemlerinde `%LOCALAPPDATA%\KalkanAI` altındaki yerel SOC veritabanınız, beyaz listeniz ve ayarlarınız korunur.
