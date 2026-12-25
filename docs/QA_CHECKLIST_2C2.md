# PAKET 2C-2 — Masaüstü Manuel QA Kontrol Listesi (`QA_CHECKLIST_2C2.md`)

**Tarih:** 2026-12-25  
**Hedef:** Windows 11 masaüstü uygulamasında `Tehdit İstihbaratı` → `IOC İstihbarat Arama` (4. sekme) ve `main_window.py` bağlantılarının bilgisayar başında adım adım görsel ve işlevsel doğrulanması.

---

## 1. Boş Açılış Durumu ve 4. Sekme Görünürlüğü

| # | Adım / Girdi | Beklenen Sonuç | Hata Olursa Bakılacak Dosya / Metot |
|---|---|---|---|
| 1.1 | Uygulamayı aç, sol menüden **Tehdit İstihbaratı** sayfasına geç. | Üstte 4 sekme görünür: `CVE & NVD / KEV`, `Çevrimdışı Feed'ler`, `İstihbarat Kaynakları`, `IOC İstihbarat Arama`. | `cve_page.py` → `CveIntelPage.__init__()` |
| 1.2 | **IOC İstihbarat Arama** (4. sekme) sekmesine tıkla (henüz arama yapma). | Arama sonuçları ve 3 detay tablosu tamamen boştur (otomatik sorgu yapılmaz); `VirusTotal'da Sorgula`, `AbuseIPDB'de Sorgula` ve `Seçili Olaya Git` butonları devre dışıdır. | `cve_page.py` → `_build_ioc_search_tab()` |
| 1.3 | Pencereyi minimum boyuta (`~980×660` / laptop ekranı) daralt. | Üstteki sonuç tablosu ve alttaki `QScrollArea` içindeki 3 detay tablosu ezilmez; dikey kaydırma çubuğuyla tüm tablolar okunabilir kalır. | `cve_page.py` → `_build_ioc_search_tab()` (`ioc_search_splitter`, `ioc_detail_scroll`) |

---

## 2. Arama, Filtreleme, Detay Paneli ve 4 Salt Okunur Tablo

| # | Adım / Girdi | Beklenen Sonuç | Hata Olursa Bakılacak Dosya / Metot |
|---|---|---|---|
| 2.1 | Arama kutusunu boş bırakıp **IOC Ara** butonuna tıkla (veya Enter'a bas). | Yerel SQLite'taki IOC'ler deterministik sırayla (en yüksek görülme sayısından başlayarak) listelenir; durum etiketinde bulunan kayıt sayısı yazar. | `main_window.py` → `search_ioc_intelligence()`, `ioc_repo.py` → `search_indicators()` |
| 2.2 | Tür filtresini `IP Adresi` seçip **IOC Ara**'ya tıkla; ardından `Alan Adı` / `URL` dene. | Yalnızca seçilen türdeki IOC'ler listelenir; yeni arama başladığında önceki detay tabloları anında temizlenir. | `cve_page.py` → `_emit_ioc_search()`, `set_ioc_search_results()` |
| 2.3 | Sonuç tablosundan bir **URL/Domain** satırına tıkla, sonra bir **IP** satırına tıkla. | Üst başlık güncellenir; 3 detay tablosu (`Çevrimdışı Feed Bulguları`, `Harici İtibar Önbelleği`, `İlişkili Olaylar`) ayrı ayrı dolar. URL/Domain seçiliyken `AbuseIPDB'de Sorgula` pasif, IP seçiliyken aktif olur. | `cve_page.py` → `_on_ioc_search_selection_changed()`, `_update_ioc_enrichment_buttons()`, `main_window.py` → `load_ioc_search_detail()` |
| 2.4 | 4 tablodaki herhangi bir hücreye çift tıkla (İlişkili Olaylar hariç) veya klavyeden yazmayı dene. | Hiçbir hücre düzenlenemez (`NoEditTriggers`). | `cve_page.py` → `_build_ioc_search_tab()`, `data_table.py` → `KalkanTableWidget` |

---

## 3. XSS, BiDi, Kontrol Karakteri ve Çok Uzun Girdi Temizliği

| # | Adım / Girdi | Beklenen Sonuç | Hata Olursa Bakılacak Dosya / Metot |
|---|---|---|---|
| 3.1 | Arama kutusuna `%`, `_`, `' OR '1'='1` ve yalnızca boşluk (`   `) yazıp sırayla **IOC Ara**'ya tıkla. | Uygulama hata vermez; `%` ve `_` yalnızca bu karakterleri gerçekte içeren IOC'leri döndürür; SQL enjeksiyon dizgesi `0` sonuç verir. | `ioc_repo.py` → `search_indicators()`, `main_window.py` → `search_ioc_intelligence()` |
| 3.2 | İçinde `<b>SAHTE</b><img src=x>` veya `https://...` bulunan bir çevrimdışı CSV feed içe aktar ve 4. sekmede arat. | URL'ler `hxxps://...[.]...` şeklinde etkisizleştirilmiş görünür; HTML etiketleri render edilmez (düz metin görünür); fareyle üzerine gelince tooltip'te ham HTML çalışmaz. | `cve_page.py` → `_sanitize_ioc_ui_text()`, `helpers.py` → `defang_text()`, `plain_tooltip_text()` |
| 3.3 | Çok uzun bir URL (1.000+ karakter) içeren IOC'yi listede ve detay başlığında incele. | Hücre metni ve başlık kırpılır (`...`); tablo sütunları veya pencere genişliği taşmaz. | `cve_page.py` → `_sanitize_ioc_ui_text()`, `helpers.py` → `elide_text()` |

---

## 4. Çevrimdışı / Önbellek Modu ve Harici Zenginleştirme Onay Kapısı

| # | Adım / Girdi | Beklenen Sonuç | Hata Olursa Bakılacak Dosya / Metot |
|---|---|---|---|
| 4.1 | `İstihbarat Kaynakları` sekmesinde VirusTotal/AbuseIPDB **Devre Dışı** iken 4. sekmede `VirusTotal'da Sorgula` butonuna tıkla. | Onay penceresi açılmaz, dış ağ çağrısı yapılmaz; kaynağın devre dışı olduğuna dair uyarı toast'ı çıkar. | `main_window.py` → `request_external_ioc_enrichment()` |
| 4.2 | Kaynağı etkinleştirip (API anahtarı tanımlıysa) `VirusTotal'da Sorgula`'ya tıkla ve açılan **Harici Sorgu Onayı** penceresinde **İptal / Reddet** seç. | Dış ağ isteği gönderilmez, butonlar kilitli kalmaz, önbellek tablosu değişmez. | `main_window.py` → `request_external_ioc_enrichment()`, `dialogs.py` → `ExternalLookupConsentDialog` |
| 4.3 | İnternet bağlantısını kes (veya geçersiz/test ortamında) ve onay vererek sorgu başlat. | Hata toast'ı gösterilir; mevcut eski önbellek satırı silinmez; `VirusTotal'da Sorgula` ve `AbuseIPDB'de Sorgula` butonları tekrar aktif hale gelir (UI kilitlenmez). | `main_window.py` → `run_external_ioc_enrichment()`, `_on_busy_changed()` |
| 4.4 | `İstihbarat Kaynakları` sekmesinde `NVD` veya `CISA KEV` kaynağını kapatıp 1. sekmede `NVD'den Yenile` dene. | Kapalı kaynağa canlı istek atılmaz; yerel önbellekteki CVE kayıtları korunur (`threat_intel_repo` enjeksiyonu aktif). | `main_window.py` → `KalkanWindow.__init__()`, `cve_analyzer.py` |

---

## 5. Bağlı Olaya Geçiş (`select_incident_by_id`) ve Tema Değişimi (`apply_theme`)

| # | Adım / Girdi | Beklenen Sonuç | Hata Olursa Bakılacak Dosya / Metot |
|---|---|---|---|
| 5.1 | `İlişkili Olaylar` tablosunda bir olaya tıkla ve **Seçili Olaya Git** butonuna bas (veya satıra çift tıkla). | Uygulama otomatik olarak **Uyarı Merkezi (`AlertsPage`)** sayfasına geçer ve tam o olay satırını seçip detay kartını açar (aktif filtre varsa filtreyi sıfırlayıp olayı bulur). | `cve_page.py` → `_emit_open_selected_incident()`, `main_window.py` → `navigate_to_incident()`, `alerts_page.py` → `select_incident_by_id()` |
| 5.2 | 4. sekme doluyken üst bardaki tema değiştiriciyle **Koyu ↔ Açık** temayı art arda 3–4 kez değiştir. | Tüm kartlar, 4 tablo, buton ikonları ve `QScrollArea` kaydırma çubuğu okunabilir kontrastla güncellenir; satır verileri ve seçili IOC kaybolmaz. | `cve_page.py` → `apply_theme()`, `main_window.py` → `_on_theme_changed()` |
| 5.3 | Uygulamayı normal şekilde kapat (`X` düğmesi). | Arka plan iş parçacıkları temiz kapanır, hata penceresi veya asılı süreç kalmaz. | `main_window.py` → `closeEvent()` |
