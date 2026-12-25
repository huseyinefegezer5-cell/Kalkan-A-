# Kalkan AI v1.3.0 — Kurumsal Yerel SOC & Aktif Savunma Sürümü

**Kalkan AI v1.3.0**, gizlilik odaklı ve çevrimdışı-öncelikli yerel SOC platformunu 5 fazlı mimari genişleme (`PAKET 3A`–`3K`) ile uçtan uca yeniler. Tüm yeni modüller **`Tespit != Engelleme`** (salt okunur güvenlik) ilkesine sadıktır; otomatik dosya silme, süreç sonlandırma, güvenlik duvarı değişikliği veya yönetici yetkisi (UAC) zorlaması içermez.

---

## Öne Çıkan Yenilikler

### Faz 1 — Temel Altyapı & Vitrin (`PAKET 3A`, `PAKET 3B`)
- **Tam TR / EN Çoklu Dil (`i18n`) Desteği:** Çalışma zamanında dil değiştirme, `SettingsRepository` kalıcılığı, canlı durum korumalı `retranslate_ui()` ve `tr.json` / `en.json` arasında `%100` anahtar paritesi.
- **Tek Tıkla İzole Demo Modu:** Gerçek kullanıcı veritabanına (`kalkan.sqlite3`) tek bir bayt bile yazmadan, geçici SQLite veritabanı ve zararsız RFC 2606 / RFC 5737 örnek verileriyle tüm ekranları deneme ve tek tıkla çıkma.

### Faz 2 — Derin Analiz Motorları (`PAKET 3C`, `PAKET 3D`)
- **Güvenli Link Çözücü & Homograph Dedektörü:** `%100` çevrimdışı Punycode / Kiril / Yunan homograph analizi ile SSRF & DNS-rebinding korumalı (açık kullanıcı onaylı, max 6 adım, gövde indirmeyen) yönlendirme zinciri ve salt okunur SSL sertifika özeti.
- **Sürükle-Bırak Dosya & `.eml` Statik Analizi + Yerel Kural Motoru:** `25 MB` sert boyut sınırı, tek geçişte SHA-256 / SHA-1 / MD5, magic-bytes uyuşmazlığı & çift uzantı tespiti, Shannon entropisi, `.eml` SPF/DKIM/DMARC + ek denetimi ve `local_static_rules.json` üzerinden çevrimdışı desen taraması.

### Faz 3 — Aktif Windows SOC (`PAKET 3E`, `PAKET 3F`, `PAKET 3G`)
- **Canlı Bağlantı & Süreç Avcısı:** Sabit salt okunur PowerShell allowlist komutlarıyla aktif dış TCP bağlantılarını ve süreç yollarını listeleme; dış (public) IP'leri yerel IOC/feed önbelleğiyle çapraz kontrol etme.
- **Windows Event Log "Son 24 Saat" Özetleyici:** `System` (`7045/7040/104`), `PowerShell` (`4104`) ve `Security` (`4625/4720/1102`) günlüklerini salt okunur özetleme; standart kullanıcıda `PERMISSION_DENIED` için güvenli degrade ve `<UNTRUSTED_INPUT>` izole isteğe bağlı yerel LM Studio özeti.
- **Aktif Nöbetçi (Varsayılan Kapalı / Opt-In):** İndirilenler klasörü için salt okunur arka plan dosya taraması (`.crdownload`/`.part`/`.tmp` filtreli, hız sınırlı tepsi bildirimi) ve periyodik IMAP tarama koordinasyonu; Demo Modunda otomatik duraklatma.

### Faz 4 — Kurumsal Zekâ & Raporlama (`PAKET 3H`, `PAKET 3I`)
- **MITRE ATT&CK Otomatik Eşleme & SOC Playbook Kartları (`MIGRATION_007`):** Çevrimdışı `mitre_playbooks.json` kataloğu, 10 temel teknik için deterministik eşleme ve `incident_playbook_progress` tablosunda kalıcı analist kontrol listesi ilerlemesi.
- **İnteraktif Olay İlişki Grafiği & Çevrimdışı HTML/PDF Rapor:** PySide6 `QGraphicsView` ile olay ↔ IOC ↔ MITRE ↔ komşu olay grafiği ve `html.escape()` korumalı, sıfır harici kaynaklı HTML + A4 PDF olay raporu dışa aktarımı (Demo Modunda otomatik filigranlı).

### Faz 5 — Deneyim, Rehber & Final Paketleme (`PAKET 3J`, `PAKET 3K`)
- **7 Sayfada `%100` TR / EN Tamamlama & Dar Pencere İyileştirmeleri:** Tüm sayfa başlıkları, butonlar, tablo sütunları ve boş durum kartları çift dilli; `1024px` pencere genişliğinde tablo ezilmesi ve başlık kırpılması giderildi.
- **5 Kategorili `Ayarlar` Penceresi & "Nasıl Kullanılır?" Rehberi:** Genel & Görünüm, Aktif Nöbetçi, Yerel AI & Gizlilik, Demo & Veri Yönetimi ve Demo Modu kısayollu kullanım rehberi.

---

## Doğrulama ve Test Özeti
- **Offscreen Otomatik Test Paketi:** `390/390 PASS` (`0` hata, `0` başarısız)
- **Deterministik Ön Tarama Baseline (`evaluate_prescan.py`):** `221/221 PASS` (`main: 53/53`, `holdout: 28/28`, `pro_100: 100/100`, `independent_realistic: 40/40`)
- **Eval Bütünlük Testleri (`test_phase12_2_eval_integrity.py`):** `7/7 PASS`
- **Veritabanı Migration:** Eklemeli `MIGRATION_007` (v6 → v7, idempotent, sıfır veri kaybı)

---

## İndirme Doğrulama Özetleri (`SHA256SUMS_v1.3.0.txt`)

```text
B35EE1427E791388064E287113C4F8C0183B337352A4977F1EBF97E56082F553  KalkanAI_Setup_v1.3.0.exe
6A99EE29452D5A5AEE221CF322F1C1694C5569E90276D90534073C66C6CCD69D  KalkanAI_Portable_v1.3.0.zip
```
