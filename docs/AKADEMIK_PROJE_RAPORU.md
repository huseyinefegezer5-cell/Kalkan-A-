# Kalkan AI: Deterministik Risk Skorlaması ve Kontrollü Tehdit İstihbaratı Destekli Yerel Güvenlik Operasyonları Asistanı

**[Ad Soyad (Öğrenci No)]**, Yapay Zekâ ve Makine Öğrenmesi Bölümü, Konya Teknik Üniversitesi

---

## Özet

Kurumsal ve bireysel iletişim kanallarında kimlik avı, zararlı bağlantı ve güvenlik açığı temelli tehditlerin artması, veri gizliliğini koruyan yerel güvenlik operasyonları (SOC) araçlarına duyulan ihtiyacı büyütmektedir. Bu çalışmada, 221 senaryoluk deterministik temel değerlendirme seti, 240 senaryoluk bağımsız kör değerlendirme seti ve 302 otomatik yazılım doğrulama testi kapsamında yerel çalışan Kalkan AI masaüstü güvenlik asistanı geliştirilmiş ve değerlendirilmiştir. Sistem; kural tabanlı deterministik ön tarama motorunu, yerel büyük dil modeli (LM Studio üzerinde `qwen/qwen3.5-9b`) destekli salt okunur SOC asistanını, SQLite WAL kalıcılık katmanını ve kullanıcı onayına bağlı tehdit istihbaratı zenginleştirme altyapısını bir araya getirmekte, nihai risk skorunu deterministik skora kilitleyerek dil modelinin skoru değiştirmesini engellemektedir. Değerlendirme sonucunda 221 senaryoluk temel sette 221/221 (%100) doğruluk ve 0 yanlış pozitif elde edilmiş, 240 kör senaryoda Türkçe alt kümede 0,7597 F1 skoruna ve tüm alt kümelerde 0,0000 yanlış pozitif oranına ulaşılmış, 302/302 birim, entegrasyon ve güvenlik testi tek süreçte 220,8 saniyede hatasız geçilmiştir. Elde edilen bulgular deterministik skorlama ile yerel yapay zekâ destekli triyajın güvenli biçimde birleştirilebildiğini göstermekle birlikte, sentetik test setlerinin üretim trafiğini tam temsil etmemesi ve harici servislerin sahte HTTP yanıtlarıyla sınanmış olması temel sınırlılıklar olarak değerlendirilmiştir.

**Anahtar Kelimeler:** Yerel güvenlik operasyonları, deterministik risk skorlaması, kimlik avı tespiti, tehdit istihbaratı, büyük dil modeli güvenliği, PySide6, SQLite WAL.

---

## 1. Giriş

Elektronik posta, kısa mesaj ve kurumsal yazışma kanalları üzerinden yürütülen kimlik avı ve sosyal mühendislik saldırıları, hem son kullanıcılar hem de güvenlik operasyon merkezleri (SOC) için yüksek öncelikli bir risk kaynağı olmayı sürdürmektedir. Bulut tabanlı analiz servislerinin yaygınlaşmasına karşın, kurumsal ileti içeriklerinin üçüncü taraf sunuculara aktarılması veri gizliliği, mevzuat uyumu ve hassas kimlik bilgilerinin sızması açısından ciddi sakıncalar doğurmaktadır. Öte yandan, yalnızca büyük dil modellerine (LLM) dayalı karar mekanizmaları istem enjeksiyonu (prompt injection), halüsinasyon ve risk skorunun tutarsız biçimde düşürülmesi gibi güvenlik zafiyetlerine açıktır. Bu nedenle, veriyi yerel ortamda işleyen, karar mekanizması denetlenebilir ve dış ağ erişimi sıkı kurallarla sınırlandırılmış bir yerel SOC asistanına gereksinim duyulmaktadır.

İlgili literatürde kimlik avı ve zararlı içerik tespitinde kural tabanlı sezgisel yöntemler ile makine öğrenmesi yaklaşımlarının birleştirildiği çalışmalar yer almaktadır `[1]`. Güvenlik operasyonlarında büyük dil modellerinin yardımcı analist olarak konumlandırılması üzerine yapılan araştırmalar, dil modellerinin özetleme ve bağlam açıklama konusunda fayda sağladığını ancak istem enjeksiyonu ve uydurma referans üretimi karşısında ek güvenlik katmanlarına ihtiyaç duyduğunu ortaya koymaktadır `[2]`. Tehdit istihbaratı alanında ise zafiyet kayıtlarının ve uzlaşma göstergelerinin (IOC) standart biçimlerde ilişkilendirilmesi, analist iş yükünü azaltan temel bir gereksinim olarak öne çıkmaktadır `[3]`.

Bu çalışmada geliştirilen Kalkan AI, Windows 11 ortamında yerel olarak çalışan, Türkçe masaüstü arayüzüne sahip, gizlilik odaklı bir SOC asistanıdır. Sistem; mesaj ve e-posta ön taraması, deterministik risk skorlaması, olay (incident) ve kanıt yönetimi, yerel CVE (NVD API 2.0 ve CISA KEV) önbelleklemesi, çevrimdışı CSV/STIX 2.1 tehdit beslemesi içe aktarımı, açık kullanıcı onayına bağlı harici itibar sorgulaması ve salt okunur yerel LLM asistanı bileşenlerini tek bir modüler mimaride birleştirmektedir. Mimari tasarım boyunca deterministik risk skorunun dil modeli tarafından değiştirilememesi, ham mesaj gövdelerinin veritabanına yazılmaması ve harici ağ isteklerinin varsayılan olarak kapalı tutulması değişmez güvenlik kuralları olarak uygulanmıştır.

Raporun geri kalanı şu şekilde düzenlenmiştir: Bölüm 2'de değerlendirme veri setleri ve sınıf dağılımları tanıtılmıştır. Bölüm 3'te veri ön işleme, sistem mimarisi, deterministik risk skorlama ve tehdit istihbaratı yöntemleri açıklanmıştır. Bölüm 4'te deneysel düzen, eşik değerleri ve ölçütler sunulmuştur. Bölüm 5'te temel değerlendirme, yazılım doğrulama, güvenlik ve performans bulguları raporlanmıştır. Bölüm 6'da sonuçlar tartışılmış ve sınırlılıklar ortaya konulmuş, Bölüm 7'de ise genel sonuçlar ile gelecek çalışmalara yer verilmiştir.

---

## 2. Veri Seti ve Değerlendirme Kapsamı

Kalkan AI'ın deterministik ön tarama motorunun doğruluğu ve genelleme davranışı, iki ayrı veri seti grubu üzerinden ölçülmüştür. Birinci grup, `evaluate_prescan.py` betiği aracılığıyla çalıştırılan 221 senaryoluk temel değerlendirme setidir. Bu set; ana çekirdek seti (53 senaryo), ayrılmış doğrulama seti (`holdout`, 28 senaryo), genişletilmiş profesyonel set (`pro_100`, 100 senaryo) ve bağımsız gerçekçi senaryolar (`independent_realistic`, 40 senaryo) olmak üzere dört alt kümeden oluşmaktadır. 221 senaryonun sınıf dağılımı 103 `GUVENLI`, 19 `SUPHELI` ve 99 `TEHLIKELI` şeklindedir. İkinci grup ise Faz 12 kapsamında oluşturulan, kural geliştirme sürecinden yalıtılmış ve SHA-256 manifestiyle korunan 240 senaryoluk bağımsız kör değerlendirme setidir (`tests/phase12_independent`). Bu sette Türkçe (`tr`, 108 senaryo), İngilizce (`en`, 80 senaryo) ve karma dilli (`mixed`, 30 senaryo) örneklerin yanı sıra zorlu zararsız örnekler (`hard_benign`, 40 senaryo), dayanıklılık testleri (`robustness_only`, 14 senaryo) ve belirsiz inceleme örnekleri (`ambiguous_review`, 8 senaryo) bulunmaktadır. Değerlendirme veri setlerinin özet özellikleri Tablo 1'de sunulmuştur.

**Tablo 1.** Değerlendirme veri setlerinin özellikleri

| Veri Seti / Alt Küme | Senaryo Sayısı | Dil / İçerik Kapsamı | Sınıf / Kategori Dağılımı | Oluşturma ve Koruma Biçimi | Bilinen Sınırlılıklar |
|---|---:|---|---|---|---|
| Ana Set (`core`) | 53 | Türkçe kimlik avı, zararlı URL ve güvenli mesajlar | Toplam 221 içinde: 103 `GUVENLI`, 19 `SUPHELI`, 99 `TEHLIKELI` | Kontrollü geliştirme senaryoları; SHA-256 korumalı | Kural örtüşme oranı yüksektir |
| Ayrılmış Set (`holdout`) | 28 | Türkçe tutma (holdout) doğrulama örnekleri | 221 temel set dağılımına dahil | Ayrı doğrulama alt kümesi; SHA-256 korumalı | Örneklem boyutu küçüktür |
| Genişletilmiş Set (`pro_100`) | 100 | Kurumsal kimlik avı, BEC, OTP/şifre tuzağı ve zararsız yazışmalar | 221 temel set dağılımına dahil | Senaryo tabanlı sentetik/kürasyon; SHA-256 korumalı | 1 adet yakın yineleme (0,895 benzerlik) saptanmıştır |
| Bağımsız Gerçekçi (`independent_realistic`) | 40 | Gerçekçi Türkçe kurumsal ve tehdit örnekleri | 221 temel set dağılımına dahil | Bağımsız kürasyon; SHA-256 korumalı | Tamamı Türkçe içeriklidir |
| **Toplam Temel Set (`evaluate_prescan.py`)** | **221** | **%100 Türkçe, 0 tam yineleme, 0 etiket çakışması** | **103 `GUVENLI`, 19 `SUPHELI`, 99 `TEHLIKELI`** | **6 dosyalık SHA-256 bütünlük denetimi** | **Kural örtüşmesi %75,4; canlı kurumsal trafik değildir** |
| Bağımsız Kör Set (Faz 12) | 240 | Çok dilli (`tr`: 108, `en`: 80, `mixed`: 30), dayanıklılık ve belirsiz örnekler | `hard_benign`: 40, `robustness_only`: 14, `ambiguous_review`: 8 + ikili/3-sınıf tehdit etiketleri | `cases_unlabeled.jsonl` + `manifest.json` SHA-256 kilidi | Kural uyarlaması yapılmadan salt okunur tanısal ölçüm için kullanılmıştır |

Temel değerlendirme setinde tam yinelenen kayıt (0) ve etiket çakışması (0) bulunmadığı doğrulanmıştır; yalnızca `pro_100` ve `independent_realistic` alt kümeleri arasında 0,895 benzerlik düzeyinde 1 yakın yineleme tespit edilmiştir. Temel setin sınıf dağılımı ve Faz 12 kör setinin alt küme yapısı Şekil 1'de görselleştirilmek üzere ayrılmıştır.

```text
[Şekil 1: Sınıf dağılımı grafiği — 221 senaryoluk temel sette GUVENLI (103), SUPHELI (19), TEHLIKELI (99) dağılımı ile 240 senaryoluk Faz 12 kör setindeki tr (108), en (80), mixed (30), robustness_only (14) ve ambiguous_review (8) alt küme dağılımlarını gösteren yan yana çubuk grafik buraya eklenecektir.]
```

---

## 3. Yöntem

### 3.1 Veri Ön İşleme ve Güvenlik Temizliği

Sisteme giren metinler, `.eml` dosyaları ve harici besleme verileri analiz öncesinde çok katmanlı bir güvenlik ve normalizasyon hattından geçirilmektedir. Mesaj alım katmanında karakter uzunluğu sınırlandırılmakta (12.000 karakter) ve beklenmeyen dosya uzantıları (ör. `.exe`) reddedilmektedir. Uzlaşma göstergesi (IOC) motorunda alan adları, IPv4/IPv6 adresleri, URL'ler ve SHA-256 özetleri merkezi normalizasyon kurallarıyla standartlaştırılmakta (`hxxp`/`hxxps`, `[.]` defang gösterimi, punycode ve `strip().lower()` biçimi); kullanıcı arayüzünde tüm URL ve IOC değerleri tıklanamaz (zero-click) biçimde defang edilerek sunulmaktadır.

Hassas veri gizliliği amacıyla ham e-posta veya mesaj gövdeleri hiçbir aşamada SQLite veritabanına yazılmamakta; yalnızca SHA-256 özeti ve en fazla 140 karakterlik redakte önizleme saklanmaktadır. Redaksiyon modülü (`redact_sensitive_preview`) tek kullanımlık doğrulama kodlarını (OTP), parolaları, Bearer jetonlarını ve API anahtarlarını maskelemekte; URL sorgu dizelerindeki hassas parametreler `redact_url_secrets()` ile gizlenmektedir. İstem enjeksiyonu (prompt injection) koruması kapsamında Türkçe ve İngilizce kural geçersiz kılma kalıpları tespit edilmekte ve hem ham kullanıcı girdisi hem de serileştirilmiş tarama çıktısı `<UNTRUSTED_INPUT>` / `<UNTRUSTED_SCAN_DATA>` sınır etiketleri içinde kaçırılarak dil modeline aktarılmaktadır.

Masaüstü uygulamasında eşzamanlı birden fazla örneğin aynı veritabanına erişerek kilitlenme oluşturmasını engellemek için Windows adlandırılmış mutex tabanlı tek örnek kilidi (`SingleInstanceGuard`) uygulanmıştır. Veritabanı katmanında ise her bağlantıda `busy_timeout = 10000` milisaniye ve `journal_mode = WAL` (Write-Ahead Logging) ile `foreign_keys = ON` etkinleştirilmiş, çoklu yazma işlemleri `UnitOfWork` atomik işlem sınırları içine alınmıştır `[4]`.

### 3.2 Sistem Mimarisi ve Deterministik Risk Skorlama

Kalkan AI masaüstü uygulaması Python 3.15 ve PySide6 (Qt 6) çerçevesi üzerinde geliştirilmiştir `[5]`, `[6]`. Arayüz katmanında uzun süren işlemler kullanıcı arayüzü iş parçacığını kilitlemeyecek biçimde `AsyncRunner` (`QThread` tabanlı arka plan yürütücüsü) üzerinden çalıştırılmakta, dinamik etiketlerde HTML/XSS enjeksiyonunu önlemek amacıyla `Qt.TextFormat.PlainText` zorunlu tutulmakta ve tüm tablolar salt okunur olarak yapılandırılmaktadır. Veritabanı şeması `MIGRATION_001`–`MIGRATION_006` arasında sürümlenmiş, her geçiş öncesi çevrimiçi yedekleme ve bütünlük kontrolü (`PRAGMA integrity_check`) tanımlanmıştır.

Risk değerlendirmesi iki katmanlı bir mimari izlemektedir. Birinci katmanda `PhishingEngine` ve `RiskScoringEngine` tarafından yürütülen deterministik motor; marka taklidi, şüpheli üst düzey alan adı, kimlik/ödeme talebi, aciliyet dili, tehlikeli dosya eki, başlık tutarsızlıkları ve istem enjeksiyonu sinyallerini ağırlıklandırarak 0–100 aralığında `det_score` üretmektedir. İkinci katmanda yerel LM Studio sunucusu (`http://127.0.0.1:1234/v1`) üzerinden `qwen/qwen3.5-9b` modeli isteğe bağlı açıklama ve özetleme için kullanılmaktadır. Mimarinin temel güvenlik ilkesi `final_score = det_score` kilididir: yerel dil modeli deterministik risk skorunu hiçbir koşulda yükseltemez veya düşüremez. Ayrıca yüksek/kritik riskli bulgularda dil modelinin *"güvenlidir, tıklayabilirsiniz"* biçiminde çelişkili anlatı üretmesi durumunda anlatı düşürme koruması (`narrative_downgrade_blocked`) devreye girerek deterministik aksiyon şablonunu zorunlu kılmaktadır.

Yerel SOC asistanı (`SocAssistant`) yalnızca salt okunur `SELECT` araçlarını barındıran `SocReadOnlyToolbox` (10 izinli araç) üzerinden çalışmakta; veritabanı yazma, analist onayı verme, harici ağ isteği başlatma veya kimlik bilgisi deposuna erişme yetkisine sahip bulunmamaktadır. Paket 2C-1 ile `CveAnalyzer` dönüş modeline `nvd_source_status` ve `kev_source_status` yapısal alanları eklenmiş; her kaynak için `source_enabled`, `from_cache`, `cached_at` ve `is_stale` değerlerinin önbellek güncelliğini açıkça raporlaması sağlanmıştır.

### 3.3 Tehdit İstihbaratı ve Zenginleştirme

Tehdit istihbaratı altyapısı yerel ve dış kaynakları birbirinden ayrılmış provenance (köken) katmanlarıyla yönetmektedir:

1. **NVD API 2.0 ve CISA KEV Entegrasyonu:** Zafiyet kayıtları NIST NVD API 2.0 ve CISA Bilinen İstismar Edilen Zafiyetler (KEV) kataloğu üzerinden yerel SQLite önbelleğine aktarılmaktadır `[7]`, `[8]`. Paket 2C-1 ile `nvd_api_2` ve `cisa_kev` kaynakları birbirinden tamamen bağımsız yönetilecek şekilde yapılandırılmış; bir kaynak devre dışı bırakıldığında `force_refresh=True` parametresiyle dahi canlı HTTP isteği yapılması engellenmiş ve mevcut yerel önbelleğin korunması sağlanmıştır. Metinde bir CVE kimliğinin geçmesi (`CVE_TEXT_MENTION`) tek başına sistem etkisi kanıtı olarak kabul edilmemekte, `EVIDENCE_ONLY` semantiği korunmaktadır.
2. **Çevrimdışı Tehdit Beslemeleri (Offline Feed):** Kullanıcıların yerel CSV ve STIX 2.1 dosyalarını içe aktarabilmesi için `OfflineFeedImporter` geliştirilmiştir. Dosya boyutu en fazla 10 MB (okuma sırasında bayt sınırlı), kayıt sayısı en fazla 5.000, JSON derinliği en fazla 12 ve STIX nesne sayısı en fazla 10.000 ile sınırlandırılmıştır. STIX kalıp ayrıştırması `eval` veya dinamik kod yürütme içermeyen izin listesi (allowlist) yaklaşımıyla yapılmakta; farklı içe aktarımlardan gelen aynı IOC kayıtları `UNIQUE(feed_import_id, indicator_id)` kısıtıyla birbirini ezmeden saklanmaktadır.
3. **Kullanıcı Onayına Bağlı Harici İtibar Zenginleştirmesi:** VirusTotal ve AbuseIPDB kaynakları varsayılan olarak kapalı tutulmaktadır. Her harici sorgu, yalnızca masaüstü kullanıcısının açık onayı sonrası `LookupConsentBroker` tarafından üretilen tek kullanımlık, 256-bit, en fazla 60 saniye geçerli ve `(indicator_id, ioc_type, value_norm, source_key)` dörtlüsüne bağlı bir onay jetonu ile yürütülebilmektedir. İstemci yalnızca HTTPS, kesin alan adı izin listesi, yönlendirme yasağı (`allow_redirects=False`), 2 MB yanıt sınırı ve salt okunur `GET` isteklerini desteklemekte; API anahtarları yalnızca Windows Credential Manager (`keyring`) üzerinde saklanmakta ve log/SQLite/audit kayıtlarına yazılmamaktadır.

---

## 4. Deneysel Düzen

Deterministik risk skorlaması için üç sınıflı karar eşikleri `GUVENLI` (< 25), `SUPHELI` (25–59) ve `TEHLIKELI` (≥ 60) olarak belirlenmiştir. Karar sınırının kararlılığını ölçmek amacıyla tehlikeli eşiği 55 ile 75 arasında 5'er puanlık adımlarla taranarak eşik duyarlılığı analizi gerçekleştirilmiştir. Tüm deneyler Windows 11 (AMD64) işletim sisteminde Python 3.15.0, PySide6 6.12.1 (`QT_QPA_PLATFORM=offscreen`) ve yalıtılmış geçici SQLite WAL veritabanları üzerinde yürütülmüştür. Harici ağ bağımlılığı bulunan NVD, CISA KEV, VirusTotal ve AbuseIPDB bileşenleri birim ve entegrasyon testlerinde canlı API anahtarı kullanılmadan sahte (mock) HTTP yanıtlarıyla sınanmış; canlı LM Studio erişimi gerektiren senaryolar ise deterministik çevrimdışı geri dönüş yollarıyla birlikte doğrulanmıştır.

Değerlendirme ölçütleri olarak doğruluk (accuracy), kesinlik (precision), duyarlılık (recall), F1 skoru, yanlış pozitif oranı (FPR), yanlış negatif sayısı (FN), toplam test yürütme süresi (saniye), bellek artışı ve SHA-256 bütünlük eşleşme oranı kullanılmıştır. Sistem ve deney yapılandırmasının özeti Tablo 2'de verilmiştir.

**Tablo 2.** Sistem ve deney yapılandırması

| Bileşen / Parametre | Yapılandırma Değeri | Açıklama |
|---|---|---|
| İşletim Sistemi ve Mimari | Windows 11 (64-bit, AMD64) | Hedef masaüstü platformu |
| Python Çalışma Zamanı | Python 3.15.0 (`pythoncore-3.15-64`) | Doğrudan terminal doğrulaması |
| Masaüstü Arayüz Çerçevesi | PySide6 6.12.1 (`QT_QPA_PLATFORM=offscreen`) | Otomatik UI testleri başsız (offscreen) kipte |
| Veritabanı ve Şema | SQLite (`journal_mode=WAL`, `busy_timeout=10000`) | `MIGRATION_001`–`MIGRATION_006` (v6 şema) |
| Yerel Dil Modeli (İsteğe Bağlı) | LM Studio — `qwen/qwen3.5-9b` (`127.0.0.1:1234/v1`) | Yalnızca açıklama/özet; skor kilidi aktif |
| Deterministik Risk Eşikleri | `SUPHELI` = 25, `TEHLIKELI` = 60 | Eşik duyarlılığı: 55, 60, 65, 70, 75 |
| Harici API Test Kipi | Mock HTTP yanıtları + gerçek SQLite + bellek içi keyring | Testlerde canlı dış ağ trafiği = 0 |
| Otomatik Test Paketi | `unittest discover -s tests -p "test_*.py"` | 302 test (birim, entegrasyon, güvenlik, UI) |

---

## 5. Bulgular

Deterministik ön tarama motorunun 221 senaryoluk temel değerlendirme setindeki (`evaluate_prescan.py`) sonuçları ve tehlikeli eşiği duyarlılık analizi Tablo 3'te sunulmuştur. Temel setin tamamında 221/221 (%100) doğruluk, 0/103 (%0,00) zararsız yanlış pozitif ve 0 yüksek/kritik yanlış negatif elde edilmiştir. Eşik duyarlılığı analizinde 55 ve 60 eşiklerinde 1,00 doğruluk korunurken, eşiğin 65 ve 70'e yükseltilmesiyle doğruluğun 0,9434'e, 75'e yükseltilmesiyle 0,9057'ye gerilediği gözlemlenmiştir.

**Tablo 3.** Deterministik ön tarama baseline sonuçları (`evaluate_prescan.py`) ve eşik duyarlılığı

| Değerlendirme Alt Kümesi / Eşik | Doğru / Toplam | Doğruluk / F1 | Kesinlik (P) | Duyarlılık (R) | Yanlış Pozitif Oranı (FPR) |
|---|---:|---:|---:|---:|---:|
| Ana Set (`core`) | 53 / 53 | %100 (1,0000) | 1,0000 | 1,0000 | 0,0000 |
| Ayrılmış Set (`holdout`) | 28 / 28 | %100 (1,0000) | 1,0000 | 1,0000 | 0,0000 |
| Genişletilmiş Set (`pro_100`) | 100 / 100 | %100 (1,0000) | 1,0000 | 1,0000 | 0,0000 |
| Bağımsız Gerçekçi (`independent_realistic`) | 40 / 40 | %100 (1,0000) | 1,0000 | 1,0000 | 0,0000 |
| **Toplam Temel Set (Eşik = 60)** | **221 / 221** | **%100 (1,0000)** | **1,0000** | **1,0000** | **0,0000** |
| Eşik Duyarlılığı — Eşik 55 | — | 1,00 | — | — | — |
| Eşik Duyarlılığı — Eşik 60 (Seçili) | — | 1,00 | — | — | — |
| Eşik Duyarlılığı — Eşik 65 | — | 0,9434 | — | — | — |
| Eşik Duyarlılığı — Eşik 70 | — | 0,9434 | — | — | — |
| Eşik Duyarlılığı — Eşik 75 | — | 0,9057 | — | — | — |

Kural geliştirme sürecinden tamamen yalıtılmış 240 senaryoluk Faz 12 kör değerlendirme setinde (çalışma süresi 148,16–149,85 ms, 0 çökme) Türkçe alt kümede (`n = 108`) ikili kesinlik 1,0000, duyarlılık 0,6125, F1 skoru 0,7597 ve FPR 0,0000; İngilizce alt kümede (`n = 80`) kesinlik 1,0000, duyarlılık 0,3387, F1 0,5060 ve FPR 0,0000; karma dilli alt kümede (`n = 30`) ise kesinlik 1,0000, duyarlılık 0,1818, F1 0,3077 ve FPR 0,0000 ölçülmüştür. Zorlu zararsız örneklerin tamamı (`40/40`) doğru biçimde zararsız sınıflandırılmış, 14 dayanıklılık örneğinde en yüksek tekil işlem süresi 2,107 ms olarak kaydedilmiştir.

Yazılım doğrulama, bütünlük, güvenlik ve performans ölçümlerinin toplu sonuçları Tablo 4'te verilmiştir.

**Tablo 4.** Yazılım doğrulama, güvenlik ve performans sonuçları

| Doğrulama / Ölçüm Kalemi | Kapsam | Sonuç | Süre / Ek Metrik |
|---|---|---|---|
| Tam `unittest` Regresyon Paketi | Birim, entegrasyon, güvenlik, migration ve offscreen UI | **302 / 302 PASS** | 220,8 sn (~3,7 dk); önceki ~11 dk süreden ~%67 hızlanma |
| Korumalı SHA-256 Doğrulaması | 6 değerlendirme seti + 14 sürüm manifesti dosyası | **20 / 20 EŞLEŞME** | Sıfır yetkisiz değişiklik |
| Python Sözdizimi Kontrolü (`compileall` / `py_compile`) | Tüm proje `.py` dosyaları | **149 / 149 TEMİZ** | 0 sözdizimi/derleme hatası |
| 200 Tekrarlı Tam Analiz (Faz 12) | `AnalysisService` + IOC + SQLite UnitOfWork | **200 / 200 PASS** | Ort. 47,058 ms, p95 101,841 ms, bellek artışı 0,133 MB |
| 500 Tekrarlı SQLite Okuma (Faz 12) | WAL eşzamanlı okuma ve bütünlük | **500 / 500 PASS** | Ort. 2,029 ms, p95 3,715 ms, `integrity_check = ok` |
| Uzun Ömürlü PySide6 Pencere (Faz 12) | 42 sayfa, 10 tema, 10 `AsyncRunner` görevi | **PASS** | Açılış 300,67 ms, kapanışta 0 sızan iş parçacığı |

### Hata ve Sınır Analizi

Eşik duyarlılığı bulguları (Tablo 3), tehlikeli eşiğinin 60'tan 65'e çıkarılması durumunda sınır bölgesindeki (60–64 puan) orta-yüksek riskli kimlik avı örneklerinin `SUPHELI` sınıfına kaydığını ve doğruluğun 0,9434'e, 75 eşiğinde ise 0,9057'ye düştüğünü göstermektedir. Bu nedenle 60 eşiği, sıfır yanlış pozitif oranını koruyarak yüksek duyarlılık sağlayan dengeli çalışma noktası olarak doğrulanmıştır. Benzer şekilde, 240 senaryoluk kör sette sıfır yanlış pozitif (`FPR = 0,0000`) elde edilirken özellikle İngilizce ve karma dilli örneklerde duyarlılığın düşük kalması (0,3387 ve 0,1818), mevcut kural tabanının ağırlıklı olarak Türkçe oltalama kalıplarına odaklandığını ortaya koymaktadır.

Performans tarafında, tek süreçte yürütülen 302 testlik `unittest` paketinin başlangıçta ~11 dakika (663,1 sn) sürmesinin kök nedeni, `KalkanWindow.close()` çağrısının Qt pencerelerini yalnızca gizlemesi ve `QApplication.topLevelWidgets()` içinde biriken onlarca pencerenin her yeni `setStyleSheet()` çağrısında $O(N^2)$ maliyetle yeniden stillendirilmesi olarak belirlenmiştir. Yalnızca test katmanında eklenen ortak `cleanup_qt_widgets()` yardımcısı (`close()`, `deleteLater()`, `sendPostedEvents(None, 0)`, `processEvents()`) ve `AsyncRunner` testindeki olay kuyruğu boşaltımı ile üretim koduna dokunulmaksızın toplam test süresi 220,8 saniyeye (~3,7 dk) indirilmiş ve yaklaşık %67 hızlanma sağlanmıştır.

---

## 6. Tartışma ve Sınırlılıklar

Elde edilen bulgular, deterministik risk skorlama motorunun yerel bir büyük dil modeliyle birleştirildiği hibrit mimarinin güvenlik açısından temel bir problemi çözdüğünü göstermektedir. Dil modelinin skoru değiştirememesi (`final_score = det_score`), çelişkili anlatıların engellenmesi ve SOC asistanının yalnızca salt okunur araçlarla sınırlandırılması sayesinde, istem enjeksiyonu ve halüsinasyon kaynaklı yanlış güvenlik kararlarının önüne geçilmiştir. Ayrıca Paket 2A, 2B ve 2C-1 ile eklenen çevrimdışı besleme köken ayrımı, tek kullanımlık onay aracısı (`LookupConsentBroker`) ve bağımsız NVD/KEV kaynak yönetimi, harici ağ erişimini analist denetimine bağlayarak yerel gizlilik modelini korumuştur.

Bununla birlikte çalışmanın dürüstçe vurgulanması gereken dört temel sınırlılığı bulunmaktadır:

1. **Veri setlerinin genellenebilirliği:** 221 senaryoluk temel sette elde edilen %100 doğruluk, kontrollü ve ağırlıklı olarak Türkçe kürasyonlu bir veri setine aittir; gerçek kurumsal e-posta trafiğine doğrudan genellenemez. Nitekim 240 senaryoluk bağımsız kör setteki daha düşük duyarlılık değerleri (özellikle İngilizce ve karma dilde), kural tabanlı yaklaşımın kapsam sınırını açıkça göstermektedir.
2. **Bağlamsal sosyal mühendislik sınırı:** `final_score = det_score` kilidi güvenlik açısından deterministik tutarlılık sağlasa da, hiçbir bağlantı, ek, aciliyet/kimlik kalıbı veya teknik belirteç içermeyen tamamen doğal sohbet dilindeki sosyal mühendislik mesajları deterministik motor tarafından 0 (`SAFE`) puanlanmakta ve dil modeli bu skoru yükseltememektedir.
3. **Mock HTTP ile harici API doğrulaması:** NVD API 2.0, CISA KEV, VirusTotal ve AbuseIPDB entegrasyonlarının otomatik testleri gerçek API anahtarı olmadan sahte HTTP yanıtlarıyla gerçekleştirilmiştir; canlı uç nokta hız sınırları ve ağ dalgalanmaları yalnızca hata simülasyonlarıyla sınanmıştır.
4. **Tamamlanmamış arayüz bağlantısı (PAKET 2C-2):** PAKET 2C-1 kapsamında geliştirilen `IocRepository.search_indicators()`, bağımsız NVD/KEV kaynak yönetimi ve SOC asistanı tehdit istihbaratı araçları arka uçta doğrulanmış olmakla birlikte, `main_window.py` bağımlılık enjeksiyonu ve `cve_page.py` dördüncü sekme (`IOC İstihbarat Arama`) arayüz bağlantısı henüz tamamlanmamıştır. Ayrıca dağıtım ikili dosyaları Authenticode kod imzasına sahip değildir.

---

## 7. Sonuç

Bu çalışmada, veri gizliliğini koruyan ve deterministik karar güvenliğini yerel yapay zekâ desteğiyle birleştiren Kalkan AI yerel SOC asistanı tasarlanmış, geliştirilmiş ve çok boyutlu olarak doğrulanmıştır. Deterministik ön tarama motoru 221 senaryoluk temel sette 221/221 (%100) doğruluk sağlamış, 240 kör senaryoda 0,0000 yanlış pozitif oranı ile çökmesiz çalışmış ve 302/302 birim, entegrasyon, güvenlik ve arayüz testi tek süreçte 220,8 saniyede başarıyla tamamlanmıştır. Tüm korumalı veri seti ve sürüm özetleri 20/20 SHA-256 eşleşmesiyle doğrulanmıştır.

Gelecek çalışmalar üç odak alanında planlanmıştır: (1) PAKET 2C-2 kapsamında `cve_page.py` içine dördüncü sekme olarak `IOC İstihbarat Arama` arayüzünün eklenmesi ve `main_window.py` üzerinden `CveAnalyzer` ile `SocReadOnlyToolbox` bağımlılıklarının bağlanması, (2) İngilizce ve karma dilli oltalama kalıpları için yanlış pozitif oranını bozmadan kural kapsamının genişletilmesi, (3) `v1.1.0` kurulum ve taşınabilir (portable) sürüm paketlerinin derlenerek yalıtılmış bir Hyper-V Windows 11 sanal makinesinde canlı uçtan uca doğrulanması.

---

## Kaynaklar

`[1]` `[DOĞRULANACAK KAYNAK]` — Kural tabanlı ve makine öğrenmesi destekli kimlik avı tespit yöntemlerine ilişkin hakemli literatür kaynağı eklenecektir.

`[2]` `[DOĞRULANACAK KAYNAK]` — Güvenlik operasyon merkezlerinde (SOC) büyük dil modellerinin kullanımı, istem enjeksiyonu ve halüsinasyon risklerine ilişkin hakemli literatür kaynağı eklenecektir.

`[3]` `[DOĞRULANACAK KAYNAK]` — Tehdit istihbaratı paylaşımı, STIX 2.1 standardı ve IOC/CVE korelasyonu üzerine hakemli literatür veya OASIS STIX 2.1 belirtimi kaynağı eklenecektir.

`[4]` SQLite Consortium, *Write-Ahead Logging (WAL)*, SQLite Resmi Dokümantasyonu. Erişim: https://www.sqlite.org/wal.html

`[5]` Python Software Foundation, *Python 3 Dokümantasyonu*, Erişim: https://docs.python.org/3/

`[6]` The Qt Company, *Qt for Python (PySide6) Resmi Dokümantasyonu*, Erişim: https://doc.qt.io/qtforpython-6/

`[7]` National Institute of Standards and Technology (NIST), *National Vulnerability Database (NVD) API 2.0 Dokümantasyonu*, Erişim: https://nvd.nist.gov/developers/vulnerabilities

`[8]` Cybersecurity and Infrastructure Security Agency (CISA), *Known Exploited Vulnerabilities (KEV) Catalog*, Erişim: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

---

## Ek A: Görev Dağılımı

| Ekip Üyesi | Öğrenci No | Sorumluluk Alanları | Katkı Oranı (%) |
|---|---|---|---|
| [Ad Soyad] | [Öğrenci No] | Sistem mimarisi, deterministik motor, veritabanı, tehdit istihbaratı, PySide6 arayüzü, test ve doğrulama | %100 |

---

## Ek B: Yapay Zekâ ve Yardımcı Araç Beyanı

Bu projenin geliştirme ve çalışma zamanı süreçlerinde kullanılan yapay zekâ ve yardımcı araçlar aşağıda şeffaf biçimde beyan edilmiştir:

| Araç / Model | Kullanım Amacı | İnsan Denetimi ve Bağımsız Doğrulama Yöntemi |
|---|---|---|
| LM Studio / `qwen/qwen3.5-9b` (Yerel LLM) | Uygulama çalışma zamanında isteğe bağlı Türkçe tehdit açıklaması, CVE özeti ve salt okunur SOC asistanı yanıtları üretmek | Deterministik skor kilidi (`final_score = det_score`), şema doğrulama, uydurma referans reddi ve anlatı düşürme engeli ile sınırlandırılmıştır. |
| Yapay Zekâ Kodlama Asistanı | Modüler kod geliştirme, güvenlik denetimi, birim/entegrasyon testi yazımı ve teknik rapor taslağı oluşturma | Üretilen tüm değişiklikler yerel Windows PowerShell terminalinde bağımsız olarak `unittest` (302/302), `evaluate_prescan.py` (221/221), `compileall`/`py_compile` (149/149), SHA-256 bütünlük kontrolü (20/20) ve paketleme sonrası Hyper-V Windows 11 sanal makine testleriyle doğrulanmıştır. |

---

## Ek C: v2.0.0 Sürüm Genişletme ve Doğrulama Özeti (`v1.7.0` → `v2.0.0`)

İlk akademik raporun ardından Kalkan AI, `v1.7.0`, `v1.8.0`, `v1.9.0 RC` ve `v2.0.0` paketleriyle kurumsal düzeyde yerel SOC yetenekleri ve sürekli güvenlik kapılarıyla genişletilmiştir:

1. **Güncel Tehdit Avcılığı & BOD 26-04:** NFKC/Kiril/Yunan/BiDi normalizasyonu ile ClickFix (`Win+X`/`Win+R`), `msieXeC.exe`, sahte CAPTCHA, EtherHiding RPC ve salt okunur `.vscode/tasks.json` tarayıcısı; CISA BOD 26-04 3 günlük acil KEV sınıflandırıcısı ve 5 adımlı yıkıcı olmayan adli triyaj playbook'u.
2. **LLM Öz-Güvenliği & Yerel Orkestrasyon:** OWASP ASI01/ASI06 dolaylı Prompt/RAG Injection kalkanı, `SafeTextView` motor düzeyi dış istek kilidi, LLM öncesi PII/API anahtarı maskeleme rozeti, `llama-server` `--mmproj`/GGUF fail-closed kilidi, 8 GB / RTX 4070 VRAM bağlam bütçesi, TTFT ölçümü ve kademeli özetleme.
3. **Kanıt Güvenli Korelasyon & Sistem Avcılığı:** `CVE_TEXT_MENTION` / doğrulanmış kanıt ayrımı, loopback (`127.0.0.0/8`, `::1`, `localhost`) dışlama, O(N²) bütçe sınırı, hard-clamped yanlış alarm kalibrasyonu, salt okunur açık AI portu (`0.0.0.0`), infostealer ve zamanlanmış görev / `Run-RunOnce` kalıcılık avcısı.
4. **Sürekli Güvenlik Kapısı (`S1–S10`), Birleşik Kanıt Paketi & Güvenli Dağıtım:** `hypothesis` sürekli fuzzing, aktif `bandit` (`S7`), `pip-audit` + CycloneDX 1.5 SBOM (`docs/SBOM.cdx.json`, `S8`), `ruff --select S` (`S9`), STIX 2.1 + zaman çizelgesi + BOD 26-04 triyaj + `MANIFEST_SHA256.json` birleşik çevrimdışı kanıt paketi, sabit zamanlı HMAC-SHA256 imzalı sürüm manifesti ve atomik geri dönüşlü veri koruyucu yükseltme.
5. **Güncel Doğrulama Sonuçları (`v2.0.0`):** `evaluate_prescan.py` **`221/221`** (`FPR=0.0000`), tam TR/EN i18n paritesi **`765/765`**, aktif **`S1–S10` `10/10 PASS`**, sessiz hata denetimi (kritik dizinlerde `0`, toplam `18` saf teardown bloğu) ve **`580+`** otomatik birim/entegrasyon/güvenlik/fuzzing testi `0 FAIL / 0 ERROR / 0 RuntimeWarning` ile doğrulanmıştır.
