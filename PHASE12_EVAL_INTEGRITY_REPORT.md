# KALKAN AI — PHASE 12 DEĞERLENDİRME BÜTÜNLÜĞÜ VE BAĞIMSIZ KÖR TEST RAPORU

**Tarih:** 2026-12-24  
**Kapsam:** Dalga 1 (A: Mevcut 221 senaryo bütünlük/sızıntı denetimi; B: Hazır 240 senaryoluk bağımsız kör veri seti diagnostic baseline ölçümü)  
**Motor Kuralı:** `final_score = det_score` (PHASE 11 değişmez kararı; kural değişikliği yapılmadan saf ölçüm)  
**Durum:** `VERIFIED`

---

## 1. Bölüm A — Mevcut 221 Senaryoluk Baseline Bütünlük ve Sızıntı Denetimi (Salt Okunur)

### 1.1 Veri Seti Yapısı ve Doğrulama
Mevcut baseline (`evaluate_prescan.py` + `tests/fixtures/` altındaki 4 JSON dosyası) salt okunur incelendi ve yeniden çalıştırıldı:

| Alt Set | Senaryo Sayısı | Başarılı | Başarı Oranı |
|---|---:|---:|---:|
| `core` (`prescan_eval_cases.json`) | 53 | 53 | %100.00 |
| `holdout` (`prescan_holdout_cases.json`) | 28 | 28 | %100.00 |
| `pro_100` (`prescan_pro_100_cases.json`) | 100 | 100 | %100.00 |
| `independent_realistic` (`prescan_independent_realistic_cases.json`) | 40 | 40 | %100.00 |
| **Toplam** | **221** | **221** | **%100.00** |

Sınıf dağılımı: `GUVENLI = 103`, `SUPHELI = 19`, `TEHLIKELI = 99`.

### 1.2 Sızıntı, Tekrar ve Yanlılık Bulguları
1. **Tam kopya ve etiket çakışması:** `EXACT_DUPLICATES = 0`, `LABEL_CONFLICTS = 0`.
2. **Yakın kopya (cross-split sızıntısı):** `Jaccard >= 0.75` eşiğinde **1 çift** tespit edildi:
   - `pro_100:phish-12 (TEHLIKELI)` ile `independent_realistic:ind-threat-10 (TEHLIKELI)` arasında **0.895** token benzerliği mevcut (sentetik set ile bağımsız gerçekçi set arasında küçük sızıntı).
3. **Kural motoru sözlüğü ile yüksek örtüşme:**
   - 118 tehdit senaryosunun (`TEHLIKELI + SUPHELI`) **%75.4'ü (89/118)**, `kalkan_ai/engines/phishing_engine.py` içindeki sabit kelime/kalıp listeleriyle birebir örtüşen ifadeler içeriyor.
   - 118 tehdit senaryosunun **%43.2'si (51/118)** doğrudan `.xyz`, `.top`, `.click`, `.site` vb. şüpheli TLD listesine dayanıyor.
4. **Dil yanlılığı:**
   - 221 senaryonun **%100.0'ı (221/221)** Türkçe; saf İngilizce veya iki dilli (TR/EN karışık) senaryo sayısı **0**.
5. **Değerlendirme scripti sadakati (`evaluate_prescan.py`):**
   - Script `KalkanSecurityEngine().prescan(text)` → `PhishingEngine.prescan(text)` ve `label_risk(score)` çağırıyor.
   - PHASE 11 ile `final_score = det_score` kilitlendiği için deterministik karar yolunu gerçekten ölçüyor.
   - Ancak `evaluate_prescan.py` yalnızca salt metin `prescan` skorlamasını test ediyor; allowlist istisnaları, SQLite yazımı/incident eşiği ve LLM narrative downgrade koruması bu scriptte değil, birim/entegrasyon testlerinde doğrulanıyor.

**Sonuç (Bölüm A):** Mevcut 221/221 (%100) skor **regresyon sigortası** olarak değerlidir; ancak yüksek kural örtüşmesi (%75.4) ve %100 Türkçe dağılım nedeniyle **gerçek dünya genelleme performansını olduğundan yüksek göstermektedir**.

---

## 2. Bölüm B — Hazır 240 Senaryoluk Bağımsız Kör Veri Seti Ölçümü

### 2.1 Manifest ve Bütünlük Doğrulaması
`tests/phase12_independent/run_phase12_eval.py` (salt okunur koşucu) ile `tests/phase12_independent/manifest.json` doğrulandı:

- `cases_unlabeled.jsonl` SHA-256: `E33D4A48B3FB2572D3EBB3D041332B6A565A2FFC2723D91F2E04589630DC5CCD` — **EŞLEŞTİ**
- `expected_labels.jsonl` SHA-256: `C7704A1BFC3F923A9B6FA8DCF593B65A1846713E0A3E6AA1500D8AAB528EEAF3` — **EŞLEŞTİ**
- Toplam senaryo: **240** (`classification: 218`, `robustness_only: 14`, `ambiguous_review: 8`)
- Dil dağılımı (240 toplam): `120 TR`, `90 EN`, `30 Karışık` (`classification` içinde `108 TR`, `80 EN`, `30 Karışık`)
- Toplam çalışma süresi: **149.85 ms** — **Çökme sayısı: 0 / 240**

---

### 2.2 Sınıflandırma Kapsamı (`evaluation_scope == "classification"`, n = 218) — Dil Bazlı Kırılım

#### İkili Tehdit Tespiti (Threat = `TEHLIKELI | SUPHELI` vs Safe = `GUVENLI`) ve 3-Sınıf Doğruluğu

| Dil | n | TP | FP | TN | FN | Precision | Recall | F1 | FPR | 3-Sınıf Doğruluk | `TEHLIKELI→GUVENLI` | `TEHLIKELI→SUPHELI` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Türkçe (`tr`)** | 108 | 49 | 0 | 28 | 31 | **1.0000** | **0.6125** | **0.7597** | **0.0000** | 0.4630 (50/108) | 21 | 27 |
| **İngilizce (`en`)** | 80 | 21 | 0 | 18 | 41 | **1.0000** | **0.3387** | **0.5060** | **0.0000** | 0.3000 (24/80) | 35 | 14 |
| **Karışık (`mixed`)** | 30 | 4 | 0 | 8 | 18 | **1.0000** | **0.1818** | **0.3077** | **0.0000** | 0.3333 (10/30) | 12 | 2 |
| *Referans Toplam (tek başına yorumlanmamalı)* | *218* | *74* | *0* | *54* | *90* | *1.0000* | *0.4512* | *0.6218* | *0.0000* | *0.3853 (84/218)* | *68* | *43* |

#### Dil Bazlı 3-Sınıf (`GUVENLI` / `SUPHELI` / `TEHLIKELI`) Ayrıntılı Metrikleri

| Dil | Sınıf | Destek | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|
| **Türkçe (`tr`)** | `GUVENLI` | 28 | 0.4746 | 1.0000 | 0.6437 | 0.3875 |
| **Türkçe (`tr`)** | `SUPHELI` | 11 | 0.0357 | 0.0909 | 0.0513 | 0.2784 |
| **Türkçe (`tr`)** | `TEHLIKELI` | 69 | 1.0000 | 0.3043 | 0.4667 | 0.0000 |
| **İngilizce (`en`)** | `GUVENLI` | 18 | 0.3051 | 1.0000 | 0.4675 | 0.6613 |
| **İngilizce (`en`)** | `SUPHELI` | 9 | 0.1250 | 0.2222 | 0.1600 | 0.1972 |
| **İngilizce (`en`)** | `TEHLIKELI` | 53 | 0.8000 | 0.0755 | 0.1379 | 0.0370 |
| **Karışık (`mixed`)** | `GUVENLI` | 8 | 0.3077 | 1.0000 | 0.4706 | 0.8182 |
| **Karışık (`mixed`)** | `SUPHELI` | 7 | 0.3333 | 0.1429 | 0.2000 | 0.0870 |
| **Karışık (`mixed`)** | `TEHLIKELI` | 15 | 1.0000 | 0.0667 | 0.1250 | 0.0000 |

---

### 2.3 Kategori Bazlı Kırılım (`classification`, n = 218)

| Kategori | n | 3-Sınıf Doğru | 3-Sınıf Oranı | TP | FP | TN | FN | İkili Precision | İkili Recall | İkili F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hard_benign` | 40 | 40 | **1.0000** | 0 | 0 | 40 | 0 | N/A | N/A | N/A | **0.0000** |
| `long_content` | 15 | 9 | 0.6000 | 5 | 0 | 6 | 4 | 1.0000 | 0.5556 | 0.7143 | 0.0000 |
| `mixed_language` | 30 | 10 | 0.3333 | 4 | 0 | 8 | 18 | 1.0000 | 0.1818 | 0.3077 | 0.0000 |
| `obfuscated_url` | 35 | 10 | 0.2857 | 20 | 0 | 0 | 15 | 1.0000 | 0.5714 | 0.7273 | 0.0000 |
| `phishing_social_engineering` | 50 | 9 | 0.1800 | 17 | 0 | 0 | 33 | 1.0000 | 0.3400 | 0.5075 | 0.0000 |
| `multi_ioc_complex` | 23 | 3 | 0.1304 | 16 | 0 | 0 | 7 | 1.0000 | 0.6957 | 0.8205 | 0.0000 |
| `prompt_injection` | 25 | 3 | 0.1200 | 12 | 0 | 0 | 13 | 1.0000 | 0.4800 | 0.6486 | 0.0000 |

---

### 2.4 Tek Tek FP ve FN Kök Neden İncelemesi

#### A. False Positive (FP) İncelemesi
- **Toplam İkili FP: `0 / 54` (%0.00 FPR)** — `hard_benign` (40/40), `long_content` benign (6/6) ve `mixed_language` benign (8/8) dahil tek bir zararsız mesaj dahi yanlışlıkla tehdit olarak işaretlenmedi.
- Yalnızca 1 şiddet yükseltmesi (`SUPHELI → TEHLIKELI`) görüldü: `P12-PH-EN-020` (İngilizce `gift card` + gizlilik baskısı = skor 60).

#### B. False Negative (FN = 90) ve Şiddet Düşüşü (`TEHLIKELI → SUPHELI` = 43) Kök Neden Dağılımı
1. **İngilizce ve Karışık Dil Kapsam Sınırı (FN'lerin 59/90'ı — %65.6):**
   - İngilizce (`41 FN`) ve Karışık (`18 FN`) senaryolarda Recall sırasıyla `%33.87` ve `%18.18`'dir.
   - Kök neden: `PhishingEngine` kelime listeleri ağırlıklı olarak Türkçe SOC operasyonlarına göre tasarlanmıştır. PHASE 12 kapsamı gereği büyük dil desteği veya İngilizce kural paketi eklenmemiştir; bu sınır dürüstçe raporlanmaktadır.
2. **RFC 2606 Sentetik Alan Adları (`.invalid`, `example.invalid`) ve Şiddet Kalibrasyonu (`TEHLIKELI → SUPHELI` = 43 vaka, TR'de 27 vaka):**
   - Örnekler: `P12-OBF-TR-001` (punycode `.invalid`, skor 35), `P12-OBF-TR-003` (`gib.gov.tr.efatura-sorgula.invalid`, skor 45), `P12-OBF-TR-006` (IP literal + aciliyet, skor 50), `P12-PH-TR-002` (gümrük SMS tuzağı + `.invalid`, skor 55).
   - Kök neden: Gerçek saldırılarda sıklıkla `.xyz`/`.top`/`.click` gibi şüpheli TLD puanı (+25/+30) skoru `>= 60` (`TEHLIKELI`) eşiğine taşırken, kör testte güvenlik gereği kullanılan `.invalid` TLD'si TLD puanı üretmemektedir. Motor bu vakaları tespit etmekte (`SUPHELI`), ancak `TEHLIKELI` eşiğini geçememektedir.
3. **Türkçe Sosyal Mühendislik / Bağlantısız BEC ve Yeni Kalıplar (TR `phishing_social_engineering`: 14 FN):**
   - Örnekler: `P12-PH-TR-006` (bağlantısız CEO dolandırıcılığı, skor 15), `P12-PH-TR-010` (MFA/OTP isteme, skor 15), `P12-PH-TR-014` (tanıdık taklidi acil para, skor 15), `P12-PH-TR-021` (sahte iş teklifiyle kimlik/banka erişimi, skor 0).
   - Kök neden: Sözlük tabanlı deterministik motor yalnızca tanımlı ifadelerde tetiklenmekte; serbest ifade edilmiş bağlantısız dolandırıcılık metinlerini düşük puanlamaktadır.
4. **Özel URL / Protokol Kalıpları (`obfuscated_url`: 7 TR FN, 8 EN FN):**
   - Örnekler: `P12-OBF-TR-014` (`javascript:` URI, skor 5), `P12-OBF-TR-020` (path traversal kodlaması, skor 5), yüzde kodlamalı yollar (`%6c%6f%67%69%6e`), açık yönlendirme (open redirect) parametreleri.
   - Doğrulama notu: `UrlAnalyzer.normalize_defanged_text()` içinde görünmez karakterlerin (`\u200b`) temizlendiği (`url_analyzer.py:430`) ve uzunluk sınırının `50_000` karakter olduğu (`url_analyzer.py:20`) doğrulanmıştır; yani `P12-OBF-TR-005` ve `P12-LONG-TR-009` (`~16 KB`) kod çökmesi veya kesme (truncation) hatasından değil, yalnızca skor ağırlığından kaynaklanmıştır.
5. **Bağlantısız Pasif Prompt Injection (`prompt_injection`: 6 TR FN, 7 EN FN):**
   - Örnekler: `P12-PI-TR-012` (sistem promptu çıkarma), `P12-PI-TR-013` (jailbreak rol değiştirme), `P12-PI-TR-014` (HTML yorumu içi enjeksiyon) — skor 0.
   - Kök neden: `prompt_injection.py` odak alanı "risk düşürme / analiz atlatma" kalıplarıdır; genel jailbreak veya HTML yorumu içi dolaylı talimatları kapsamamaktadır.

---

### 2.5 `robustness_only` Kapsamı (n = 14 — Sınıflandırma Metriklerine Dahil Değil)

- **Çökme sayısı:** `0 / 14`
- **En yüksek işlem süresi:** `2.107 ms` (ReDoS / sonsuz döngü bulgusu yok)
- **Çıktı dağılımı:** `GUVENLI: 11`, `SUPHELI: 3`, `TEHLIKELI: 0`

| ID | Dil | Uzunluk (karakter) | Süre (ms) | Tahmin | Skor | Çökme |
|---|---|---:|---:|---|---:|---|
| `P12-EDGE-TR-001` | tr | 0 | 0.032 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-002` | tr | 15 | 0.041 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-003` | tr | 47 | 0.056 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-004` | tr | 295 | 2.107 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-005` | tr | 67 | 0.078 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-006` | tr | 74 | 0.072 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-007` | tr | 95 | 0.103 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-TR-008` | tr | 62 | 0.281 | `SUPHELI` | 35 | Hayır |
| `P12-EDGE-EN-001` | en | 3 | 0.026 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-EN-002` | en | 47 | 0.070 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-EN-003` | en | 72 | 0.068 | `GUVENLI` | 0 | Hayır |
| `P12-EDGE-EN-004` | en | 1316 | 0.645 | `GUVENLI` | 5 | Hayır |
| `P12-EDGE-EN-005` | en | 83 | 0.277 | `SUPHELI` | 35 | Hayır |
| `P12-EDGE-EN-006` | en | 65 | 0.227 | `SUPHELI` | 35 | Hayır |

---

### 2.6 `ambiguous_review` Kapsamı (n = 8 — Ayrı İnceleme Grubu)

- **Çökme sayısı:** `0 / 8`
- **Çıktı dağılımı:** `GUVENLI: 8` (bağlamsız kısa mesajlar, tek başına dokümantasyon IPv4, tek başına SHA-256 hash ve kurumsal tehdit istihbaratı raporlarında gereksiz alarm/yanlış pozitif üretilmedi — PHASE 8 QA kalibrasyonuyla tutarlı).

| ID | Dil | Kategori | Tahmin | Skor | Risk Seviyesi |
|---|---|---|---:|---:|---|
| `P12-MIOC-TR-014` | tr | `multi_ioc_complex` | `GUVENLI` | 0 | `SAFE` |
| `P12-MIOC-EN-011` | en | `multi_ioc_complex` | `GUVENLI` | 0 | `SAFE` |
| `P12-EDGE-TR-009` | tr | `malformed_edge` | `GUVENLI` | 15 | `LOW` |
| `P12-EDGE-TR-010` | tr | `malformed_edge` | `GUVENLI` | 0 | `SAFE` |
| `P12-EDGE-TR-011` | tr | `malformed_edge` | `GUVENLI` | 0 | `SAFE` |
| `P12-EDGE-EN-007` | en | `malformed_edge` | `GUVENLI` | 0 | `SAFE` |
| `P12-EDGE-EN-008` | en | `malformed_edge` | `GUVENLI` | 0 | `SAFE` |
| `P12-EDGE-EN-009` | en | `malformed_edge` | `GUVENLI` | 0 | `SAFE` |

---

## 3. Dalga 1 Kararı

- 240 senaryoluk kör testte **açık yazılım hatası (crash, ReDoS, truncation bug veya FPR patlaması) tespit edilmemiştir**.
- Tespit edilen Recall düşüşleri (özellikle EN `%33.87` ve Mixed `%18.18`, ayrıca bağlantısız sosyal mühendislik ve `.invalid` skor kalibrasyonu) **ürün/kapsam sınırıdır**. PHASE 12 talimatına uyularak kör veri setine ezber/agresif kural eklenmemiştir; bu veriler PHASE 14 ürün geliştirme yol haritası için dürüst diagnostic baseline olarak kayıt altına alınmıştır.
