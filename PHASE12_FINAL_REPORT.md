# KALKAN AI — PHASE 12 NİHAİ KALİTE, GÜVENLİK VE DOĞRULAMA RAPORU

**Proje:** Kalkan AI — Yerel SOC Masaüstü (PySide6) & Web (Streamlit) Platformu  
**Tarih:** 2026-12-24  
**Kapsam:** PHASE 12 (Dalga 0 – Dalga 7: Güvenlik denetimi, 221 baseline sızıntı denetimi, 240 kör veri seti ölçümü, LLM güvenilirliği, SQLite/eşzamanlılık dayanıklılığı, statik paketleme denetimi, performans/bellek ve tam regresyon)  
**Değişmez Güvenlik Kararı:** `final_score = det_score` (PHASE 11 kuralı 5/5 giriş yolunda korundu)

---

## 1. Doğrulama Durum Matrisi (`VERIFIED` / `PARTIAL` / `UNVERIFIED` / `FAILED` / `NOT RUN`)

| Dalga | Kontrol Alanı | Etiket | Gerçek Kanıt / Özet |
|---|---|---|---|
| **Dalga 0** | Ortam, Python 3.15.0 + PySide6 6.12.1 (`offscreen`), başlangıç baseline | `VERIFIED` | Başlangıç `166/166` test, `120/120` derleme, `221/221` baseline, 13 SHA-256 kaydedildi. |
| **Dalga 1A** | 221 baseline sızıntı & kural örtüşmesi denetimi | `VERIFIED` | `0` tam kopya, `1` yakın kopya (`0.895`), `%75.4` kural sözlüğü örtüşmesi, `%100` Türkçe. |
| **Dalga 1B** | 240 kör senaryo diagnostic baseline (`tests/phase12_independent/`) | `VERIFIED` | Manifest SHA-256 eşleşti; `0/240` çökme; `0.00%` FPR; TR `R=0.6125`, EN `R=0.3387`, Karışık `R=0.1818`. |
| **Dalga 2** | 7 alanlık güvenlik & veri gizliliği denetimi + dar P1 yamaları | `VERIFIED` | 4 P1 açık (W2-01..04) önce FAIL → dar yama sonrası `10/10 PASS`; 4 P2/P3 raporlandı. |
| **Dalga 3** | LLM güvenilirliği, `final_score=det_score` (5 yol), prompt injection, arıza matrisi | `VERIFIED` | 1 P1 DoS açığı (W3-01 `clean_json` O(N²)) `1.937s` FAIL → `<0.01s` `5/5 PASS`. |
| **Dalga 4** | İzole SQLite WAL eşzamanlılık, atomiklik, bozuk JSON, aşırı girdiler, UI kapanış | `VERIFIED` | `7/7 PASS` (`2.719s`); 8 iş parçacığı `0` kilit hatası, `PRAGMA integrity_check = ok`, `0` sızan thread. |
| **Dalga 5** | Statik paketleme, spec, Inno Setup, `version_info.txt`, `SHA256SUMS_v1.0.1.txt` | `VERIFIED` | Sürüm `1.0.1`, `PrivilegesRequired=lowest`, veri koruma ve hash uyumu doğrulandı. |
| **Dalga 5** | `KalkanAI_Setup_v1.0.1.exe` canlı kurulum/kaldırma testi | `NOT RUN` | PHASE 12 güvenlik kuralı gereği otomatik çalıştırılmadı (PHASE 13 manuel kontrol listesine alındı). |
| **Dalga 5** | `KalkanAI_Portable_v1.0.1.zip` canlı EXE çalıştırma testi | `NOT RUN` | `config.py:10-16` incelemesinde `%LOCALAPPDATA%\KalkanAI` profil izolasyonu bulunmadığı kanıtlandığından canlı DB koruması gereği çalıştırılmadı (**W5-01**). |
| **Dalga 6** | Performans, bellek (`tracemalloc`), 500 SQLite sorgusu, PySide6 uzun koşu, Streamlit `AppTest` | `VERIFIED` | 200 analiz `mem_delta 0.133 MB`; PySide6 `42` sayfa/`10` tema/`10` iş `threads 1→1`; Streamlit `AppTest` `0` hata. |
| **Dalga 7** | Tam regresyon, derleme, 221 & 240 değerlendirme, 13 SHA-256 son doğrulaması | `VERIFIED` | **`188/188` test PASS** (`34.849s`), **`124/124` py_compile PASS**, **`221/221` PASS**, **`13/13` SHA-256 MATCH**. |
| **Canlı Harici** | Gerçek LM Studio, canlı NVD/CISA API, gerçek IMAP hesabı, canlı Windows Defender/Firewall | `NOT RUN` | PHASE 12 ağ/gizlilik sınırları gereği mock/izole doğrulandı; canlı doğrulama PHASE 13'tedir. |

---

## 2. Tespit Edilen Tüm Bulgular (`P0 / P1 / P2 / P3`) ve Yama Özeti

| ID | Öncelik | Dosya / Satır | Özet | İşlem | Doğrulama |
|---|---|---|---|---|---|
| **W2-01** | **P1** | `kalkan_ai/intelligence/nvd_client.py:277-286`<br>`kalkan_ai/intelligence/cisa_kev_client.py:137-139` | HTTP 3xx yönlendirmeleri `allow_redirects=False` ile engellenmiyordu (SSRF allowlist aşımı ve `apiKey` başlığı sızıntısı riski). | Dar yama uygulandı (`allow_redirects=False` + 3xx reddi). | Önce FAIL → Sonra **PASS** (`VERIFIED`) |
| **W2-02** | **P1** | `kalkan_ai/ui/desktop/widgets/risk_card.py:51,69,74,100`<br>`kalkan_ai/ui/desktop/pages/assistant_page.py:110,118` | 6 dinamik `QLabel` Qt `AutoText` ile HTML/RichText ayrıştırabiliyordu. | Dar yama uygulandı (`Qt.TextFormat.PlainText`). | Önce FAIL → Sonra **PASS** (`VERIFIED`) |
| **W2-03** | **P1** | `kalkan_ai/ui/web/streamlit_app.py:12,68` | Streamlit oturum günlüğü ve CSV/JSON dışa aktarımı ham `subject[:140]` kaydediyordu. | Dar yama uygulandı (`redact_sensitive_preview`). | Önce FAIL → Sonra **PASS** (`VERIFIED`) |
| **W2-04** | **P1** | `kalkan_ai/core/sanitization.py:16,47-59` | `redact_sensitive_preview()` açık OTP, parola, Bearer token ve API anahtarını maskelemiyordu. | Dar yama uygulandı (`[OTP-MASKED]`, `[SECRET-MASKED]`). | Önce FAIL → Sonra **PASS** (`VERIFIED`) |
| **W3-01** | **P1** | `kalkan_ai/ai/response_validator.py:118-138` | `clean_json()` sınırsız boyut ve her `{` karakterinde kopyalı `raw_decode` ile O(N²) CPU DoS (`1.937s`) / `RecursionError` riski taşıyordu. | Dar yama uygulandı (`MAX_LLM_JSON_CHARS=100_000`, `MAX_JSON_BRACE_PROBES=64`, sıfır-kopya `raw_decode`, `RecursionError`). | Önce FAIL (`1.937s`) → Sonra **PASS** (`<0.01s`, `VERIFIED`) |
| **W2-05** | **P2** | `kalkan_ai/email/message_ingestion.py:182-186` | `extract_message()` `.eml`/`.txt` adlı dizinlerde `is_file()` kontrolü yapmıyor (`OSError` fırlatabilir). | Kod değiştirilmeden raporlandı. | `VERIFIED` (statik) |
| **W2-06** | **P2** | `kalkan_ai/ui/web/streamlit_app.py:110-115,152-154` | Streamlit `st.write()` ham HTML'yi engeller ancak Markdown link sözdizimini tıklanabilir gösterebilir. | Kod değiştirilmeden raporlandı. | `VERIFIED` (statik) |
| **W5-01** | **P2** | `kalkan_ai/core/config.py:10-16` | Portable EXE, `%LOCALAPPDATA%\KalkanAI` profilinden izole değil; canlı DB ve Windows Credential Manager'ı paylaşır. | Kod değiştirilmeden raporlandı; Portable EXE çalıştırılmadı. | `VERIFIED` (statik) |
| **W2-07** | **P3** | `kalkan_ai/database/repositories/cve_repo.py:118` | Parametreli `LIKE ?` aramasında `%`/`_` joker karakter kaçışı yok (SQLi değil). | Kod değiştirilmeden raporlandı. | `VERIFIED` (statik) |
| **W2-08** | **P3** | `kalkan_ai/ai/local_llm.py:107` | Yerel localhost LLM isteğinde `allow_redirects=False` açıkça belirtilmemiş. | Kod değiştirilmeden raporlandı. | `VERIFIED` (statik) |
| **W5-02** | **P3** | `Kalkan AI.spec:35` | İmzalanmamış Windows ikilileri (`codesign_identity=None`) SmartScreen uyarısı gösterebilir. | Kod değiştirilmeden raporlandı. | `VERIFIED` (statik) |

---

## 3. Değiştirilen ve Oluşturulan Dosyalar

**Dar P1 Güvenlik/Dayanıklılık Yaması Yapılan Kaynak Dosyaları (7 dosya):**
1. `kalkan_ai/intelligence/nvd_client.py` (W2-01)
2. `kalkan_ai/intelligence/cisa_kev_client.py` (W2-01)
3. `kalkan_ai/ui/desktop/widgets/risk_card.py` (W2-02)
4. `kalkan_ai/ui/desktop/pages/assistant_page.py` (W2-02)
5. `kalkan_ai/ui/web/streamlit_app.py` (W2-03)
6. `kalkan_ai/core/sanitization.py` (W2-04)
7. `kalkan_ai/ai/response_validator.py` (W3-01)

**Oluşturulan Test ve Koşucu Dosyaları (4 dosya — yeni paket/sürüm oluşturulmadı):**
1. `tests/phase12_independent/run_phase12_eval.py` (salt okunur 240 senaryo koşucusu)
2. `tests/security/test_phase12_security_audit.py` (10 test)
3. `tests/security/test_phase12_llm_resilience.py` (5 test)
4. `tests/integration/test_phase12_resilience.py` (7 test)

**Oluşturulan Proje Kökü Raporları (4 dosya):**
1. `PHASE12_PROGRESS_REPORT.md`
2. `PHASE12_EVAL_INTEGRITY_REPORT.md`
3. `PHASE12_SECURITY_AUDIT_REPORT.md`
4. `PHASE12_FINAL_REPORT.md`

---

## 4. Değerlendirme Karşılaştırması (Dalga 1 vs Dalga 7)

### 4.1 Mevcut 221 Senaryoluk Regresyon Baseline (`evaluate_prescan.py`)
- **Dalga 0:** `221 / 221` (`core 53/53`, `holdout 28/28`, `pro_100 100/100`, `independent_realistic 40/40`; `BENIGN_FP=0/103`, `HIGH_CRITICAL_FN=0`)
- **Dalga 7:** `221 / 221` (birebir aynı — **0 regresyon**, **0 HIGH/CRITICAL FN artışı**, **0 FP artışı**).

### 4.2 Hazır 240 Senaryoluk Bağımsız Kör Veri Seti (`tests/phase12_independent/`)
*(Kör veri setine ezber/agresif kural eklenmediği için Dalga 1 ve Dalga 7 birebir tutarlıdır.)*

| Dil (`classification`, n=218) | Dalga 1 İkili P / R / F1 / FPR | Dalga 7 İkili P / R / F1 / FPR | 3-Sınıf Doğruluk |
|---|---|---|---|
| **Türkçe (`tr`, n=108)** | `1.0000 / 0.6125 / 0.7597 / 0.0000` | `1.0000 / 0.6125 / 0.7597 / 0.0000` | `0.4630` (50/108) |
| **İngilizce (`en`, n=80)** | `1.0000 / 0.3387 / 0.5060 / 0.0000` | `1.0000 / 0.3387 / 0.5060 / 0.0000` | `0.3000` (24/80) |
| **Karışık (`mixed`, n=30)** | `1.0000 / 0.1818 / 0.3077 / 0.0000` | `1.0000 / 0.1818 / 0.3077 / 0.0000` | `0.3333` (10/30) |

- `hard_benign (40)`: **40/40 (`0.00%` FPR)**
- `robustness_only (14)`: **0/14 çökme** (`max 0.636 ms` Dalga 7)
- `ambiguous_review (8)`: **8/8 `GUVENLI`** (0 çökme)

---

## 5. Performans, Bellek ve Uzun Süreli Kararlılık Özeti (Dalga 6 — `VERIFIED`)

| Ölçüm | Gerçek Sonuç | Değerlendirme |
|---|---|---|
| 200 tekrarlı tam analiz (`AnalysisService` + IOC + SQLite UnitOfWork) | `9414.07 ms` (ort `47.058 ms`, p95 `101.841 ms`), `mem_delta +0.133 MB` | Bellek sızıntısı yok |
| 20 × 106 KB büyük metin taraması (`PhishingEngine`) | Ort `21.26 ms`, maks `23.425 ms` | ReDoS / donma yok |
| 500 tekrarlı SQLite okuma sorgusu | Ort `2.029 ms`, p95 `3.715 ms`, `PRAGMA integrity_check = ok` | Düşük gecikme, sağlam DB |
| PySide6 `KalkanWindow` (42 sayfa, 10 tema, 10 LLM dalgalanması, 10/10 `AsyncRunner` işi) | Açılış `300.67 ms`, `ui_mem_delta +0.366 MB`, `active_workers_after_close = 0`, `threads 1 → 1` | Temiz kapanış, 0 sızan thread |
| Streamlit `AppTest` tekrarlı çalıştırma | `run1 3772.45 ms`, `run2 69.47 ms`, `0` istisna | İkincil arayüz kararlı |

---

## 6. Korumalı Dosyalar ve Canlı Veritabanı SHA-256 Bütünlük Tablosu (Dalga 0 vs Dalga 7)

| Dosya | Dalga 0 SHA-256 | Dalga 7 SHA-256 | Sonuç |
|---|---|---|---|
| `%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3` | `021D91C5...904BED5` | `021D91C5...904BED5` | **MATCH (DOKUNULMADI)** |
| `release\KalkanAI_Setup_v1.0.0.exe` | `B26A3A2C...545AD20` | `B26A3A2C...545AD20` | **MATCH** |
| `release\KalkanAI_Portable_v1.0.0.zip` | `A743B11B...73B09C9` | `A743B11B...73B09C9` | **MATCH** |
| `release\SHA256SUMS.txt` | `279D4B19...68C995` | `279D4B19...68C995` | **MATCH** |
| `release\KalkanAI_Setup_v1.0.1.exe` | `0A9B2229...B22A113` | `0A9B2229...B22A113` | **MATCH** |
| `release\KalkanAI_Portable_v1.0.1.zip` | `054D6D98...55DA3FD` | `054D6D98...55DA3FD` | **MATCH** |
| `release\SHA256SUMS_v1.0.1.txt` | `B6FAA37B...CEE0BE0` | `B6FAA37B...CEE0BE0` | **MATCH** |
| `dist\Kalkan AI\Kalkan AI.exe` (PHASE 9) | `98B0407F...8818571A` | `98B0407F...8818571A` | **MATCH** |
| `evaluate_prescan.py` | `A831E106...764BD2` | `A831E106...764BD2` | **MATCH** |
| `tests\phase12_independent\cases_unlabeled.jsonl` | `E33D4A48...0DC5CCD` | `E33D4A48...0DC5CCD` | **MATCH** |
| `tests\phase12_independent\expected_labels.jsonl` | `C7704A1B...8EEAF3` | `C7704A1B...8EEAF3` | **MATCH** |
| `tests\phase12_independent\manifest.json` | `508A1937...609DD59` | `508A1937...609DD59` | **MATCH** |
| `tests\phase12_independent\README.md` | `3C359B34...609DD59` | `3C359B34...609DD59` | **MATCH** |

*(Toplam: **13 / 13 TAM EŞLEŞME**; tam hash dizgeleri `PHASE12_PROGRESS_REPORT.md` içinde kayıtlıdır.)*

---

## 7. PHASE 13 — Kontrollü Gerçek Ortam Manuel Doğrulama Kontrol Listesi

PHASE 12'de güvenlik sınırları gereği `NOT RUN` bırakılan canlı ortam adımları PHASE 13'te kontrollü biçimde kullanıcı tarafından doğrulanmalıdır:

1. **Canlı LM Studio (`qwen/qwen3.5-9b`) Doğrulaması:**
   - [ ] LM Studio Local Server (`127.0.0.1:1234`) açıkken üst bar yeşil bağlantı göstergesinin doğru modeli göstermesi.
   - [ ] Sentetik zararsız + orta riskli + kritik mesajlarda `final_score = det_score` kilidinin canlı modelle teyidi.
   - [ ] LM Studio durdurulduğunda SOC Asistanının çevrimdışı deterministik özete düşmesi ve çökmemesi.
2. **Canlı NVD API 2.0 & CISA KEV Doğrulaması:**
   - [ ] `CVE-2024-3094` tam eşleşme sorgusu (`Tam eşleşme bulundu` + CVSS sürümü + KEV uyarısı).
   - [ ] İnternet bağlantısı kesildiğinde aynı CVE'nin yerel SQLite önbelleğinden açık önbellek uyarısıyla gelmesi.
   - [ ] `REJECTED` / `DISPUTED` CVE kaydında deterministik durum uyarısının görüntülenmesi.
3. **Canlı Windows Sistem Envanteri (Salt Okunur):**
   - [ ] Standart kullanıcı yetkisiyle (yönetici olmadan) Sistem Envanteri taramasının tamamlanması; Windows Defender, Güvenlik Duvarı, HotFix ve kurulu yazılım Türkçe karakterlerinin düzgün görünmesi.
4. **Canlı Salt Okunur Test IMAP Hesabı (Sentetik Test Hesabı ile):**
   - [ ] `Test Bağlantısı` ve `Tara` işlemlerinde e-postaların okunmamış/okunmuş durumunun değişmediğinin (`readonly=True` + `BODY.PEEK[]`) teyidi.
   - [ ] Uygulama şifresinin `imap_profile.json` içine yazılmadığının, yalnızca Windows Credential Manager (`KalkanAI-IMAP`) içinde saklandığının kontrolü.
5. **Windows Kurulum / Kaldırma (Ayrı Test Kullanıcı Profili veya Sanal Makinede):**
   - [ ] `KalkanAI_Setup_v1.0.1.exe` standart kullanıcı kurulumu, Başlat Menüsü + Masaüstü kısayolları, pencere simgesi ve DPI/Aero Snap kontrolü.
   - [ ] Kaldırma sonrası `%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3` dosyasının silinmeden korunduğunun doğrulanması.
   - [ ] *(Not: PHASE 12 P1 yamaları kaynak kodda uygulanmıştır; yeni kurulum paketi PHASE 12 kapsamı dışında olduğu için yeni EXE yalnızca onaylı sonraki sürüm aşamasında derlenecektir.)*

---

## 8. PHASE 14 — IOC–Incident–CVE İlişki Katmanı Mimari Tasarım Önerisi (Yalnızca Tasarım)

*(PHASE 12 kuralı gereği hiçbir kod veya şema değişikliği yapılmamıştır; yalnızca mevcut `m001_initial_v2.py` 10-tablolu SQLite şemasına dayalı tasarım önerisidir.)*

### 8.1 Mevcut Şemadaki Doğal Bağlantı Noktaları
Mevcut şema (`kalkan_ai/database/migrations/m001_initial_v2.py`) şu omurgayı halihazırda barındırır:
- `analyses (id, content_sha256, risk_score, risk_level, findings_json)`
- `incidents (id, analysis_id → analyses.id, status, risk_level, related_ids_json)`
- `indicators (id, ioc_type, value_norm, seen_count, max_risk_level)`
- `indicator_observations (indicator_id → indicators.id, analysis_id → analyses.id, incident_id → incidents.id)`
- `cve_records (cve_id, cvss_score, kev_listed, affected_cpes_json)`
- `system_inventory (snapshot_id, software_name, version, publisher)`

### 8.2 Önerilen Hafif İlişki Katmanı (`m003_entity_links.py` — PHASE 14 Adayı)
Mevcut tabloları bozmadan **tek bir bağlamsal ilişki tablosu** eklenebilir:
```sql
CREATE TABLE IF NOT EXISTS incident_cve_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cve_records(cve_id) ON DELETE CASCADE,
    link_source TEXT NOT NULL,      -- 'text_mention' | 'inventory_match' | 'analyst_manual'
    confidence TEXT NOT NULL,       -- 'explicit_mention' | 'exact_version_range' | 'unverified_version'
    created_at TEXT NOT NULL,
    UNIQUE(incident_id, cve_id, link_source)
);
```
### 8.3 Değişmez Analitik İlkeler (PHASE 14 İçin)
1. **Bağlamsal Zenginleştirme ≠ Kesin Kanıt:** Mevcut `CorrelationEngine` (`standalone_proof = False`) ve `InventoryMatcher` ilkeleri aynen korunur; bir IOC–Incident–CVE bağlantısı tek başına risk skorunu yükseltemez (`final_score = det_score` kilidi korunur).
2. **İki Yönlü Görünürlük:**
   - Olay Detayı ekranında: Olaydaki IOC'ler (`indicator_observations`) + ilişkili olaylar (`related_ids`) + metinde veya yerel envanterde eşleşen CVE'ler (`incident_cve_links`).
   - CVE Detayı ekranında: Yerel `system_inventory` CPE eşleşmesi + ilgili CVE'den bahseden geçmiş `incidents` kayıtları.
   - SOC Asistanı: Salt okunur `get_incident_graph(incident_id)` aracı ile halüsinasyonsuz doğrulanmış çapraz referans özeti.
3. **Ek PHASE 14 Öncelikleri (PHASE 12 Bulgularından Beslenen):**
   - **W5-01 çözümü:** `KALKAN_DATA_DIR` ortam değişkeni ve `.portable` işaret dosyasıyla gerçek Portable profil izolasyonu.
   - **Dalga 1B bulgusu:** İsteğe bağlı, ayrı test edilen çok dilli (EN/TR) sosyal mühendislik & URL obfuscation kural kalibrasyonu (0% FPR hedefi korunarak).
   - **W2-05 & W2-06:** `extract_message()` için `is_file()` kontrolü ve Streamlit çıktılarında `defang_text()` uygulaması.
