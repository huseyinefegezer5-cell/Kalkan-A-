# Kalkan AI v2.0.0 — Sürüm Notları (Release Notes)

**Sürüm:** `v2.0.0`  
**Platform:** Windows 10 / 11 (x64) · Tam TR/EN Çift Dilli Masaüstü SOC Platformu (`Tespit != Engelleme`)

---

## 1. v2.0.0 Ana Sürüm Özeti (`v1.7.0` → `v2.0.0`)

### Güncel Tehdit Avcılığı & BOD 26-04 (v1.7.0)
- **ClickFix, Unicode & `.vscode/tasks.json` Kalkanı:** NFKC, matematiksel Unicode, Kiril/Yunan homoglyph, BiDi ve karışık eğik çizgi (`http:\/`) normalizasyonu; `Win+X`/`Win+R`, `msieXeC.exe`, sahte CAPTCHA, EtherHiding RPC ve salt okunur `.vscode/tasks.json` tarayıcısı.
- **BOD 26-04 3 Günlük KEV & 5 Adımlı Adli Triyaj:** 3 günlük acil KEV penceresi, kritik CWE (`CWE-78/89/306/798`) önceliklendirme ve analist onaylı 5 adımlı yıkıcı olmayan adli triyaj playbook'u.
- **OWASP ASI01/ASI06 Prompt-RAG & GGUF Kilidi:** `<untrusted_data>` zarfı, `SafeTextView` dış URL kilidi, LLM öncesi PII/API anahtarı maskeleme rozeti, `llama-server` `--mmproj` / `0.0.0.0` / `b"GGUF"` fail-closed kilidi.

### Korelasyon, Açık AI Portu / Kalıcılık Avı & Yerel AI Optimizasyonu (v1.8.0)
- **Kanıt Güvenli Çok Sinyalli Korelasyon & Clamping Kalibrasyon:** `CVE_TEXT_MENTION` ile doğrulanmış kanıt ayrımı, `127.0.0.0/8`/`::1`/`localhost` dışlama, O(N²) bütçe sınırı ve hard-clamped (`-10`/`-15`) yanlış alarm kalibrasyonu.
- **Salt Okunur Açık AI Portu, Infostealer & Kalıcılık Avcısı:** `0.0.0.0`/`[::]` üzerinde dinleyen Ollama/LM Studio/`llama-server` tespiti, tarayıcı/cüzdan/Telegram/Discord infostealer belirtileri ve zamanlanmış görev / `Run-RunOnce` kalıcılık taraması.
- **Yerel Model Orkestrasyonu:** 8 GB / RTX 4070 bağlam bütçesi profilleri, TTFT/gecikme telemetrisi ve uzun log/çoklu IOC kademeli özetleme.

### Sürekli Güvenlik Kapısı, Birleşik Kanıt Paketi & Genel UX (v1.9.0 RC)
- **Aktif `S1–S10` Güvenlik Kapıları & SBOM:** `hypothesis` sürekli fuzzing, aktif `bandit` (`S7`), `pip-audit` + çevrimdışı CycloneDX 1.5 SBOM (`docs/SBOM.cdx.json`, `S8`), `ruff --select S` (`S9`), `221/221` prescan (`FPR=0.0000`) ve `765/765` TR/EN i18n paritesi.
- **Birleşik Çevrimdışı Kanıt Paketi (`v2.0`):** STIX 2.1 + korelasyon zaman çizelgesi + BOD 26-04 5 adımlı triyaj + tek şema `unified_evidence_bundle.json` + `MANIFEST_SHA256.json` ve Uyarı Merkezi içinden çevrimdışı doğrulama.
- **Ferah UX & Sıfır Kırpılma:** 7 ana sayfa + Ayarlar (`840×640`, çerçevesiz kaydırma) + Onboarding (`620×400`) + "Nasıl Kullanılır / How to Use" final cilası.

### Güvenli Dağıtım & Veri Koruyucu Yükseltme (v2.0.0)
- **İmzalı/Doğrulanabilir Sürüm Manifesti:** Sabit zamanlı HMAC-SHA256 imza doğrulaması, SemVer sürüm düşürme (anti-downgrade) kilidi, Ayarlar > Demo & Veri Yönetimi üzerinden çevrimdışı doğrulama (`scripts/release_manifest.py`).
- **Atomik Güncelleme & Veri Koruyucu Yükseltme:** `.kalkan_tmp` + `os.replace()` atomik geçişi, yarıda kesilmede SHA-256 doğrulamalı otomatik geri dönüş ve SQLite (`analyses`, `incidents`, `incident_notes`, `ioc_watchlist`, `settings`) + `custom_rules.json` ön yedekli veri koruma garantisi.

---

## 2. Dağıtım Dosyaları (`2.0C` Aşamasında Üretilecek)
- `release/KalkanAI_Setup_v2.0.0.exe`
- `release/KalkanAI_Portable_v2.0.0.zip`
- `release/SHA256SUMS_v2.0.0.txt`
- `docs/SBOM.cdx.json`
