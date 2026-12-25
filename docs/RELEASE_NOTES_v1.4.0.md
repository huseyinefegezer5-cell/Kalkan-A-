# Kalkan AI v1.4.0 — Sürüm Notları

**Yayın Tarihi:** 26 Aralık 2026  
**Güvenlik İlkesi:** %100 Yerel · Çevrimdışı-Öncelikli · Salt Okunur (`Tespit != Engelleme`)

---

## Öne Çıkan Yenilikler (PAKET 4A – 4D)

### 1. PAKET 4A — PowerShell Deobfuscation & Opsiyonel Sysmon Desteği
- **Salt Okunur PowerShell Deobfuscator (`kalkan_ai/endpoint/powershell_deobfuscator.py`):**
  - Sıfır dış bağımlılık, sıfır `subprocess`/`eval`/`exec`, `64 KB` girdi ve `2` katman çözme sınırı ile ReDoS-güvenli analiz.
  - `-EncodedCommand`/`-enc`/`-ec`/`-e` (UTF-16LE & UTF-8), `[Convert]::FromBase64String`, backtick gizlemesi (``I`E`X``) ve tırnaklı string birleştirme (`'i'+'ex'`) tespiti/çözümü.
  - 10 şüpheli gösterge etiketi (`IEX`, `DownloadString`, `DownloadFile`, `WebClient`, `Invoke-WebRequest`, `Net.Sockets`, `ExecutionPolicy Bypass`, `-WindowStyle Hidden`, `Add-MpPreference`, `AMSI`).
- **Opsiyonel Sysmon Kanalı:** `Microsoft-Windows-Sysmon/Operational` (Event ID `1, 3, 22`) kuruluysa son 24 saat salt okunur taranır; kurulu değilse sessizce atlanır.
- Çözülen PowerShell önizlemeleri **Son 24 Saat Olay Günlüğü** ekranında `sanitize_ui_text()` ile defang korumalı gösterilir.

### 2. PAKET 4B — Kullanıcı Tanımlı Kural Motoru (Sigma / YARA-Lite)
- **Sigma/YARA-Lite Motoru (`kalkan_ai/rules/custom_rule_engine.py`):**
  - 9 yerleşik düşük yanlış pozitifli SOC kuralı (`event_log`, `process`, `file`, `email`), `any_of` / `all_of`, düz metin + `regex:...` ve `not_patterns` desteği.
  - ReDoS iç içe tekrarlı regex reddi, `256` karakter pattern ve `64 KB` girdi tavanı.
  - Tüm 4 hedefin (`event_log`, `process`, `file`, `email`) canlı analiz akışlarına salt okunur ve yalnızca yukarı yönlü risk artışı ile entegrasyonu.
  - **Ayarlar → Aktif Nöbetçi** altında canlı aç/kapa + JSON içe/dışa aktarım yönetimi; Demo Modunda bellek içi tam izolasyon.

### 3. PAKET 4C — Ollama Backend, Akıllı JSON Kurtarma, Canlı Akış & Model Kıyaslama
- **Ollama Backend (`http://127.0.0.1:11434/v1`):** Mevcut LM Studio (`127.0.0.1:1234/v1`) desteğini koruyarak `/v1/chat/completions`, `/v1/models` + `/api/tags` keşfi, Ayarlar'dan canlı backend geçişi ve dinamik `TopStatusBar`/`Sidebar` durumu.
- **Katı Loopback Gizlilik Koruması:** Hem LM Studio hem Ollama için yalnızca `127.0.0.1`, `localhost`, `::1` kabul edilir.
- **Akıllı JSON Kurtarma:** `<think>...</think>`, markdown kod blokları ve çevre serbest metin içinden dengeli `{...}` JSON ayıklama (Pydantic şema doğrulaması ve risk tabanı hiç gevşetilmez).
- **Canlı Akış (SSE Streaming):** SOC Asistanı `stream_chat()` + `on_token` ile yanıtı kademeli ve `sanitize_ui_text()` korumalı gösterir; desteklemeyen backend'de sessizce tek-parça akışa geri döner.
- **Bağımsız Kıyaslama Betiği (`scripts/benchmark_local_models.py`):** 5 kategoride 16 gerçekçi SOC senaryosu, `soc_logs.sqlite3` erişimi olmadan Markdown + JSON rapor üretimi.

### 4. PAKET 4D — Çapraz Modül Olay Zaman Çizelgesi (Cross-Module Timeline)
- **Salt Okunur Korelasyon Servisi (`kalkan_ai/services/timeline_correlator.py`):** Olaylar, IOC gözlemleri, e-posta/oltalama analizleri, endpoint envanteri ve olay günlüğü kayıtlarını ortak göstergeler üzerinden kronolojik ve tekilleştirilmiş (en fazla `200` olay) şekilde birleştirir.
- **Uyarı Merkezi Entegrasyonu:** Tab 5 içinde tam yükseklikli `İlişki Grafiği | Zaman Çizelgesi` geçişi (`1280x720` ekranda sıfır kırpılma), `sanitize_ui_text()` defanging ve tam `TR ↔ EN` canlı dil koruması.

---

## Dağıtım Paketleri ve SHA-256 Doğrulama

Tüm dağıtım paketlerinin doğrulama özetleri `release/SHA256SUMS_v1.4.0.txt` dosyasında yer alır:
- `release/KalkanAI_Setup_v1.4.0.exe` (Windows Kurulum Sihirbazı — yönetici yetkisi gerektirmez)
- `release/KalkanAI_Portable_v1.4.0.zip` (Kurulumsuz taşınabilir sürüm)
- Doğrulama komutu (PowerShell):
  ```powershell
  Get-FileHash .\KalkanAI_Setup_v1.4.0.exe -Algorithm SHA256
  Get-FileHash .\KalkanAI_Portable_v1.4.0.zip -Algorithm SHA256
  ```
