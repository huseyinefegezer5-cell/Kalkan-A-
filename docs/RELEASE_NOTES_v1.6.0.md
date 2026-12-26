# Kalkan AI v1.6.0 — Sürüm Notları

**Yayın Tarihi:** 2026-12-26  
**Temel Sürüm:** `v1.5.0` üzerine 5 kapsamlı paket (**PAKET 5A – 5E**)

## Öne Çıkan Yenilikler
- **PAKET 5A — Donanım Profili & Yönetilen `llama-server`:**
  - Salt okunur RAM/GPU/VRAM algılama (`Hafif / Orta / Güçlü`) ve model önerisi (`HardwareProfileService`).
  - LM Studio ve Ollama yanında 3. yerel motor olarak yönetilen `llama-server` desteği: %100 opt-in çevrimdışı varsayılan, `shell=False`, `127.0.0.1` loopback, oturum başına rastgele `--api-key`, HTTPS allowlist + 3xx SSRF engeli + `.part` SHA-256 atomik indirme ve Windows Job Object / `closeEvent` zombi önleme.
- **PAKET 5B — Özel Kural Stüdyosu (Sigma-Lite) & STIX 2.1 / CSV IOC İçe Aktarım:**
  - `RuleStudioService` ile bildirim tabanlı kural oluşturma, düzenleme, silme ve zaman bütçeli canlı dry-run testleri (sıfır `eval`/`exec`/`yaml.load`, çok katmanlı ReDoS koruması).
  - `IocImporter` ile STIX 2.1 JSON ve CSV IOC normalizasyonu (IPv4/IPv6, domain, URL, MD5/SHA-1/SHA-256), boyut/derinlik/satır limitleri, karantina raporlaması ve CSV formül/BiDi temizliği.
- **PAKET 5C — Canlı IOC Watchlist & Zamanlanmış İstihbarat Senkronu:**
  - `m010_ioc_watchlist` SQLite şeması, `WatchlistRepository` ve eşzamanlı cooldown + `MAX_WATCHLIST_CANDIDATES` korumalı `WatchlistService`.
  - Opt-in (`enabled=False`) zamanlanmış NVD / CISA KEV senkronizasyonu (`ScheduledIntelSyncService`): HTTPS allowlist, port 443 + `allow_redirects=False`, 25 MiB yanıt limiti ve hata anında yerel önbellek koruma.
- **PAKET 5D — SOC Metrik Panosu & 3 Adımlık Onboarding Sihirbazı:**
  - Salt okunur `SocMetricsService` ve `SocMetricsSummaryCard` (açık/incelenen vaka dağılımı, MTTR, en sık MITRE teknikleri, Watchlist eşleşmeleri, RAG/CVE özeti, temiz boş durum ve Demo Modu izolasyonu).
  - Ayarlar > Nasıl Kullanılır & Hakkında menüsünden yeniden açılabilir, ağa çıkmayan 3 adımlık `OnboardingWizardDialog` (`SettingsDialog` ile tam senkron).
- **PAKET 5E — 8 Vektörlü Öz-Güvenlik & Kırmızı Takım Sertleştirmesi:**
  - Argüman enjeksiyonu, standart dışı port/CRLF, çok katmanlı ReDoS, CSV formül metadata enjeksiyonu, salt okunur DB yolu, `--api-key` redaksiyonu ve eşzamanlı cooldown kilidi doğrulandı ([V1_6_0_RED_TEAM_AUDIT.md](V1_6_0_RED_TEAM_AUDIT.md)).

## Dağıtım Dosyaları
- `KalkanAI_Setup_v1.6.0.exe`
- `KalkanAI_Portable_v1.6.0.zip`
- `SHA256SUMS_v1.6.0.txt`
