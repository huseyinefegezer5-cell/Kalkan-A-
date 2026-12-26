# KALKAN AI v1.6.0 — PAKET 5E: 8 Vektörlü Öz-Güvenlik & Kırmızı Takım Denetim Raporu

**Tarih:** 2026-12-26  
**Kapsam:** `v1.5.0` (`6f1dca5`) + `PAKET 5A` (Donanım Profili & `llama-server`), `PAKET 5B` (Kural Stüdyosu & STIX/CSV IOC İçe Aktarım), `PAKET 5C` (Canlı IOC Watchlist & Zamanlanmış İstihbarat), `PAKET 5D` (SOC Metrikleri & Onboarding Sihirbazı)

---

## 1. 8 Vektörlü Denetim Özeti ve Uygulanan Yamalar

| ID | Vektör | Modül | Tespit Edilen Risk | Uygulanan Sertleştirme | Durum |
|---|---|---|---|---|---|
| **RT-01** | 1. Komut / Süreç Yürütme | `kalkan_ai/ai/llama_server_manager.py` | `build_server_command()` `-` ile başlayan argüman enjeksiyonu yollarını ve `\r`/`\n` kontrol karakterlerini reddetmiyordu; `stdout/stderr=PIPE` okunmadığında OS tampon kilidi (deadlock) riski vardı. | `-` ile başlayan yollar ve `\x00/\r/\n` reddedildi; çocuk süreç `stdout/stderr=subprocess.DEVNULL` ve `shell=False` ile izole edildi. | **KAPATILDI** |
| **RT-02** | 2. Ağ & SSRF / Egress | `llama_server_manager.py`, `scheduled_intel_sync.py` | Allowlist kontrolleri standart dışı HTTPS portlarını (`:8443`) ve URL içi CRLF (`\r\n`) karakterlerini açıkça reddetmiyordu; `fetch_verified_json()` yanıt boyutu üst sınırı ve `finally: resp.close()` yoktu. | Yalnızca `port in (None, 443)` izni ve CRLF/tab reddi eklendi; `fetch_verified_json()` içine `MAX_INTEL_RESPONSE_BYTES` (25 MiB) ve `try/finally` kapatma eklendi. | **KAPATILDI** |
| **RT-03** | 3. Tedarik Zinciri & İndirme Bütünlüğü | `llama_server_manager.py` | İndirme akışı `.part` + SHA-256 + `os.replace()` kullanıyordu; üretim öncesi katalogdaki 14B SHA-256 sabitinin gerçek yayın manifestiyle eşleştirilmesi not edildi. | `validate_manifest_entry()` + `download_verified_file()` atomik doğrulama ve `.part` temizliği doğrulandı; katalog hash sabitleme notu eklendi. | **DOĞRULANDI** |
| **RT-04** | 4. Ayrıştırma, ReDoS & Dosya Sınırları | `custom_rule_engine.py`, `ioc_importer.py` | Tek seviyeli `_NESTED_QUANTIFIER_RE` çok katmanlı ReDoS desenlerini (`((a+))+`, `((?:[a-z]+)+)*`) atlayabiliyordu; CSV/STIX metadata (`description`, `verdict`, `tags`) alanlarında formül öneki (`=`, `+`, `-`, `@`) ve BiDi temizliği eksikti. | Parantez derinliği izleyen `_has_nested_quantifiers()` dedektörü ve `_sanitize_metadata_text()` formül/BiDi temizleyicisi eklendi. | **KAPATILDI** |
| **RT-05** | 5. Veritabanı & Katman İzolasyonu | `watchlist_repo.py`, `kalkan_ai/services/` | `WatchlistRepository` salt okunur metotları (`get`, `list_entries`, `find_active_by_values`) tablo yoksa okuma bağlantısında `_ensure_table()` DDL çalıştırabiliyordu. | Salt okunur metotlar `_table_exists()` kontrolü ile DDL çalıştırmadan `None`/`[]` dönecek şekilde ayrıldı; `services/` içinde 0 DDL/ağ/OS import doğrulandı. | **KAPATILDI** |
| **RT-06** | 6. Kimlik Bilgisi & Yerel Depolama | `llama_server_manager.py` | `last_command` oturum `--api-key` değerini açık tutuyordu ve `stop()` hata logunda redaksiyon yoktu. | `redacted_last_command` (`***REDACTED***`) eklendi ve `stop()` loguna `redact_credentials(..., secret_key)` bağlandı. | **KAPATILDI** |
| **RT-07** | 7. UI / XSS / i18n Güvenliği | `main_window.py`, `locales/` | Açık durumdaki `OnboardingWizardDialog`, tema veya dil değişiminde canlı güncellenmiyordu. | `_on_theme_changed()` ve `_on_language_changed()` içine `_onboarding_dialog` yönlendirmesi eklendi; `tr.json` == `en.json` (%100 eşitlik) doğrulandı. | **KAPATILDI** |
| **RT-08** | 8. Hata Yönetimi, DoS & Bildirim Taşkını | `watchlist_service.py`, `main_window.py` | `match_iocs()` sınırsız aday yinelemesi ve eşzamanlı çağrılarda kilitsiz cooldown sözlüğü riski taşıyordu; zamanlanmış senkron hatası sessiz yutuluyordu. | `MAX_WATCHLIST_CANDIDATES = 500` sınırı, `threading.Lock` korumalı cooldown ve redaksiyonlu uyarı logu eklendi. | **KAPATILDI** |

---

## 2. Sürüm Hizalama Notu (`v1.5.0` → `v1.6.0`)
`tests/unit/test_v1_5_0_release.py` mevcut `1.5.0` sürüm sabitini doğruladığı için bu çalışma ağacında `APP_VERSION` `1.5.0` olarak korunmuştur. Resmi `v1.6.0` dağıtım etiketi kesilirken aşağıdaki 4 dosya + yeni `test_v1_6_0_release.py` birlikte güncellenmelidir:
1. `kalkan_ai/__init__.py` (`__version__ = "1.6.0"`)
2. `kalkan_ai/ui/desktop/main_window.py` (`APP_VERSION = "1.6.0"`)
3. `build_installer.bat`, `installer/KalkanAI.iss`, `installer/version_info.txt` (`1.6.0`)
4. `docs/RELEASE_NOTES_v1.6.0.md` + `DEFAULT_MODEL_CATALOG` gerçek üretim SHA-256 özetleri.

---

## 3. Doğrulama Kapıları ve Dağıtım Özeti
- **Kapı 1 (`py_compile`):** **PASS** — 224 `.py` dosyası (`exit code 0`).
- **Kapı 2 (Tam `tests/` paketi, `-W error::RuntimeWarning`, `QT_QPA_PLATFORM=offscreen`):** **474/474 PASS** (`75.354s`, 0 FAIL, 0 ERROR, 0 RuntimeWarning).
- **Kapı 3 (`evaluate_prescan.py`):** **PASS** (`acc=1.0`, `fpr=0.0`).
- **Kapı 4 (`tr.json` == `en.json`):** **PASS** — 689/689 anahtar (0 eksik, 0 boş, 0 `{placeholder}` uyumsuzluğu).
- **Kapı 5 (`build_installer.bat --rebuild-exe --no-pause` & `test_v1_5_0_release.py`):** **PASS** (`2/2 OK`, `exit code 0`):
  - `KalkanAI_Setup_v1.5.0.exe`: `2BC2931A68310E4363284E2ED2DA8CE3C189A6195CFDC86B8D027CF29C9B4C02`
  - `KalkanAI_Portable_v1.5.0.zip`: `B890D8D3EFCD56707AA1038CFF575E3F499BCCAFECB0DA976EADD29798AD2B0B`
