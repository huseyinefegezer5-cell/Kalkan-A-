# KALKAN AI — PHASE 11 / v1.0.1 NİHAİ RAPOR

**Tarih:** 2026-12-24 (+03:00)  
**Proje Klasörü:** `<PROJECT_ROOT>`  
**Hedef Sürüm:** `v1.0.1`  
**Git Durumu:** Sistemde `git` kurulu değildir (`GIT_FOUND=False`) ve `.git` deposu bulunmamaktadır (`DOT_GIT_EXISTS=False`); tüm takip dosya bazlı olarak `PHASE11_PROGRESS_REPORT.md` üzerinden yürütülmüştür.

---

## 1. Tamamlanan Dalgalar

| Dalga | Kapsam | Durum | Doğrulama Sonucu |
|---|---|---|---|
| **WAVE 0** | Test altyapısı teşhisi (`-1073741515`) & baseline | `COMPLETED_VERIFIED` | `155/155` test, `119/119` compile, `221/221` eval |
| **WAVE 1 (P0-C)** | `LLMConnectionError` / `LLMSchemaError`, validator & `LocalLMStudioClient` | `COMPLETED_VERIFIED` | `31/31` test (`0.827s`) |
| **WAVE 2 (P0-D/E)** | `final_score = det_score`, narrative downgrade koruması, SOC Asistanı & prompt injection | `COMPLETED_VERIFIED` | `33/33` test (`1.030s`), `221/221` eval |
| **WAVE 3 (P0-A/B)** | NVD `cveId` tam eşleşmesi, SQLite `=` eşitliği, `REJECTED`/`DISPUTED`, cache/API hata ayrımı | `COMPLETED_VERIFIED` | `25/25` test (`1.261s`) |
| **WAVE 4 (P1-C/D)** | Ortak SQL uyarı sayaçları, yerel tarihli olay ID, `v1.0.1` sürüm metni, pencere başlığı | `COMPLETED_VERIFIED` | `40/40` test (`21.136s`) |
| **WAVE 5 (P1-E)** | CVE tablo seçimi, basit CPE, deterministik başlıklı Türkçe özet, tam eşleşme rozeti, `NVD'den Yenile` | `COMPLETED_VERIFIED` | `28/28` test (`14.928s`) |
| **WAVE 6 (P1-A/B/F)** | Mesaj Analizi sabit başlık/tek scroll, Uyarı Merkezi splitter & butonlar, SOC Asistanı UI, QSS | `COMPLETED_VERIFIED` | `28/28` test (`13.967s`) |
| **WAVE 7** | Yeni PHASE 11 regresyon paketi, tam regresyon, 221 eval, Streamlit, izolasyon denetimi & v1.0.1 paketleme | `COMPLETED_VERIFIED` | `166/166` test, `120/120` compile, `221/221` eval, `BUILD_V101_EXIT=0` |

### Dalga 0 `-1073741515` (`0xC0000135`) Kök Neden Teşhisi
- Standart terminal sandbox içinde tek satırlık `Write-Output "SANDBOX_PING"` (sıfır Python/PySide6) hiçbir çıktı üretmeden `-1073741515` ile sonlandı; yerel kabukta aynı komut `exit 0` verdi.
- Gerçek Python yorumlayıcısı `<PYTHON_3_15_EXE>` (`Python 3.15.0`) ve `PySide6 6.12.1` (`QT_QPA_PLATFORM=offscreen`) hatasız doğrulandı.

---

## 2. Değiştirilen ve Eklenen Dosyalar

### Çekirdek, Motorlar, AI ve İstihbarat (`kalkan_ai/`)
- `kalkan_ai/core/exceptions.py`, `kalkan_ai/core/__init__.py` — `LLMConnectionError`, `LLMSchemaError`, geriye dönük uyumlu `LocalLLMOfflineError(LLMConnectionError)`.
- `kalkan_ai/ai/response_validator.py` — `clean_json()` ve `validate_chat_content()` artık `LLMSchemaError` fırlatır.
- `kalkan_ai/ai/local_llm.py` — Bağlantı/timeout/HTTP hatalarında 0 tekrar (`LLMConnectionError`), yalnızca şema hatasında en fazla 1 format onarım denemesi (`LLMSchemaError`); harici LLM fallback yok.
- `kalkan_ai/engines/prompt_injection.py` — `UNTRUSTED_SCAN_DATA` kaçışı + ek Türkçe/İngilizce injection/verdict override kalıpları.
- `kalkan_ai/ai/prompt_manager.py` — Serileştirilmiş `scan` için `<UNTRUSTED_SCAN_DATA>` kaçışı + CVE `issue`→`güvenlik açığı/zafiyet` kuralı.
- `kalkan_ai/engines/risk_scoring.py` — **`final_score = det_score`** kilidi (LLM puanı yükseltemez/düşüremez), `build_deterministic_action()`, `detect_narrative_downgrade()`, HIGH/CRITICAL çelişkili anlatı ve aksiyon koruması.
- `kalkan_ai/services/analysis_service.py` — `llm_elevation_blocked` ve `narrative_downgrade_blocked` bulgu alanlarının kaydı.
- `kalkan_ai/ai/soc_assistant.py` — `LLMConnectionError` vs `LLMSchemaError` ayrımı (`llm_offline=False` şema hatasında), kullanıcı sorusunun doğrulanmış DB havuzundan çıkarılması, geçerli dayanak kalmazsa `unverified_references` deterministik fallback, HIGH/CRITICAL `narrative_guard`, `SocReadOnlyToolbox.get_soc_overview()` gerçek SQL sayaçları.
- `kalkan_ai/intelligence/nvd_client.py` — `normalize_exact_cve_id()` (`^CVE-\d{4}-\d{4,}$`), NVD API 2.0 `cveId` parametresi, `detect_cve_record_status()` (`REJECTED` / `DISPUTED` / `ACTIVE`).
- `kalkan_ai/database/repositories/cve_repo.py` — Geçerli CVE ID için SQLite `UPPER(cve_id) = ?` tam eşitliği (`CVE-2024-3094` artık `CVE-2024-30949`/`30946` ile çakışmaz).
- `kalkan_ai/intelligence/cve_analyzer.py` — `REJECTED` için LLM'siz deterministik bilgi, `DISPUTED` başlık uyarısı, `live_not_found` / `offline_cache` / `api_error_empty` / `cache` ayrımı, `expected_cve_id` doğrulaması, `"issue"`→`"güvenlik açığı"` temizliği.
- `kalkan_ai/database/repositories/incident_repo.py` — `get_status_counts()` tek SQL sorgusu + yeni `INC-YYYYMMDD-...` kimliğinde yerel tarih (`created_at`/`updated_at` UTC, eski ID'ler değişmedi).
- `kalkan_ai/database/repositories/analysis_repo.py`, `kalkan_ai/services/reporting_service.py` — Ortak SQL `count_total()` ve `count_by_risk_levels()` sayaçları.

### Masaüstü Arayüz (`kalkan_ai/ui/desktop/`)
- `kalkan_ai/ui/desktop/helpers.py` — `elide_text()` ve basit `format_cpe_label()` (ham CPE fallback'li).
- `kalkan_ai/ui/desktop/widgets/data_table.py` — `QStyle.StateFlag.State_Selected` tüm sütunlarda tutarlı vurgu + `REJECTED`/`DISPUTED` rozetleri.
- `kalkan_ai/ui/desktop/widgets/risk_card.py` — `auto_expand=True` tek scroll desteği + `format_cve_html_themed()` (`REJECTED`/`DISPUTED` bandı, önbellek tarihi/yaş uyarısı, deterministik başlıklı tek Türkçe Risk Özeti kartı, elide URL).
- `kalkan_ai/ui/desktop/pages/phishing_page.py` — Sabit üst başlık (`QScrollArea` dışında), `RiskResultCard(auto_expand=True)`, `"X yeni · Y inceleniyor · Z beyaz liste"` alt metni.
- `kalkan_ai/ui/desktop/pages/alerts_page.py` — Dikey `QSplitter` (~%55/%45), seçim ve duruma göre aksiyon butonları aktif/pasif, `_render_table()` sinyal koruması.
- `kalkan_ai/ui/desktop/pages/cve_page.py` — `Tam eşleşme bulundu/bulunamadı` rozeti, `NVD'den Yenile` ikincil butonu, tam eşleşme yokken yanlış otomatik seçim ve özet engeli, basit CPE + tooltip.
- `kalkan_ai/ui/desktop/pages/assistant_page.py` — Bağlantı hatası vs JSON/şema hatası vs doğrulanamayan referans vs anlatı koruma ayrımı.
- `kalkan_ai/ui/desktop/pages/endpoint_page.py` — Uzun IPv6/adaptör kısaltması + tooltip.
- `kalkan_ai/ui/desktop/widgets/sidebar.py`, `topbar.py` — Tutarlı açık olay sayacı + kırılım tooltip + statik `Yerel SOC · v1.0.1` metni.
- `kalkan_ai/ui/desktop/main_window.py` — `APP_VERSION = "1.0.1"`, yinelenen pencere başlığı eki (`setApplicationDisplayName`) kaldırıldı (`Kalkan AI | Yerel SOC`), tek SQL sayaç kaynağı, `search_cves`/`summarize_selected_cve`/`ask_soc_assistant` güncellemeleri, `seen_uids` arka plan worker'a taşındı.
- `kalkan_ai/ui/desktop/theme/stylesheet.py` — `QTableWidget::item:selected` ve ikincil buton `:disabled` tutarlılığı.

### Testler ve Paketleme Dosyaları
- `tests/regression/test_phase11_v1_0_1.py` *(YENİ)* — 11 kapsamlı PHASE 11 regresyon testi.
- `tests/unit/test_phase2_engines_and_llm.py` — Karar 1.1 gereği `test_risk_scoring_engine_locks_final_score_to_deterministic_score` güncellendi.
- `tests/regression/test_post_phase8_qa_fixes.py` — Karar 1.1 (`final_score = det_score`) ve Karar 1.5 (şema hatasında `llm_offline=False`) ile hizalandı.
- `tests/regression/test_phase10_packaging.py` — `APP_VERSION` (`1.0.1`) ile dinamik metaveri kontrolü.
- `installer/version_info.txt`, `installer/KalkanAI.iss`, `installer/INFO_BEFORE_TR.txt`, `build_installer.bat` — v1.0.1 sürüm hizalaması ve ayrı `release\SHA256SUMS_v1.0.1.txt` üretimi.

---

## 3. Gerçek Test, Derleme ve 221 Değerlendirme Sonuçları

| Kontrol | Sonuç | Kanıt |
|---|---|---|
| **PHASE 11 Regresyon Testleri** | **11 / 11 PASS** | `unittest tests.regression.test_phase11_v1_0_1 -v` (`2.148s`, `PHASE11_TEST_EXIT=0`) |
| **Tüm Test Paketi** | **166 / 166 PASS** | `unittest discover -s tests -q` (`29.788s`, `ALL_TESTS_EXIT=0`) |
| **Python Derleme (`py_compile`)** | **120 / 120 PASS** | `PY_COMPILE_OK=120/120` (`FULL_COMPILE_EXIT=0`) |
| **Streamlit Web UI (`app.py`)** | **PASS** | `AppTest` → `STREAMLIT_SMOKE_OK=True` (`STREAMLIT_EXIT=0`) |

### 221 Senaryo Değerlendirme ve Baseline Karşılaştırması (Bölüm 6)
**Test seti dağılımı:** Toplam **221** senaryo (`core: 53`, `holdout: 28`, `pro_100: 100`, `independent_realistic: 40`) — sınıf dağılımı: `GUVENLI=103`, `SUPHELI=19`, `TEHLIKELI=99`.

| Sınıf | Destek | Baseline (P / R / F1 / FPR) | v1.0.1 (P / R / F1 / FPR) | Fark |
|---|---|---|---|---|
| `GUVENLI` | 103 | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `0.0000` |
| `SUPHELI` | 19 | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `0.0000` |
| `TEHLIKELI` | 99 | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `1.0000 / 1.0000 / 1.0000 / 0.0000` | `0.0000` |

- **Güvenli Mesaj Yanlış Pozitif (Benign FP):** Baseline `0/103 (%0,00)` → v1.0.1 **`0/103 (%0,00)`** (eşik ≤ 2 örnek / ≤ %1,5 — geçti).
- **HIGH/CRITICAL Yanlış Negatif (FN):** Baseline `0` → v1.0.1 **`0`** (artış yok — geçti).
- **RED Koşulları (1–5):** **Hiçbiri tetiklenmedi (0/5)**.

---

## 4. Deterministik Motorun Kaçırabileceği Bağlamsal Riskler ve Bilinen Sınırlamalar (Karar 1.1)

- **`final_score = det_score` tasarımı sonucu bilinen kapsam sınırı:** Bağlantı, şüpheli alan adı, tehlikeli ek, kimlik/ödeme tuzağı, BEC/IBAN değişikliği veya prompt-injection sinyali barındırmayan; tamamen doğal ve sohbet diliyle yazılmış ileri düzey sosyal mühendislik (ör. *"Bu faturayı bugün ödeyebilir misin?"* gibi kısa bağlamsal mesajlar) deterministik motor tarafından `0 / SAFE` puanlanır ve LLM bu skoru yükseltemez. LLM yalnızca açıklayıcı bağlam notu (`teknik_analiz`) üretebilir.
- **Windows SmartScreen / Kod İmzalama:** `KalkanAI_Setup_v1.0.1.exe` ve `Kalkan AI.exe` Authenticode sertifikasıyla imzalanmamıştır; doğrulama için `release\SHA256SUMS_v1.0.1.txt` sunulmuştur.
- **LM Studio Bağımlılığı:** LM Studio ve `qwen/qwen3.5-9b` kurulum paketine gömülmez; çevrimdışı deterministik analiz her zaman çalışır.

---

## 5. Portable EXE İzolasyon Denetimi (Bölüm 8)

Kod incelemesi bulguları:
1. **SQLite DB yolu (`kalkan_ai/core/config.py`):** `default_data_dir()` `os.getenv("LOCALAPPDATA")` kullanır (`QStandardPaths` kullanmaz).
2. **Tema ayarları (`kalkan_ai/ui/desktop/theme/theme_manager.py`):** `settings_repo` bağlı olduğu için SQLite `settings` tablosunu kullanır (`QSettings` kayıt defterine yazmaz).
3. **IMAP profili (`main_window.py` & `email_connector.py`):** Yalnızca `data_dir/imap_profile.json` varsa okunur; boş dizinde `keyring` çağrılmaz.
4. **LM Studio adresi (`config.py`):** `LM_STUDIO_BASE_URL` ortam değişkeniyle yönlendirilebilir.
5. **İzolasyon kararı:** `Kalkan AI.exe` ikili dosyasında çekirdek düzeyinde zorunlu `--data-dir` CLI izolasyon bayrağı bulunmadığından ve Windows'ta Qt/PySide6 çalışma zamanının Shell/Win32 profil API'lerine erişme olasılığı tam olarak elenemediğinden, Bölüm 8 gereği Portable EXE çalıştırılmamıştır. Yalnızca statik ZIP çıkarma, dosya/DLL/varlık bütünlüğü (`877` dosya, `0` eksik, `FileVersion=1.0.1.0`) ve SHA-256 doğrulaması gerçekleştirilmiştir.

**Bölüm 8 zorunlu durum bildirimi:**  
`Portable canlı GUI açılış testi: Tam %LOCALAPPDATA% izolasyonu kanıtlanamadığı için ÇALIŞTIRILMADI — kullanıcı doğrulamasına bırakıldı.`

---

## 6. Canlı Veritabanı ve Eski Paketlerin Korunma Durumu

- **Canlı Kullanıcı Veritabanı (`%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3`):**
  - Başlangıç: `462.848` bayt, `12/24/2026 02:11:08`, SHA-256 `021D91C5CF993313178850151ECF5BCCD4A45F71754C6317DD4050F71904BED5`
  - Bitiş: `462.848` bayt, `12/24/2026 02:11:08`, SHA-256 `021D91C5CF993313178850151ECF5BCCD4A45F71754C6317DD4050F71904BED5` (**birebir korundu**).
- **Korunan Eski Dağıtım Dosyaları:**
  - `release\KalkanAI_Setup_v1.0.0.exe` (`54.493.871` bayt, SHA-256 `B26A3A2CA67153609FBE923C3DF538A2580510DE168803781BFEDC13C545AD20`) — **korundu**
  - `release\KalkanAI_Portable_v1.0.0.zip` (`73.413.109` bayt, SHA-256 `A743B11B201254377AE91131632AAE4A2D463EE22F1B1CCF3B9F7C91D73B09C9`) — **korundu**
  - `release\SHA256SUMS.txt` (`213` bayt, SHA-256 `279D4B19CC81F770A179788E08781784BAF0F5FF32D9B5FB40B5CEDF4768C995`) — **korundu**
  - `dist\Kalkan AI\` (PHASE 9 — `877` dosya) — **korundu**

---

## 7. Teslim Edilen v1.0.1 Paketleri ve SHA-256 Değerleri

| Dosya | Yol | Boyut | SHA-256 |
|---|---|---|---|
| **Setup Installer** | `release\KalkanAI_Setup_v1.0.1.exe` | `54.531.147` bayt (`52,00 MB`) | `0A9B22298D83F3E265BE2228CC2CD13B2DF8B23E3B9E49289A133B405B22A113` |
| **Portable ZIP** | `release\KalkanAI_Portable_v1.0.1.zip` | `73.435.904` bayt (`70,03 MB`) | `054D6D98A2FCB913AF90770D36403FC3934317476EF4C1C7317BC3FEB55DA3FD` |
| **Checksum Dosyası** | `release\SHA256SUMS_v1.0.1.txt` | — | Her iki SHA-256 değeri yeniden doğrulandı (`MATCH=True`) |

- **Kurulum durumu:** `KalkanAI_Setup_v1.0.1.exe` güvenlik kuralı gereği **otomatik çalıştırılmamıştır**; mevcut `v1.0.0` kurulumunuza dokunulmamıştır. Gerçek kurulum ve manuel GUI doğrulaması size bırakılmıştır.

---

## 8. Tamamlanmamış veya Kullanıcı Doğrulamasına Bırakılan İşler
- `KalkanAI_Setup_v1.0.1.exe` canlı kurulum/yükseltme testi (kural gereği otomatik çalıştırılmadı — kullanıcı doğrulamasına bırakıldı).
- `Portable canlı GUI açılış testi: Tam %LOCALAPPDATA% izolasyonu kanıtlanamadığı için ÇALIŞTIRILMADI — kullanıcı doğrulamasına bırakıldı.`
- Gerçek canlı LM Studio sunucusuyla manuel uçtan uca görsel doğrulama (isteğe bağlı kullanıcı kontrolü).
