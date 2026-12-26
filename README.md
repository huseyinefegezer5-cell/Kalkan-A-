# Kalkan AI v2.0.0 | Yerel SOC Asistanı

**Gizlilik öncelikli, yerel çalışan (privacy-first, local-first) Windows Siber Güvenlik Operasyon (SOC) uygulaması.** Mesaj ve SOC soru-cevap yapay zekâ analizleri yalnızca cihazınızdaki yerel **LM Studio** sunucusuna (`http://127.0.0.1:1234/v1`) gönderilir; hiçbir bulut LLM servisine otomatik geçiş yapılmaz. Tehdit istihbaratı aramaları yalnızca resmî **NVD API 2.0** ve **CISA KEV** kaynaklarına bağlanır ve yerel SQLite önbelleği sayesinde çevrimdışı sorgulamayı destekler.

**Türkçe** · [English](#english)

---

## Temel Özellikler

- **7 Modüllü Modern Windows Masaüstü Arayüzü (`desktop_app.py` → `kalkan_ai/ui/desktop/`):**
  - Windows 11 yerel DWM başlık çubuğu uyumlu, Açık (buzlu mavi/lavanta) ve Koyu (Midnight Glass) tema destekli PySide6 arayüzü ve sistem tepsisi entegrasyonu.
  - **Sıfır Tıklama (Zero-Click) Güvenliği:** Tüm sonuç ve detay görünümleri `SafeTextView` ile kilitlidir (`setOpenLinks(False)`, `setOpenExternalLinks(False)`); tek tıkla **Bağlantıları Etkisizleştir** (`hxxp://` / `[.]`) aracı bulunur.
- **Çok Katmanlı Deterministik Analiz & Risk Tabanı (`kalkan_ai/engines/`):**
  - Çevrimdışı URL normalizasyonu, defang (`hxxps://`, `[.]`, `(.)`, `[:]`), 21 korumalı marka için lookalike/homoglyph/alt alan adı tespiti, IPv4/IPv6 + gizlenmiş IP (hex/octal/decimal) doğrulaması, bağlantısız sosyal mühendislik tespiti ve `<UNTRUSTED_INPUT>` prompt injection izolasyonu.
  - **Merkezi 5 Seviyeli Risk Motoru (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`):** Tek doğruluk kaynağı ile `risk_level`, `legacy_status` ve olay açma kriterleri tutarlıdır; yerel LLM hiçbir koşulda deterministik risk tabanını düşüremez ve sıfır kanıtla (örn. tek başına SHA-256) `CRITICAL` üretemez.
  - **IOC Çıkarımı ve Bağlamsal Korelasyon (`ioc_engine.py`):** URL, alan adı, IP ve SHA-256 göstergelerini normalize edip yerel SQLite'ta ilişkilendirir.
- **Olay Yönetimi, Atomik Unit of Work ve Uyarı Merkezi (`kalkan_ai/incidents/`, `kalkan_ai/services/`):**
  - Yalnızca `MEDIUM`, `HIGH` ve `CRITICAL` analizler olay (`incidents`) oluşturur; tekrarlayan mesajlar tekilleştirilir. Analiz + olay + IOC + tarama kayıtları tek atomik SQLite işleminde yürütülür.
  - Beyaz liste yönetimi; `SPF/DKIM/DMARC` hatası, `Reply-To` uyuşmazlığı, çoklu `From:` veya tehlikeli ek sinyallerinde beyaz liste muafiyetini otomatik engeller.
- **Çoklu Klasör Salt Okunur IMAP & Windows Kasası (`kalkan_ai/email/`):**
  - `readonly=True` ve `BODY.PEEK[]<0.2097152>` ile salt okunur çoklu klasör taraması; ek dosyalar diske yazılmadan bellek içi SHA-256 ve uzantı denetiminden geçer. Parola yalnızca **Windows Kimlik Bilgisi Yöneticisi (`keyring`)** üzerinde saklanır.
- **Çevrimdışı Dayanıklı CVE İstihbaratı (`kalkan_ai/intelligence/`):**
  - NVD API 2.0 + CISA KEV senkronizasyonu, yerel SQLite önbellek (TTL takipli), CVSS sürüm/skor ayrımı, KEV non-proof uyarısı ve internet kesildiğinde yerel önbellekten sorgulama.
- **Yerel SOC AI Asistanı (`kalkan_ai/ai/soc_assistant.py`):**
  - Yalnızca yerel SQLite kayıtlarınız üzerinde salt okunur parametreli araçlarla Türkçe soru-cevap, halüsinasyon süzgeci ve LM Studio çevrimdışı/hatalı olduğunda deterministik yerel özet geri dönüşü.
- **Salt Okunur Windows Sistem Envanteri ve Güvenlik Durumu (`kalkan_ai/endpoint/`):**
  - Yönetici yetkisi gerektirmeyen, hiçbir sistem ayarını değiştirmeyen 11 alanlı Windows donanım/yazılım/Defender/Firewall/Update denetimi ve çevrimdışı CPE–CVE eşleştirmesi.
- **İkincil Web Arayüzü (`app.py` → `kalkan_ai/ui/web/streamlit_app.py`):**
  - Streamlit tabanlı tarayıcı arayüzü ve CSV Formula Injection korumalı dışa aktarma.

---

## Kurulum ve Çalıştırma

Python **3.10+** (Windows 10/11 64-bit) önerilir.

### 1. Windows Kurulum Paketi (`KalkanAI_Setup_v2.0.0.exe` — Son Kullanıcılar İçin Önerilen)

`release\KalkanAI_Setup_v2.0.0.exe` dosyasına çift tıklayarak Türkçe kurulum sihirbazını izleyin:

- **Yönetici yetkisi gerektirmez:** Varsayılan olarak `%LOCALAPPDATA%\Programs\Kalkan AI` altına kurulur (isteğe bağlı olarak tüm kullanıcılar için de kurulabilir).
- **Kısayollar:** Masaüstü ve Başlat menüsüne Kalkan AI kalkan simgesiyle kısayol eklenir; çift tıklayarak uygulamayı doğrudan açabilirsiniz.
- **Veri koruma garantisi:** Uygulama güncellendiğinde veya kaldırıldığında yerel SOC veritabanınız (`%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3`), Watchlist kayıtlarınız, özel Sigma-Lite kurallarınız (`custom_rules.json`), analist notlarınız, yedekleriniz, IMAP profil ayarlarınız ve Windows Kimlik Bilgisi Yöneticisi kayıtlarınız **silinmez**; başarısız yükseltmelerde atomik geri dönüş koruması devreye girer.

### 2. Portable (Kurulumsuz) Sürüm (`KalkanAI_Portable_v2.0.0.zip`)

`release\KalkanAI_Portable_v2.0.0.zip` arşivini dilediğiniz klasöre çıkarın ve içindeki `Kalkan AI\Kalkan AI.exe` dosyasına çift tıklayın. Kurulum gerektirmez ve aynı yerel veri klasörünü (`%LOCALAPPDATA%\KalkanAI\`) güvenle kullanır.

### 3. Geliştirici / Kaynak Koddan Hızlı Başlatma

Proje klasöründeki **`run_kalkan.bat`** dosyasına çift tıklayın (yönetici yetkisi gerekmez):

```powershell
.\run_kalkan.bat
```

Ortam ve bağımlılıkları uygulamayı açmadan doğrulamak için:

```powershell
.\run_kalkan.bat --check-only
```

### 4. Manuel Python ile Çalıştırma

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python desktop_app.py
```

### 5. Streamlit Web Arayüzü

```powershell
streamlit run app.py
```

### 6. Tekrarlanabilir Windows EXE ve Kurulum Paketi Derlemesi

```powershell
# Yalnızca PyInstaller EXE derlemesi (OneDrive güvenli %TEMP% çalışma diziniyle)
.\build_exe.bat

# Temiz EXE + Inno Setup Kurulum Paketi + Portable ZIP + SHA256SUMS.txt
.\build_installer.bat --rebuild-exe
```

Üretilen dağıtım çıktıları `release\` klasörüne yazılır:
- `release\KalkanAI_Setup_v2.0.0.exe`
- `release\KalkanAI_Portable_v2.0.0.zip`
- `release\SHA256SUMS_v2.0.0.txt`
- `docs\SBOM.cdx.json` (CycloneDX 1.5 çevrimdışı yazılım bileşen listesi)

### v2.0.0 Öne Çıkan Yenilikler
- **Güncel Tehdit Avcılığı & BOD 26-04:** ClickFix (`Win+X`/`Win+R`), NFKC/Kiril/BiDi normalizasyonu, sahte CAPTCHA, EtherHiding, `.vscode/tasks.json` statik tarayıcı, BOD 26-04 3 günlük KEV önceliklendirici ve 5 adımlı yıkıcı olmayan adli triyaj playbook'u.
- **LLM Öz-Güvenliği & Yerel AI Optimizasyonu:** OWASP ASI01/ASI06 Prompt/RAG Injection kalkanı, `SafeTextView` dış istek kilidi, LLM öncesi PII/API anahtarı maskeleme rozeti, `llama-server` `--mmproj`/GGUF fail-closed kilidi, 8 GB / RTX 4070 VRAM bağlam bütçesi, TTFT ölçümü ve kademeli özetleme.
- **Korelasyon & Sistem Avcılığı:** Kanıt güvenli çok sinyalli korelasyon (`127.0.0.1`/`localhost` dışlama, O(N²) sınırı), clamping korumalı yanlış alarm kalibrasyonu, salt okunur açık AI portu (`0.0.0.0` Ollama/LM Studio/`llama-server`), infostealer ve zamanlanmış görev / `Run-RunOnce` kalıcılık avcısı.
- **Birleşik Kanıt Paketi & Güvenli Dağıtım:** STIX 2.1 + zaman çizelgesi + BOD 26-04 triyaj + tek şema `unified_evidence_bundle.json` + `MANIFEST_SHA256.json` çevrimdışı doğrulama, aktif `S1–S10` güvenlik kapıları (`bandit`, `pip-audit`, `ruff --select S`, `hypothesis` fuzzing), imzalı sürüm manifesti ve atomik geri dönüşlü veri koruyucu yükseltme.

### 7. Yerel LM Studio ve Model Bağımlılığı (İsteğe Bağlı ama Önerilen)

**LM Studio** ve yerel dil modeli ağırlıkları (~6 GB) ayrı lisans ve dosya boyutu nedeniyle `KalkanAI_Setup_v2.0.0.exe` içine dahil değildir. Yapay zekâ destekli derin açıklama ve SOC Asistanı için LM Studio'da **`qwen/qwen3.5-9b`** (veya uyumlu yerel Türkçe/çok dilli bir model) indirip Local Server'ı **`http://127.0.0.1:1234/v1`** adresinde başlatın. LM Studio kurulu veya açık değilken de deterministik ön tarama, URL/IOC çıkarımı, e-posta tarama, çevrimdışı CVE önbelleği, olay yönetimi, salt okunur sistem envanteri ve çevrimdışı SOC Asistanı özeti kesintisiz çalışmaya devam eder.

---

## Doğrulama ve Test Komutları

Tüm otomatik testler izole geçici SQLite veritabanı kullanır; canlı kullanıcı veritabanına (`%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3`) dokunmaz:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
python -m unittest discover -s tests -v
python evaluate_prescan.py
```

- **Kullanıcı verileri ve yedekler:** `%LOCALAPPDATA%\KalkanAI\` (`soc_logs.sqlite3`, otomatik şema geçiş yedekleri `soc_logs.sqlite3.pre_v2_*.bak`, `imap_profile.json`).

---

## Güvenlik ve Dağıtım Sınırlamaları

- **Salt Gözlemsel / Müdahalesiz Tasarım:** Kalkan AI otomatik engelleme, e-posta silme, dosya karantinası, süreç sonlandırma, servis durdurma veya otomatik yama yükleme yapmaz.
- **Kod İmzalama (Code Signing) ve Windows SmartScreen:** `KalkanAI_Setup_v2.0.0.exe` ve `Kalkan AI.exe` geliştirici Authenticode sertifikası (EV/OV) ile imzalanmadığından başka bilgisayarlara taşındığında Windows Defender SmartScreen uyarısı gösterebilir. Paket bütünlüğünü doğrulamak için `release\SHA256SUMS_v2.0.0.txt` dosyasını PowerShell ile veya **Ayarlar > Demo & Veri Yönetimi > Sürüm Manifestini Doğrula** üzerinden karşılaştırabilirsiniz:
  ```powershell
  Get-FileHash .\release\KalkanAI_Setup_v2.0.0.exe -Algorithm SHA256
  Get-FileHash .\release\KalkanAI_Portable_v2.0.0.zip -Algorithm SHA256
  ```
- **NVD / CISA Erişimi:** Canlı CVE senkronizasyonu internet erişimi gerektirir; NVD API hız sınırları (rate limit) için isteğe bağlı `NVD_API_KEY` ortam değişkeni tanımlanabilir.
- **CPE ve KEV Yorumu:** CISA KEV kaydı ve CPE sürüm eşleştirmesi önceliklendirme içindir; tek başına cihazda kesin zafiyet bulunduğunun kanıtı değildir.

---

## English

**Kalkan AI** is a privacy-first, local-first Windows Security Operations (SOC) desktop and web assistant. All LLM message analysis and grounded SOC Q&A stay strictly on your local **LM Studio** server (`http://127.0.0.1:1234/v1`), while optional threat intelligence lookups connect only to official **NVD API 2.0** and **CISA KEV** endpoints with offline SQLite caching.

### Quick Start (Windows)

```powershell
# Desktop app (no admin required)
.\run_kalkan.bat

# Build standalone Windows distribution (dist\Kalkan AI\Kalkan AI.exe)
.\build_exe.bat

# Build Windows Installer (KalkanAI_Setup_v2.0.0.exe), Portable ZIP, and SHA256SUMS_v2.0.0.txt
.\build_installer.bat --rebuild-exe

# Web UI
streamlit run app.py

# Run full isolated test suite, S1-S10 continuous security gate & deterministic prescan evaluation
$env:QT_QPA_PLATFORM = "offscreen"
py -W error::RuntimeWarning -m unittest discover -s tests -p "test_*.py"
py scripts/security_gate.py --write-log
py evaluate_prescan.py
```
