# KALKAN AI — Sürekli Güvenlik Kapısı Bulguları (SECURITY FINDINGS LOG)

**Son Çalıştırma (UTC):** `2026-12-26T18:29:46Z`  
**Genel Durum:** **PASS**  
**Özet:** `10` PASS/WARN · `0` FAIL · `0` SKIPPED

---

## 1. S1–S10 Güvenlik Kapısı Matrisi

| Kapı | Kontrol | Durum | Özet | Süre (ms) |
|---|---|---|---|---|
| **S1** | py_compile & shell=True Gate | `PASS` | 261/261 Python files compiled cleanly (0 shell=True) | 960.4 |
| **S2** | services/ AST & Network/SSRF Gate | `PASS` | 15 service/incident modules verified (0 forbidden imports, 0 DDL, 0 unsafe SSRF/0.0.0.0) | 360.8 |
| **S3** | except: pass Anti-Pattern Scan | `PASS` | 0 bare `except:` across 161 files (18 advisory `except Exception: pass` tracked) | 346.0 |
| **S4** | i18n Parity (tr.json == en.json) | `PASS` | 765/765 keys verified (0 missing, 0 empty, 0 placeholder mismatch) | 1.3 |
| **S5** | Prescan 221/221 & SQLi AST Gate | `PASS` | 221/221 correct (accuracy=1.0000, FPR=0.0000, 0 unsafe SQL) | 1183.7 |
| **S6** | Targeted Security Regression Tests | `PASS` | Ran 176 tests in 21.236s \| OK | 23658.6 |
| **S7** | Bandit SAST (Active) | `PASS` | bandit SAST completed on kalkan_ai/ (0 Medium/High issues) | 2498.5 |
| **S8** | pip-audit & CycloneDX SBOM (Active) | `PASS` | pip-audit 0 actionable CVEs (1 VEX not_affected) · SBOM CycloneDX 1.5 valid (89 components) | 1267.3 |
| **S9** | Ruff Security (--select S, Active) | `PASS` | ruff --select S completed on kalkan_ai/ & scripts/ (0 security issues) | 72.9 |
| **S10** | Shield/GGUF Locks & Findings Log | `PASS` | OWASP/GGUF locks active · written to SECURITY_FINDINGS_LOG.md | 0.0 |

---

## 2. Detaylı Bulgular ve İzleme Kayıtları

### S3 — except: pass Anti-Pattern Scan (`PASS`)
- `kalkan_ai\single_instance.py:136: broad `except Exception: pass``
- `kalkan_ai\single_instance.py:168: broad `except Exception: pass``
- `kalkan_ai\ai\llama_server_manager.py:1008: broad `except Exception: pass``
- `kalkan_ai\ai\llama_server_manager.py:315: broad `except Exception: pass``
- `kalkan_ai\ai\llama_server_manager.py:720: broad `except Exception: pass``
- `kalkan_ai\ai\llama_server_manager.py:291: broad `except Exception: pass``
- `kalkan_ai\ai\llama_server_manager.py:988: broad `except Exception: pass``
- `kalkan_ai\ai\local_llm.py:378: broad `except Exception: pass``
- `kalkan_ai\ai\local_llm.py:340: broad `except Exception: pass``
- `kalkan_ai\database\connection.py:211: broad `except Exception: pass``
- `kalkan_ai\email\email_connector.py:50: broad `except Exception: pass``
- `kalkan_ai\intelligence\external_reputation.py:555: broad `except Exception: pass``
- `kalkan_ai\intelligence\scheduled_intel_sync.py:106: broad `except Exception: pass``
- `kalkan_ai\intelligence\url_unshortener.py:463: broad `except Exception: pass``
- `kalkan_ai\intelligence\url_unshortener.py:368: broad `except Exception: pass``

---

## 3. Paket 7A, 7B & 7C Kapatılan / Sertleştirilen Vektörler

| ID | Alan | Kapatılan / Sertleştirilen Vektör | Durum |
|---|---|---|---|
| **P7A-01** | ClickFix / Unicode | NFKC + matematiksel Unicode + Kiril/Yunan homoglyph + karışık eğik çizgi (`http:\/`) + boşluk dolgulu `msiexec` ön işleyici | **KAPATILDI** |
| **P7A-02** | Sosyal Mühendislik / RPC | `Win+X`/`Win+R`, `msieXeC.exe`, sahte CAPTCHA ve EtherHiding (`eth_call` + akıllı kontrat RPC) için `prescan` ve Sigma-Lite kuralları | **KAPATILDI** |
| **P7A-03** | `.vscode/tasks.json` | Salt okunur, boyut/JSON-derinlik/symlink/path-traversal korumalı `folderOpen`, gizli kabuk ve indir-çalıştır tarayıcısı + CSV formül/BiDi temizliği | **KAPATILDI** |
| **P7A-04** | Sürekli Güvenlik Kapısı | `scripts/security_gate.py` S1–S10 çekirdeği ve `docs/SECURITY_FINDINGS_LOG.md` şablonu | **AKTİF** |
| **P7B-01** | BOD 26-04 KEV Penceresi | `dueDate - dateAdded <= 3` gün acil pencere sınıflandırıcısı, adli triyaj (`forensic triage`/`evidence`/`compromise`) & kritik CWE (`CWE-78/89/306/798`) çıkarımı; bozuk/ters/eksik/gelecek tarihte güvenli `unknown`/`False` düşümü | **KAPATILDI** |
| **P7B-02** | 5 Adımlı Adli Triyaj | Yıkıcı olmayan, analist onaylı 5 adımlı BOD 26-04 playbook'u; SQLite kalıcılığı, Demo Modu DB izolasyonu ve TR/EN `retranslate_ui()` desteği | **KAPATILDI** |
| **P7C-01** | OWASP ASI01/ASI06 Zarf & Enjeksiyon | `<untrusted_data source="...">` zarfı, ASCII + tam genişlik Unicode (`＜system＞`) etiket kaçışı, NFKC/Kiril/BiDi atlatma tespiti ve dolaylı RAG enjeksiyon kalkanı | **KAPATILDI** |
| **P7C-02** | Render = Dış İstek Koruması | `SafeTextView.loadResource()` motor düzeyi harici URL kilidi + Markdown açılı parantezli harici görsel (`![x](<https://...>)`), HTML `<img/script>` ve boşluklu `java\tscript:` etkisizleştirme | **KAPATILDI** |
| **P7C-03** | GenAI Veri Sızıntısı Maskeleyici | Yerel LLM öncesi TCKN, e-posta, telefon, özel IPv4, API anahtarı/Bearer/JWT/parola maskeleme (`[REDACTED_*]`), sayaç rozeti (TR/EN) ve exception/log redaksiyonu (`sanitize_exception_for_log`) | **KAPATILDI** |
| **P7D-01** | GGUF & Multimodal Projektör Kilidi | `CVE-2026-126976` / `CVE-2026-131832` için `--mmproj`/`--audio-projector`/`--image-projector` fail-closed engeli, `b'GGUF'` magic header, symlink & path-traversal reddi | **KAPATILDI** |
| **P7D-02** | `llama-server` Sürüm Tabanı & S1–S10 Genişletmesi | `--version` güvenli sürüm denetimi (`outdated_binary`/`unknown_version` TR/EN uyarıları) + S1 (`shell=True`), S2 (`0.0.0.0`/`verify=False`/`allow_redirects=True`), S5 (ham SQLi AST) ve S10 (shield/GGUF kilit doğrulaması) | **KAPATILDI** |
| **P7E-01** | v1.7.0 Final Audit & `except Exception: pass` Denetimi | Güvenlik kritik 5 dizinde (`ai/`, `engines/`, `intelligence/`, `services/`, `rules/`) 15 blok incelendi: `timeline_correlator.py` içindeki 4 sessiz veri okuma bloğu uyarı loglamasıyla yamalandı (`engines/`, `rules/`, `services/` içinde 0 sessiz blok); kalan 11 blok zararsız teardown/callback olarak doğrulandı | **KAPATILDI** |
| **P7E-02** | Uçtan Uca Kırmızı Takım (7A+7B+7C+7D) & UI Duman Testi | ClickFix+RAG+PII+Render zinciri, zehirli KEV+BOD 26-04+Demo DB izolasyonu, `llama-server` fail-closed zinciri ve TR↔EN `retranslate_ui()` offscreen duman testi `test_pkg7e_v170_final_audit.py` ile kilitlendi | **KAPATILDI** |
| **P8A-01** | Kanıt Güvenli Çok Sinyalli Korelasyon | `CVE_TEXT_MENTION` ile doğrulanmış kanıt (`AFFECTED_SYSTEM`/`CONFIRMED_EXPLOIT`/`APPROVED`) ayrımı, `REJECTED` bağlantıların dışlanması, `127.0.0.0/8`/`::1`/`0.0.0.0`/`localhost`/kısaltılmış loopback (`127.1`, `2130706433`, `0x7f000001`, BiDi) dışlama ve O(N²) bütçe sınırı (`MAX_CORRELATION_INDICATORS=64`, `MAX_CORRELATION_COMPARISONS=10000`, `MAX_BIDIRECTIONAL_LINK_UPDATES=25`) | **KAPATILDI** |
| **P8A-02** | Clamping Korumalı Yanlış Alarm Kalibrasyonu | `FalsePositiveCalibrator` ile faktör başına en fazla `-10` / toplam en fazla `-15` puan hard-clamp, kritik kural bağışıklığı (`PROTECTED_CRITICAL_FACTORS`), CRITICAL (`>=80`) kilidi, otomatik/LLM aktör reddi, bozuk/zehirli JSON temizleme ve Demo Modu DB izolasyonu | **KAPATILDI** |
| **P8A-03** | Canlı QA EN Çeviri Kapanışı & TR/EN Rehber/UI | RiskCard `Manuel mesaj` -> `Manual message`, varsayılan `Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.` EN çevirisi, allowlist banner EN desteği, Zaman Çizelgesi sinyal gücü/dışlanan yerel adres göstergesi ve `tr.json == en.json` (720/720) paritesi | **KAPATILDI** |
| **P8B-01** | Salt Okunur Açık AI Portu Avcısı | `0.0.0.0`/`::`/`::ffff:0.0.0.0`/LAN üzerinde dinleyen Ollama (`11434`), LM Studio (`1234`), `llama-server` ve AI süreçlerinin tespiti; güvenli `127.0.0.1`/`::1` ve AI olmayan web sunucularında sıfır yanlış alarm | **KAPATILDI** |
| **P8B-02** | Salt Okunur Infostealer & Sır Redaksiyonu | Tarayıcı kimlik/çerez (`Login Data`/`Local State`/`key4.db`), kripto cüzdan/Telegram `tdata`/Discord token hedefleyen tarayıcı-dışı süreç tespiti + kanıt önizlemesinde `Bearer`/API anahtarı/Telegram bot/Discord webhook redaksiyonu | **KAPATILDI** |
| **P8B-03** | Kalıcılık Avcısı (Zamanlanmış Görev & Run/RunOnce) | Allowlist salt okunur PS (`process_command_lines`, `scheduled_tasks_readonly`) + `winreg.KEY_READ` taraması; NFKC/BiDi + tırnaklı boşluklu yol (`"C:\Program Files\...\pwsh.exe"`) ayrıştırma yaması, 0 yazma/0 `shell=True` AST kilidi, TR/EN UI (741/741) & rehber | **KAPATILDI** |
| **P8C-01** | VRAM / RTX 4070 & Bağlam Bütçesi Orkestrasyonu | `LocalModelOrchestrator` + `ContextBudgetProfile` (`light_cpu`/`medium_6gb`/`medium_8gb_rtx4070`/`strong_12gb`), zehirli/NaN/Inf/negatif/BiDi donanım telemetrisi sıkıştırma (clamping) ve sınırlı PII-siz TTFT/gecikme halka tamponu (`<=32` örnek) | **KAPATILDI** |
| **P8C-02** | Kademeli Özetleme & Derin Log Enjeksiyon/PII Koruması | Uzun log ve çoklu IOC girdilerinde `condense_long_soc_input()` öncesi tam girdi üzerinde prompt-injection + `mask_for_local_llm()` zorunlu sırası, `compact_grounded_context()` ile orta-JSON kesimini sıfırlama ve `SocAssistantResponse` küçük model şema dayanıklılığı | **KAPATILDI** |
| **P8C-03** | Sade AI Motoru Özeti, TR/EN & Rehber | Ayarlar > Yerel AI bölümünde bağlam bütçesi, TTFT/gecikme ve kademeli özetleme özeti; Asistan üst bilgisinde TTFT/kademeli özet rozeti; `tr.json == en.json` (753/753) ve "Nasıl Kullanılır" rehber senkronu | **KAPATILDI** |
| **P8D-01** | 8B Eğik Çizgi (`/`) & Köşeli IPv6 (`[::]`) Atlatma Yaması | `exposure_persistence_hunter.py` içinde infostealer/kalıcılık yol regex'lerinde eğik çizgi (`/`) desteği (`[\/]`) ve `classify_listen_bind_address()` içinde `[::]` / `[::ffff:0.0.0.0]` köşeli parantezli IPv6 wildcard tespiti | **KAPATILDI** |
| **P8D-02** | SOC Asistanı EN Fallback & Kalkan Telemetrisi Yaması | `SocAssistant._build_deterministic_fallback()` için tam `lang="en"` deterministik özet paritesi ve çevrimdışı/şema/anlatım koruma geri dönüşlerinde `rag_injection_detected`, `pii_masked_count`, `staged_summarization_used` ve `context_budget_profile` alanlarının korunması | **KAPATILDI** |
| **P8D-03** | v1.8.0 Final Çapraz Kırmızı Takım (`8A+8B+8C+v1.7.0`) & UI Duman Testi | 8B→7C→8C, 8A+7A+7B+Demo DB izolasyonu, 8C+7D fail-closed ve tüm v1.8.0 ekranlarında offscreen TR↔EN + Açık/Koyu tema duman testi `test_pkg8d_v180_final_audit.py` ile kalıcı olarak kilitlendi | **KAPATILDI** |
| **P9A-01** | `hypothesis` Sürekli Fuzzing + CSV CR & STIX Taşma Yamaları | `prescan`, `clickfix_normalizer`, `custom_rule_engine`, `ioc_importer`, `vscode_tasks_scanner` ve `stix_exporter` fuzzing paketi (`test_pkg9a_fuzzing_and_s7_s9_sbom.py`); Hypothesis tarafından yakalanan `ioc_importer.parse_csv_text()` çıplak `\r` (`_csv.Error`) çökmesi (`newline=""` + `csv.Error` karantinası) ve `stix_exporter.format_stix_timestamp()` uç ISO-8601 `OverflowError` yaması | **KAPATILDI** |
| **P9A-02** | S7–S9 Zorunlu Aktif Kapılar (`bandit`, `pip-audit`, `ruff --select S`) | `file_static_analyzer.py` (`usedforsecurity=False`), `main_window.py` (`sha256`), `hardware_probe.py` (`shutil.which` tam yol) ve `benchmark_local_models.py` (`RuntimeError`) yamaları + `pyproject.toml` ile S7/S8/S9 fail-closed aktif `PASS` | **AKTİF** |
| **P9A-03** | Çevrimdışı CycloneDX 1.5 SBOM & AST Doğrulamalı VEX | `scripts/generate_sbom.py` ile BiDi/symlink/path-traversal korumalı `docs/SBOM.cdx.json` üretimi ve `CVE-2026-137940` (`pillow 13.0.0`, `PIL.ImageMath` AST erişilemezlik kanıtı) VEX kaydı | **AKTİF** |
| **P9B-01** | Birleşik Çevrimdışı Kanıt Paketi Şeması (`v2.0`) | `CaseBundleExporter` içinde `stix21_bundle.json`, `incident_report.html`, `timeline.json`, `bod2604_triage.json` (5 adımlı adli triyaj), `case_metadata_and_notes.json`, `unified_evidence_bundle.json` ve `MANIFEST_SHA256.json` tek pakette birleştirildi | **KAPATILDI** |
| **P9B-02** | Arşiv Bütünlüğü, Zip-Bomb & Sır/BiDi Redaksiyon Sertleştirmesi | `verify_case_bundle_zip()` içine üye sayısı (`<=20`), 50 MB Zip-Bomb sınırı, çapraz `unified_evidence_bundle.json` SHA-256 doğrulaması, BiDi/Bearer/URL-secret redaksiyonu ve symlink yazım reddi eklendi | **KAPATILDI** |
| **P9B-03** | Çevrimdışı Paket Doğrulama UI, TR/EN & Rehber | `AlertsPage` Dışa Aktar menüsüne sade `Kanıt Paketini (.zip) Doğrula` / `Verify Evidence Bundle (.zip)` aksiyonu, BOD 26-04 ilerleme aktarımı, `tr.json == en.json` (`758/758`) ve rehber senkronu (`test_pkg9b_unified_evidence_bundle.py`) | **KAPATILDI** |
| **P9C-01** | 7 Ana Sayfa + Ayarlar + Onboarding Sıfır Kırpılma & Çift Çerçeve Temizliği | `CveIntelPage` 2 satırlı ferah arama çubuğu, tüm 7 sayfada `wordWrap` başlık/yol koruması (`SocLogsPage` uzun SQLite yolu dahil), `SettingsDialog` (`840x640`) çerçevesiz `NoFrame` kaydırma alanları ve `OnboardingWizardDialog` (`620x400`) kompakt düzeni | **KAPATILDI** |
| **P9C-02** | "Nasıl Kullanılır" Final Cilası & UI Kırmızı Takım Kilidi | `tr.json`/`en.json` rehber metinlerinden eski `v1.5.0`/`v1.7.0` sabitleri temizlendi, v1.7–v1.9 tüm modüller eklendi; `PlainText`/BiDi/980x660/TR↔EN/Açık-Koyu tema/Demo DB izolasyonu `test_pkg9c_ux_polish_and_guide.py` ile kilitlendi | **KAPATILDI** |
| **P9D-01** | Kalan `except Exception: pass` Son Denetimi & Redaksiyonlu Loglama | Tüm 36 blok denetlendi: `main_window.py` (8), `theme_manager.py` (4), `hardware_probe.py` (2), `i18n_controller.py`, `ui_state.py`, `settings_dialog.py` ve `tray_manager.py` içindeki 18 operasyonel blok `sanitize_exception_for_log()` debug loglamasıyla yamalandı; yalnızca 18 saf teardown/close/callback bloğu kaldı ve AST üst sınır kilidi (`<=18`) konuldu | **KAPATILDI** |
| **P9D-02** | v1.9.0 RC Final Çapraz Kırmızı Takım (`9A+9B+9C+9D`) & Tüm `S1–S10` Yeşil | ClickFix+BOD 26-04+Birleşik Kanıt Paketi+SBOM uçtan uca zinciri, aktif `S1–S10 PASS`, sessiz hata mandalı ve 7 sayfa + Ayarlar + Onboarding offscreen TR↔EN/Açık-Koyu duman testi `test_pkg9d_v190_rc_final_audit.py` ile kilitlendi | **KAPATILDI** |
| **P20A-01** | İmzalı/Doğrulanabilir Sürüm Manifesti & Anti-Downgrade Kilidi | `kalkan_ai/core/release_integrity.py` + `scripts/release_manifest.py` ile sabit zamanlı HMAC-SHA256 imza doğrulaması (`hmac.compare_digest`), SemVer sürüm düşürme engeli, BiDi/symlink/path-traversal reddi | **KAPATILDI** |
| **P20A-02** | Atomik Güncelleme & Otomatik Geri Dönüş Koruması | `AtomicUpgradeTransaction` ile `.kalkan_tmp` + `os.replace()` atomik geçişi, kaynak SHA-256 ön kontrolü ve yarıda kesilme/çökme anında SHA-256 doğrulamalı otomatik geri dönüş | **KAPATILDI** |
| **P20A-03** | Veri Koruyucu Yükseltme (SQLite/Watchlist/Kurallar/Notlar) & Ayarlar UI | `DataPreservingUpgradeManager` ile SQLite Online Backup + `custom_rules.json` ön yedeği, başarısız migrasyonda otomatik geri yükleme, Demo Modu DB izolasyonu, Ayarlar > Demo & Veri manifest doğrulama kartı ve TR/EN rehber (`test_pkg20a_release_manifest_and_upgrade.py`) | **KAPATILDI** |
| **P20B-01** | `APP_VERSION = "2.0.0"` Kanonik Sürüm & SBOM Hizalaması | `kalkan_ai/__init__.py`, `main_window.py`, `build_installer.bat`, `installer/KalkanAI.iss`, `installer/version_info.txt`, `case_bundle_exporter.py` ve `docs/SBOM.cdx.json` tek sürüm (`2.0.0`) olarak hizalandı; `release/` altındaki v1.6.0 paketleri korundu | **KAPATILDI** |
| **P20B-02** | Teknik/Akademik Doküman & "Nasıl Kullanılır" v2.0.0 Son Senkronu | `README.md`, `docs/RELEASE_NOTES_v2.0.0.md`, `docs/AKADEMIK_PROJE_RAPORU.md` (Ek C) ve `tr.json`/`en.json` rehber metinleri v2.0.0 ile senkronlandı; BiDi temizliği ve sürüm düşürme engeli `test_pkg20b_v200_alignment_and_docs.py` ile kilitlendi | **KAPATILDI** |
| **P20C-01** | `v2.0.0` Final Dağıtım Paketleri & `RELEASE_MANIFEST_v2.0.0.json` | Temiz PyInstaller + Inno Setup 6 derlemesi ile `KalkanAI_Setup_v2.0.0.exe`, `KalkanAI_Portable_v2.0.0.zip`, `SHA256SUMS_v2.0.0.txt` ve `RELEASE_MANIFEST_v2.0.0.json` üretildi ve SHA-256 doğrulandı | **KAPATILDI** |
| **P20C-02** | Portable ZIP Hijyen, PE `MZ` Başlık & Final `S1–S10` Kapanış Denetimi | `KalkanAI_Portable_v2.0.0.zip` içinde sıfır Zip-Slip, sıfır `.sqlite3`/`.env`/`imap_profile.json` sızıntısı, Setup EXE `MZ` PE başlığı ve `v2.0.0` anti-downgrade kilidi `test_pkg20c_v200_final_release.py` ile doğrulandı | **KAPATILDI** |
