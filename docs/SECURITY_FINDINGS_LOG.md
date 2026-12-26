# KALKAN AI — Sürekli Güvenlik Kapısı Bulguları (SECURITY FINDINGS LOG)

**Son Çalıştırma (UTC):** `2026-12-26T15:45:02Z`  
**Genel Durum:** **PASS**  
**Özet:** `7` PASS/WARN · `0` FAIL · `3` SKIPPED

---

## 1. S1–S10 Güvenlik Kapısı Matrisi

| Kapı | Kontrol | Durum | Özet | Süre (ms) |
|---|---|---|---|---|
| **S1** | py_compile & shell=True Gate | `PASS` | 251/251 Python files compiled cleanly (0 shell=True) | 984.6 |
| **S2** | services/ AST & Network/SSRF Gate | `PASS` | 15 service/incident modules verified (0 forbidden imports, 0 DDL, 0 unsafe SSRF/0.0.0.0) | 367.7 |
| **S3** | except: pass Anti-Pattern Scan | `PASS` | 0 bare `except:` across 158 files (36 advisory `except Exception: pass` tracked) | 342.5 |
| **S4** | i18n Parity (tr.json == en.json) | `PASS` | 753/753 keys verified (0 missing, 0 empty, 0 placeholder mismatch) | 1.2 |
| **S5** | Prescan 221/221 & SQLi AST Gate | `PASS` | 221/221 correct (accuracy=1.0000, FPR=0.0000, 0 unsafe SQL) | 1263.6 |
| **S6** | Targeted Security Regression Tests | `PASS` | Ran 131 tests in 4.415s \| OK | 6892.0 |
| **S7** | Bandit SAST (Optional) | `SKIPPED (tool missing)` | `bandit` not installed in PATH — skipped gracefully | 1.0 |
| **S8** | pip-audit Dependency Scan (Optional) | `SKIPPED (tool missing)` | `pip-audit` not installed in PATH — skipped gracefully | 1.5 |
| **S9** | Ruff Lint/Security (Optional) | `SKIPPED (tool missing)` | `ruff` not installed in PATH — skipped gracefully | 2.0 |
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
- `kalkan_ai\endpoint\hardware_probe.py:72: broad `except Exception: pass``
- `kalkan_ai\endpoint\hardware_probe.py:57: broad `except Exception: pass``
- `kalkan_ai\intelligence\external_reputation.py:555: broad `except Exception: pass``
- `kalkan_ai\intelligence\scheduled_intel_sync.py:106: broad `except Exception: pass``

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
