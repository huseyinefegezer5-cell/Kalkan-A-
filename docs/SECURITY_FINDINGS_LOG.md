# KALKAN AI — Sürekli Güvenlik Kapısı Bulguları (SECURITY FINDINGS LOG)

**Son Çalıştırma (UTC):** `2026-12-26T14:15:08Z`  
**Genel Durum:** **PASS**  
**Özet:** `7` PASS/WARN · `0` FAIL · `3` SKIPPED

---

## 1. S1–S10 Güvenlik Kapısı Matrisi

| Kapı | Kontrol | Durum | Özet | Süre (ms) |
|---|---|---|---|---|
| **S1** | py_compile & shell=True Gate | `PASS` | 243/243 Python files compiled cleanly (0 shell=True) | 1480.0 |
| **S2** | services/ AST & Network/SSRF Gate | `PASS` | 15 service/incident modules verified (0 forbidden imports, 0 DDL, 0 unsafe SSRF/0.0.0.0) | 543.7 |
| **S3** | except: pass Anti-Pattern Scan | `PASS` | 0 bare `except:` across 154 files (36 advisory `except Exception: pass` tracked) | 494.9 |
| **S4** | i18n Parity (tr.json == en.json) | `PASS` | 716/716 keys verified (0 missing, 0 empty, 0 placeholder mismatch) | 2.0 |
| **S5** | Prescan 221/221 & SQLi AST Gate | `PASS` | 221/221 correct (accuracy=1.0000, FPR=0.0000, 0 unsafe SQL) | 1812.8 |
| **S6** | Targeted Security Regression Tests | `PASS` | Ran 106 tests in 5.857s \| OK | 9078.3 |
| **S7** | Bandit SAST (Optional) | `SKIPPED (tool missing)` | `bandit` not installed in PATH — skipped gracefully | 1.5 |
| **S8** | pip-audit Dependency Scan (Optional) | `SKIPPED (tool missing)` | `pip-audit` not installed in PATH — skipped gracefully | 1.2 |
| **S9** | Ruff Lint/Security (Optional) | `SKIPPED (tool missing)` | `ruff` not installed in PATH — skipped gracefully | 1.1 |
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
- `kalkan_ai\ai\local_llm.py:307: broad `except Exception: pass``
- `kalkan_ai\ai\local_llm.py:289: broad `except Exception: pass``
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
