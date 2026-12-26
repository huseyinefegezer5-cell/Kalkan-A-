# Kalkan AI — Yol Haritası (`v1.7.0` → `v2.0.0`)

> **ARŞİV / KAPANIŞ KURALI:** `2.0C` (`v2.0.0`) `[x]` olarak işaretlendiğinde bu dosya **TAMAMLANDI / ARŞİVLENDİ** kabul edilir. `v2.0.0` sonrasında hiçbir ajan bu dosyadaki paketleri tekrar uygulamamalı, yeniden çalıştırmamalı veya aktif görev listesi olarak referans almamalıdır; yeni geliştirmeler yalnızca kullanıcı yeni bir yol haritası verdiğinde başlar.

## 1. Ajan Çalışma Protokolü
- Her oturumda yalnızca kullanıcının açıkça belirttiği **tek bir alt paket** uygulanır.
- Paket tamamlanınca ilgili `[ ]` kutusu `[x]` yapılır, bulunan/kapatılan güvenlik bulguları `docs/SECURITY_FINDINGS_LOG.md` dosyasına işlenir ve **DURULUR** (izinsiz sonraki pakete geçilmez).
- Ara sürümlerde (`v1.7.0`, `v1.8.0`, `v1.9.0`) `.exe` / Portable paket derlenmez; `APP_VERSION` ve `release/` altındaki `v1.6.0` paketleri korunur.
- Git `commit`, `tag` ve `push` işlemleri yalnızca kullanıcı canlı QA'yı onayladıktan sonra elle yapılır.
- Windows ortamında komutlarda `python` yerine `py` kullanılır.

## 2. Her Alt Paket İçin Zorunlu 7 Maddelik "Bitti" Kriteri (DoD)
- **DoD-1 (Mimari & İzolasyon):** `kalkan_ai/services/` 0 yasaklı import / 0 DDL; salt okunur sorguda DDL yok; Demo Modu gerçek SQLite'a tek satır yazmaz.
- **DoD-2 (Tam TR/EN Çift Dillilik):** `tr.json == en.json` %100 parite; deterministik motor çıktıları, kart başlıkları, önerilen aksiyonlar ve eski DB sabitleri aktif dilde (TR/EN) okunaklı; yerel LLM istemlerinde aktif dil zorunluluğu (ham kullanıcı/olay mesajı kanıt olarak korunur).
- **DoD-3 (Nasıl Kullanılır / How to Use):** Eklenen her yeni özellik uygulama içi kullanım rehberine hem TR hem EN olarak işlenir.
- **DoD-4 (Ferah & Düzenli UX):** Özellik kaybetmeden sade araç çubuğu, dengeli `QSplitter`/boşluklar, açık ve koyu temada kırpılmasız ve çift çerçevesiz görünüm.
- **DoD-5 (Paket İçi Test + Mini Red-Team + Anında Yama):** Değişen koda yönelik en az 4–5 kötü niyetli/uç durum senaryosu denenir; bulunan her zaaf/hata **aynı turda yamalanır** ve `tests/security/` altında kalıcı regresyon testine kilitlenir.
- **DoD-6 (Otomatik Doğrulama Kapısı):** `QT_QPA_PLATFORM=offscreen py -W error::RuntimeWarning -m unittest discover -s tests -p "test_*.py"` (`0 FAIL/ERROR/RuntimeWarning`) + `py scripts/security_gate.py --write-log` (`S1–S10 PASS`, `prescan 221/221`).
- **DoD-7 (Şeffaf Rapor & İşaretleme):** Değişen dosyalar + `Mini Red-Team & Yama Tablosu` + kapı sonuçları raporlanır; bu dosyadaki ilgili kutu `[x]` yapılır.

## 3. Sürekli Güvenlik Matrisi (`S1–S10`)
- `S1`: `py_compile`, `shell=True` yasağı, süreç/argüman enjeksiyonu
- `S2`: `services/` AST izolasyonu, `0.0.0.0` / `verify=False` / `allow_redirects=True` / SSRF engeli
- `S3`: `except: pass` denetimi, `.part` + SHA-256 indirme bütünlüğü
- `S4`: `tr.json == en.json` %100 parite + motor/eski DB TR↔EN gösterim doğruluğu
- `S5`: `evaluate_prescan.py` (`221/221`, `FPR=0.0`) + dinamik SQLi AST taraması
- `S6`: `tests/security/` kalıcı regresyon paketi + log/exception redaksiyonu
- `S7–S9`: `bandit`, `pip-audit`, `ruff --select S` (+ `hypothesis` fuzzing) — `9A`'da zorunlu aktif `PASS`
- `S10`: OWASP ASI01/ASI06 Prompt-RAG kalkanı, `llama-server`/GGUF kilidi & `SECURITY_FINDINGS_LOG.md`

## 4. Paket Takip Listesi

### v1.7.0 — Güncel Tehdit Avcılığı, BOD 26-04, LLM Öz-Güvenliği & TR/EN/UX (Kaynak + Tag, EXE yok)
- [x] `7A` — ClickFix (`Win+X`/`Win+R`), NFKC/Kiril/BiDi normalizasyonu, sahte CAPTCHA/EtherHiding, `.vscode/tasks.json` tarayıcısı & `security_gate.py` çekirdeği
- [x] `7B` — BOD 26-04 3 günlük KEV öncelik sınıflandırıcısı & 5 adımlı yıkıcı olmayan adli triyaj playbook'u
- [x] `7C` — OWASP ASI01/ASI06 Prompt & RAG Injection kalkanı, `SafeTextView` render kilidi, GenAI PII/API-key maskeleyici & exception redaksiyonu
- [x] `7D` — `llama-server` `--mmproj`/`--host=0.0.0.0` fail-closed kilidi, `b"GGUF"` magic header / symlink kontrolü, sürüm tabanı & AST S1–S10 genişletmesi
- [x] `7E` — v1.7.0 uçtan uca final kırmızı takım & açık kapatma turu (`timeline_correlator.py` & `soc_assistant.py` yamaları)
- [x] `7F` — Tam TR/EN deterministik analiz + eski DB gösterim çevirisi, v1.7.0 "Nasıl Kullanılır / How to Use" rehberi, `Source` sütunu & ferah UX cilası (`517/517`, `106/106` güvenlik, `716/716` i18n)

### v1.8.0 — Korelasyon, Infostealer / Açık AI Portu Avı & Yerel AI Optimizasyonu (Kaynak + Tag, EXE yok)
- [ ] `8A` — Kanıt güvenli çok sinyalli korelasyon (`CVE_TEXT_MENTION` vs doğrulanmış kanıt, `127.0.0.1`/`localhost` dışlama, O(N²) sınırı) + yanlış alarm geri bildirim kalibrasyonu (clamping korumalı) + **canlı QA'dan kalan 2 EN çeviri eksiği:** RiskCard başlığındaki `Manuel mesaj` ve varsayılan `Olayı inceleyin ve ilgili kaynağı bağımsız doğrulayın.` aksiyon dizesini `helpers.py` / `risk_card.py` içinde EN modda çevir + rehber + ferah UI + Mini Red-Team
- [ ] `8B` — Salt okunur açık AI portu (`0.0.0.0` Ollama/LM Studio/`llama-server`) tespiti, infostealer & kalıcılık/zamanlanmış görev avcısı + TR/EN + rehber + ferah UI + Mini Red-Team
- [ ] `8C` — Model orkestrasyonu, VRAM (8 GB / RTX 4070 profili) & bağlam bütçesi, kademeli özetleme + TR/EN + rehber + ferah UI + Mini Red-Team
- [ ] `8D` — v1.8.0 Final uçtan uca test, çapraz kırmızı takım, açık kapatma → Canlı QA & `v1.8.0` Git Push

### v1.9.0 — Fuzzing, S7–S9 Araç Aktivasyonu, Birleşik Kanıt Paketi & Genel UX (Kaynak + Tag, EXE yok)
- [ ] `9A` — `hypothesis` sürekli fuzzing (`prescan`, `clickfix_normalizer`, `custom_rule_engine`, `ioc_importer`, `vscode_tasks_scanner`, STIX/JSON) + `bandit`/`ruff`/`pip-audit` (`S7–S9`) kurulum ve zorunlu `PASS` + SBOM
- [ ] `9B` — Birleşik çevrimdışı kanıt/rapor paketi (STIX 2.1 + zaman çizelgesi + BOD 26-04 triyaj + `MANIFEST_SHA256.json`) + TR/EN + rehber + Mini Red-Team
- [ ] `9C` — Tüm 7 ana sayfa + Ayarlar + Onboarding genel UX sadeleştirme & "Nasıl Kullanılır" final cilası (sıfır kırpılma, sıfır özellik kaybı)
- [ ] `9D` — v1.9.0 RC Final tam test, kalan `except Exception: pass` son denetimi, tüm `S1–S10` yeşil → Canlı QA & `v1.9.0` RC Git Push

### v2.0.0 — Güvenli Dağıtım & Ana Sürüm (Final `Setup.exe` + `Portable.zip` + `SHA256SUMS`)
- [ ] `2.0A` — İmzalı/doğrulanabilir sürüm manifesti, atomik güncelleme/geri dönüş koruması & veri koruyucu yükseltme + Mini Red-Team
- [ ] `2.0B` — `APP_VERSION = "2.0.0"` hizalama, teknik/akademik doküman ve "Nasıl Kullanılır" son senkronu
- [ ] `2.0C` — Final tam güvenlik denetimi + `KalkanAI_Setup_v2.0.0.exe` / `KalkanAI_Portable_v2.0.0.zip` / `SHA256SUMS_v2.0.0.txt` üretimi → Canlı kurulum QA & `v2.0.0` GitHub Release (bu madde `[x]` olunca bu yol haritası **arşivlenir** ve bir daha kullanılmaz)
