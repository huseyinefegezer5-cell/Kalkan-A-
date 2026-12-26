# Kalkan AI — Geliştirilmiş Yol Haritası (`v2.0.1` → `v2.5.0`)

> **Konumlandırma:** Kalkan AI bir kurumsal kernel-EDR değildir; yerel LLM destekli, gizlilik odaklı, adli kanıt üreten bir **SOC ön-triyaj, korelasyon, tatbikat ve onaylı yarı-aktif yanıt** platformudur.
> **Kural:** `docs/ROADMAP_V1_7_TO_V2_0.md` arşivlenmiştir. Yeni geliştirmeler bu dosyadan tek paket halinde (`7 Maddelik DoD` + `S1–S10` kapıları + TR/EN parite + Mini Red-Team + Demo DB izolasyonu) ilerler.
> **Kapsam Kilidi:** `v2.2.0` yarı-aktif aksiyonlara geçmeden önce `v2.0.1` ve `v2.1.0` çıktılarının gerçek/örnek telemetride yanlış-pozitif eşiklerini geçmesi zorunludur.

## v2.0.1 — Dil Tutarlılığı, Kanıt Şeffaflığı & Geri Dönüş Koruması
- [ ] **P0-1: Kayıtlı Olay Dil Eşleme & Salt Okunur Görünüm Katmanı**
  - Eski SQLite olay kayıtlarındaki (`analyses`, `incidents`) Türkçe `title`, `recommended_action`, `technical_analysis` alanlarını `lang="en"` modunda tutarlı gösterme.
  - Kayıtlı DB satırlarını yerinde bozmadan/üzerine yazmadan **salt okunur görüntüleme eşlemesi** kullanma; şablon tabanlı metinleri `i18n` anahtarlarına bağlama ve serbest LLM çıktısına `Kaynak dil: TR/EN` rozeti ekleme.
- [ ] **P0-2: Deterministik Kanıt vs. LLM Yorumu Ayrımı**
  - Uyarı kartlarında `Deterministik Kanıt Skoru` ile `Yerel LLM Değerlendirmesi`ni görsel olarak kesin ayırma.
  - Doğrulanmış IOC/hash/kural kanıtı olmadan LLM'nin tek başına `CRITICAL` algısı üretmesini engelleyen UI/şema kilidi.
- [ ] **P0-3: Veri Zehirlenmesi & Tek Tıkla Geri Dönüş (Rollback)**
  - Yanlış çeviri/migrasyon veya bozuk görüntüleme eşlemesinde anlık geri dönüş.
  - `fp_calibration` ve otomatik bastırma mekanizmalarına zehirlenme sınırı (tek analist veya sahte olay serisinin kritik kuralı sessizce susturmasını engelleme).

## v2.1.0 — Gerçekçi Windows Telemetrisi, FP Direnci & Altın Set
- [ ] **P1-1: Salt Okunur Sysmon / EVTX / ETW İçe Aktarma**
  - Kernel sürücüsü yazmadan dışa aktarılmış JSON/XML/EVTX ve Sysmon Event ID (1, 3, 7, 10, 11, 22) akışlarını ayrıştırma.
  - LOLBin zincirleri (`rundll32`, `mshta`, `certutil`, `powershell -enc`) için zaman pencereli korelasyon kuralları.
- [ ] **P1-2: Gerçek Dünya FP Korpusu & Altın Değerlendirme Seti (Golden Eval Set)**
  - Sentetik testlere ek olarak günlük geliştirici/ofis gürültüsü, TR/EN oltalama, çoklu-IOC ve prompt/RAG injection içeren sabit altın set.
  - `evaluate_prescan.py` yanına `evaluate_telemetry_fp.py` ekleyerek precision/recall, FP oranı, şema uyumu ve p95/TTFT bütçesini sürüm kapısına bağlama.
- [ ] **P1-3: Çoklu Kanıt Paketi Birleştirici (Read-Only Multi-Host)**
  - Farklı makinelerden dışa aktarılan birden fazla `KalkanAI` kanıt `.zip` paketini SHA-256 doğrulayarak tek vaka zaman çizelgesinde okuma.
- [ ] **P1-4: Olay Müdahale Tatbikat Modu (Purple-Team / Replay)**
  - Gerçek makineye dokunmadan, kayıtlı bir `unified_evidence_bundle.json` veya Sysmon örneğini adım adım yeniden oynatıp kural/model farkı analizi yapma.

## v2.2.0 — Onaylı Yarı-Aktif Yanıt (Human-in-the-Loop Playbook Runner)
- [ ] **P2-1: Varsayılan Kapalı (`opt-in`) Güvenli Aksiyon Çerçevesi**
  - Zorunlu **Dry-Run / Önizleme**, etki analizi, 2 aşamalı kullanıcı onayı ve tek tıkla **Rollback**.
  - Demo Modu'nda gerçek sistem/firewall/dosya değişikliği tamamen kilitli (fail-closed).
- [ ] **P2-2: İlk 3 Kontrollü Aksiyon**
  - Geçici Windows Firewall tek IP/port bloklama (TTL/süre sonu destekli, otomatik kaldırma kayıtlı).
  - Şüpheli dosya hash'ini yerel engelleme/izleme listesine alma ve opsiyonel güvenli karantina klasörüne taşıma.
  - Şüpheli başlangıç/zamanlanmış görev kaydını silmeden "devre dışı bırak / incelemeye al" öneri paketi.
- [ ] **P2-3: Müdahale Denetim İzi (Audit Trail)**
  - Her aksiyonu (kim, ne zaman, hangi kanıtla, TTL, rollback sonucu) `unified_evidence_bundle.json` içine imzalı/hash'li kayıt olarak ekleme.
- [ ] **P2-4: İzole Yetki Sınırı (Least-Privilege Worker)**
  - Onaylı aksiyon çalıştırıcısını ana UI'dan ayrı bir süreç/yetki sınırında konumlandırma; ayrıcalık yükseltme ve UI çökmesinin müdahale durumunu bozmasını engelleme.
- [ ] **P2-5: Redaksiyon Profilleri (Paylaşıma Hazır vs. Adli Tam)**
  - Dışa aktarımlarda makine adı, kullanıcı adı, yerel IP ve token maskeleme profilleri.

## v2.3.0 — Yerel LLM Güvenirlik, Ergonomi & Model Stüdyosu
- [ ] **P3-1: Alıntı & Kanıt Bağlılığı Doğrulayıcı (Grounded Citation Check)**
  - LLM yanıtındaki her IP, hash, CVE ve dosya yolunun girdi/DB bağlamında varlığını deterministik kontrol etme; uydurma varlıkları uyarıyla işaretleme.
- [ ] **P3-2: Çoklu Model Karşılaştırma & Otomatik Profil Seçimi**
  - RTX 4070 ve CPU profillerinde `Qwen`, `Gemma` vb. yerel modeller için şema uyum oranı, TTFT, halüsinasyon oranı ve JSON hata yüzdesini ölçen çevrimdışı benchmark ekranı.
- [ ] **P3-3: Bellek & Bağlam Hijyeni**
  - Uzun oturumlarda bağlam şişmesini önleyen otomatik özetleme/budama göstergesi ve önbellek boyut sınırı.
- [ ] **P3-4: İnsan Faktörü & Triyaj Ergonomisi**
  - Onay ekranında **etki kartı** (etkilenen port/süreç/kullanıcı, TTL, rollback süresi) ve tekrarlayan gürültü için **kampanya/kök-neden bazlı susturma**.

## v2.4.0 — Kural Ekosistemi, Tehdit İstihbaratı & Otonomi Sınırları
- [ ] **P4-1: Genişletilmiş Sigma-Lite & YARA-Lite Uyumluluğu**
  - Topluluk kurallarını çevrimdışı doğrulama (ReDoS/aşırı karmaşıklık reddi), çakışma tespiti ve versiyonlu kural paketi içe/dışa aktarma.
- [ ] **P4-2: Akıllı IOC Yaşlandırma & Güven Ağırlığı**
  - Bayat IOC'lerin zamanla skor etkisinin düşmesi (decay), kaynak güvenilirlik etiketi (yerel doğrulama, NVD, CISA KEV, manuel) ve zehirlenmeye dirençli bastırma önerisi.
- [ ] **P4-3: Çevrimdışı Paket Bütünlüğü & İmza Doğrulama Genişletmesi**
  - Kural paketleri ve istihbarat beslemeleri için de hash/manifest doğrulama zorunluluğu.

## v2.5.0 — Kurumsal/Akademik Olgunluk & Operasyonel Sürdürülebilirlik
- [ ] **P5-1: Sürüm & Dağıtım Hijyeni**
  - `release/` dizini için otomatik arşivleme kuralı; eski kurulum paketlerini repo/çalışma alanından ayırma.
  - İmzalı `RELEASE_MANIFEST` için **Ed25519** geçişi, anahtar rotasyonu, süresi dolmuş/iptal edilmiş anahtar reddi ve çevrimdışı güven deposu (trust store).
- [ ] **P5-2: Akademik & Teknik Savunma Paketi**
  - Gerçek kullanım metrikleri (FP oranı, triyaj süresi kazancı, LLM şema/alıntı doğruluk tablosu, tatbikat sonuçları) ile güncellenebilir performans raporu şablonu.

## Öngörülen İleriye Dönük Riskler & Önlemler
| Risk | Etki | Önleyici Tasarım |
|---|---|---|
| **Kendi kendini DoS'lama (yanlış pozitif müdahale)** | Yüksek | Varsayılan kapalı opt-in, Dry-Run, 2 aşamalı onay, TTL + rollback, ayrıcalık sınırı |
| **LLM uydurma (hallucinated) IOC / CVE** | Yüksek | Deterministik varlık eşleştirme, kanıtsız `CRITICAL` kilidi, altın eval kapısı |
| **Analist/kural zehirlenmesi (poisoning)** | Yüksek | Salt okunur DB görüntüleme, FP bastırma kotası, denetim izi |
| **Sysmon/EVTX log enjeksiyonu & DoS** | Orta | Katı şema, boyut/derinlik sınırı, BiDi/ANSI temizliği, Hypothesis fuzzing |
| **Kural şişmesi & performans düşüşü** | Orta | ReDoS reddi, kural zaman aşımı ve periyodik FP benchmark kapısı |
| **Anahtar sızıntısı / eski imza kullanımı** | Orta | Ed25519 trust store, anahtar rotasyonu ve iptal listesi |
| **Dil/çeviri kaynaklı analist hatası** | Orta | `lang` etiketi, şablon tabanlı dinamik render, i18n parite testi |
