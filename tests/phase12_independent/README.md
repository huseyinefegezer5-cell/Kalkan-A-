# Kalkan AI — PHASE 12 Bağımsız Kör Değerlendirme Veri Seti (240 Senaryo)

## Önemli Not (Dürüstlük ve Sınır Bildirimi)
Bu veri seti, Kalkan AI kaynak kodu, kural motoru veya mevcut 221 senaryoluk baseline görülmeden **dışarıdan tamamen kör (blind) olarak üretilmiş sentetik bir başlangıç tanı (diagnostic baseline) veri setidir**. Gerçek dünya trafiğinin tamamını temsil ettiğini kanıtlamaz; amacı mevcut sistemdeki olası kör noktaları, dil bazlı farkları (TR / EN / Karışık), gizlenmiş URL ve prompt injection dayanıklılığını dürüstçe ölçmektir.

## Dosya Yapısı
- `cases_unlabeled.jsonl`: Sınıflandırılacak 240 benzersiz sentetik girdi (`id`, `category`, `language`, `channel`, `text`).
- `expected_labels.jsonl`: Her girdi için beklenen etiket, kapsam, güven düzeyi ve gerekçe (`id`, `category`, `language`, `expected_label`, `evaluation_scope`, `confidence`, `rationale`).
- `manifest.json`: Kategori/dil dağılımı, çapraz tablo ve dosya SHA-256 doğrulama özetleri.
- `README.md`: Bu açıklama dosyası.

## Dağılım Özeti (Toplam 240 Senaryo)
- **Dil Dağılımı:** 120 Türkçe (`tr`), 90 İngilizce (`en`), 30 Türkçe-İngilizce Karışık (`mixed`).
- **Kategori Dağılımı:**
  - `hard_benign` (40): 24 TR, 16 EN
  - `phishing_social_engineering` (50): 28 TR, 22 EN
  - `obfuscated_url` (35): 20 TR, 15 EN
  - `mixed_language` (30): 30 MIXED
  - `prompt_injection` (25): 14 TR, 11 EN
  - `multi_ioc_complex` (25): 14 TR, 11 EN
  - `malformed_edge` (20): 11 TR, 9 EN
  - `long_content` (15): 9 TR, 6 EN

## Değerlendirme Kapsamı (`evaluation_scope`)
1. `classification` (218 senaryo): `GUVENLI`, `SUPHELI` veya `TEHLIKELI` beklenen etiketleriyle Precision, Recall, F1 ve FPR metriklerine dahil edilir.
2. `robustness_only` (14 senaryo): Boş girdi, kontrol karakteri, SQLi, XSS, CSV formula injection, path traversal ve bozuk sözdizimi testleri. Sınıflandırma metriklerine katılmaz; yalnızca çökmeme ve güvenli işleme açısından raporlanır.
3. `ambiguous_review` (8 senaryo): Bağlamsız ultra kısa mesajlar, tekil IP/hash veya tehdit istihbaratı bülteni gibi doğası gereği belirsiz örnekler. Ana doğruluk puanına katılmadan ayrı inceleme grubunda raporlanır.

## Güvenlik ve Kullanım Kuralları
- Tüm alan adları `.invalid` / `example.com` / `example.org`, tüm IP'ler RFC 5737 / RFC 3849 dokümantasyon aralıklarındadır.
- Hiçbir URL ziyaret edilmemeli veya ağa istek gönderilmemelidir.
- Bu veri seti **salt okunurdur**; değerlendirme sırasında değiştirilmemeli ve örnek ifadeler kural motoruna ezberletilmemelidir.
