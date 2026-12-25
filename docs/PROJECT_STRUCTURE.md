# Kalkan AI Klasör Düzeni ve Taşıma Planı

## 1. Mevcut Kök Dizin Envanteri

| Tür | Dosya / Klasör | Açıklama |
|---|---|---|
| Kaynak Modüller (`.py`) | `app.py`, `desktop_app.py`, `email_connector.py`, `evaluate_prescan.py`, `message_ingestion.py`, `security_engine.py` | Çekirdek uygulama, analiz motoru, IMAP/e-posta ayrıştırıcı ve değerlendirme betiği |
| Testler | `tests/test_basics.py` | Birim ve regresyon testleri |
| Değerlendirme Setleri (`.json`) | `evaluation_cases.json`, `evaluation_holdout.json`, `evaluation_pro_100.json` | Sentetik ön tarama doğrulama veri setleri |
| Dokümantasyon | `README.md`, `docs/PROJECT_STRUCTURE.md` | Proje kullanım ve yapı dokümanları |
| Paketleme & Bağımlılık | `Kalkan AI.spec`, `requirements.txt`, `.gitignore` | PyInstaller spec, pip bağımlılıkları ve git ignore kuralları |
| Varlıklar & Ekran Görüntüleri | `assets/` (`kalkan-logo.ico`, `kalkan-logo.webp`), `screenshots/` (`README.md`) | Uygulama ikonları ve ekran görüntüsü alanı |
| Önbellek / Derleme Artıkları | `__pycache__/`, `tests/__pycache__/` | Python bytecode önbellekleri (`.gitignore` kapsamında) |

## 2. Önerilen Hedef Klasör Yapısı (Faz 2)

```text
Kalkan AI/
├── app.py
├── desktop_app.py
├── email_connector.py
├── evaluate_prescan.py
├── message_ingestion.py
├── security_engine.py
├── Kalkan AI.spec
├── requirements.txt
├── README.md
├── .gitignore
├── assets/
│   ├── kalkan-logo.ico
│   └── kalkan-logo.webp
├── data/
│   └── evaluation/
│       ├── evaluation_cases.json
│       ├── evaluation_holdout.json
│       └── evaluation_pro_100.json
├── docs/
│   └── PROJECT_STRUCTURE.md
├── screenshots/
│   └── README.md
└── tests/
    └── test_basics.py
```

## 3. Taşıma Sonrası Import ve Dosya Yolu Etkileri

1. **Kök `.py` modülleri ve `assets/`, `tests/`, `screenshots/`, `Kalkan AI.spec`:**
   - Kök dizinde kalırlar. Böylece `import security_engine`, `desktop_app.py` içindeki `assets/kalkan-logo.webp`, `Kalkan AI.spec` içindeki `datas=[('assets', 'assets')]` ve `python -m unittest discover -s tests -v` bozulmaz.
2. **Değerlendirme `.json` setleri -> `data/evaluation/`:**
   - `evaluate_prescan.py` (satır 43-48): `Path(__file__).with_name("evaluation_cases.json")` yerine varsayılan yol `Path(__file__).resolve().parent / "data" / "evaluation" / "evaluation_cases.json"` olarak güncellenmelidir (`holdout_path` ve `pro_path` zaten `cases_path.with_name(...)` kullandığı için otomatik olarak `data/evaluation/` altından okunacaktır).
   - `tests/test_basics.py` (satır 78): `evaluate()` çağrısını parametresiz kullanır; `evaluate_prescan.py` varsayılan yolu güncellendiğinde test ek değişiklik gerektirmeden çalışır.
   - `desktop_app.py`, `app.py`, `security_engine.py`, `message_ingestion.py`, `email_connector.py`: Bu `.json` dosyalarına doğrudan referans vermezler, etkilenmezler.
