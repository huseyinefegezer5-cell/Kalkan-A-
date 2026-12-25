# Kalkan AI v2 — Veritabanı Şeması ve Migration Dokümantasyonu

## 1. Bağlantı ve Güvenlik Ayarları
- **Motor:** SQLite (`%LOCALAPPDATA%\KalkanAI\soc_logs.sqlite3`)
- **PRAGMA Ayarları:** `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`
- **SQL Güvenliği:** Tüm repository ve migration sorguları parametreli (`?`) çalışır; `executescript()` hiçbir yerde kullanılmaz.
- **Veri Minimizasyonu:** Ham tam e-posta/SMS gövdeleri `analyses` veya `incidents` tablolarında saklanmaz; `content_sha256` özeti, PII maskeli kısa önizleme (`<= 140` karakter) ve yapısal analiz bulguları tutulur.

## 2. WAL Uyumlu Doğrulanabilir Yedekleme (SQLite Online Backup API)
Migration çalıştırılmadan önce mevcut veritabanı `shutil.copy2` yerine `sqlite3.Connection.backup()` API'si ile `soc_logs.sqlite3.pre_v2_<YYYYMMDD_HHMMSS>.bak` konumuna yedeklenir ve şu 4 kontrol doğrulanır:
1. Yedek dosya boyutu `> 0` bayt
2. Yedek dosyanın `SHA-256` özeti hesaplanır
3. Yedek salt okunur açılarak `PRAGMA integrity_check == [("ok",)]` doğrulanır
4. Kaynak ve yedek arasındaki tüm kullanıcı tablo kayıt sayıları (`COUNT(*)`) birebir eşleşir

## 3. Migration Sürümleri ve İdempotans
`schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL, checksum TEXT NOT NULL)` tablosu her migration'ın sürümünü ve SHA-256 checksum değerini saklar.

| Sürüm | Ad | Açıklama |
|---:|---|---|
| `1` | `m001_initial_v2_schema` | 10 çekirdek tablo ve indeksleri oluşturur; mevcut `allowlist` tablosu varsa `PRAGMA table_info(allowlist)` ile şemasını doğrulayıp isim çakışması olmadan kayıtları korur. |
| `2` | `m002_legacy_v1_import` | Mevcut `analysis_logs` ve `message_alerts` kayıtlarını `analyses` ve `incidents` tablolarına aktarır; `COUNT(*)` eşitliğini ve `allowlist` kayıt sayısının değişmediğini doğrulamadan `COMMIT` yapmaz. Eski v1 tablolarını silmez. |

### Transaction & Geri Dönüş (Rollback)
- Runner bağlantıyı `isolation_level=None` ile açar ve her migration'ı açık `BEGIN IMMEDIATE` → tekil `execute()` → `COMMIT` bloğunda yürütür.
- Herhangi bir hata veya kayıt sayısı uyuşmazlığında açık `ROLLBACK` yapılır; `schema_migrations` satırı yazılmadığı için yarım kalan migration sonrasında güvenli yeniden başlatma mümkündür.
- Aynı sürüm farklı checksum ile gelirse `DatabaseMigrationError` fırlatılır.

## 4. Tablolar ve İndeksler
1. `analyses`: `id (PK)`, `created_at`, `source_type`, `source_label`, `content_sha256`, `redacted_preview`, `risk_score`, `risk_level`, `legacy_status`, `analysis_method`, `findings_json`, `legacy_id (UNIQUE)` — İndeksler: `idx_analyses_created_at`, `idx_analyses_sha256`, `idx_analyses_risk_level`
2. `incidents`: `id (PK)`, `created_at`, `updated_at`, `analysis_id (FK -> analyses)`, `source`, `risk_level`, `risk_score`, `status`, `summary`, `analyst_notes`, `related_ids_json`, `legacy_alert_id (UNIQUE)` — İndeksler: `idx_incidents_status`, `idx_incidents_created_at`, `idx_incidents_risk_level`
3. `indicators`: `id (PK)`, `ioc_type`, `value_norm`, `first_seen`, `last_seen`, `seen_count`, `max_risk_level`, `UNIQUE(ioc_type, value_norm)` — İndeksler: `idx_indicators_type_value`, `idx_indicators_last_seen`
4. `indicator_observations`: `id (PK)`, `indicator_id (FK -> indicators)`, `analysis_id (FK -> analyses)`, `incident_id (FK -> incidents)`, `observed_at`, `context_json` — İndeksler: `idx_obs_indicator`, `idx_obs_analysis`, `idx_obs_incident`
5. `cve_records`: `cve_id (PK)`, `published`, `modified`, `cvss_score`, `cvss_severity`, `cvss_version`, `kev_listed`, `kev_due_date`, `description`, `affected_cpes_json`, `turkish_summary_json`, `cached_at` — İndeksler: `idx_cve_kev`, `idx_cve_published`, `idx_cve_cached_at`
6. `system_inventory`: `id (PK)`, `snapshot_id`, `captured_at`, `software_name`, `version`, `publisher`, `source` — İndeksler: `idx_inventory_snapshot`, `idx_inventory_name`
7. `email_scans`: `id (PK)`, `scanned_at`, `folder`, `uid_key (UNIQUE)`, `sender_domain`, `subject_preview`, `analysis_id (FK -> analyses)`, `allowlisted` — İndeksler: `idx_email_scans_uid`, `idx_email_scans_date`
8. `allowlist`: `id (PK)`, `entry (UNIQUE)`, `created_at` — İndeks: `idx_allowlist_entry`
9. `audit_logs`: `id (PK)`, `created_at`, `actor`, `action`, `target_type`, `target_id`, `details_json` — İndeksler: `idx_audit_created_at`, `idx_audit_target`
10. `settings`: `key (PK)`, `value_json`, `updated_at`
