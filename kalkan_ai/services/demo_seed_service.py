"""Deterministic, harmless demo data seeder for isolated temporary SQLite databases (PAKET 3B).

Strictly uses RFC 2606 reserved example domains, RFC 5737 TEST-NET IP addresses, and synthetic
hexadecimal SHA-256 digests so demo screens look realistic without real malicious artifacts.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from kalkan_ai.core.schemas import (
    AssociationOrigin,
    CveRecord,
    IncidentStatus,
    IocType,
    RiskLevel,
)
from kalkan_ai.database.connection import DatabaseManager
from kalkan_ai.database.repositories import (
    AnalysisRepository,
    CveRepository,
    EmailRepository,
    IncidentRepository,
    IocRepository,
    ThreatIntelRepository,
)

DEMO_DOMAIN_PHISH = "login-verify.evil.example"
DEMO_URL_PHISH = "https://login-verify.evil.example/sso/verify"
DEMO_DOMAIN_INVOICE = "billing-alert.test.example"
DEMO_URL_INVOICE = "https://billing-alert.test.example/invoice-2026"
DEMO_IP_PRIMARY = "198.51.100.42"
DEMO_IP_SECONDARY = "203.0.113.77"
DEMO_SHA256_ATTACHMENT = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
DEMO_ALLOWLIST_DOMAIN = "guvenli-bildirim.example"


@dataclass(frozen=True)
class DemoSeedSummary:
    """Summary counts of deterministic sample records written to the isolated demo database."""

    analyses_count: int
    incidents_count: int
    cves_count: int
    indicators_count: int
    feed_imports_count: int
    feed_entries_count: int
    enrichments_count: int
    audit_logs_count: int


class DemoSeedService:
    """Populates an isolated demo DatabaseManager with harmless RFC 2606 / RFC 5737 SOC records."""

    def __init__(self, db: DatabaseManager):
        self.db = db
        self.analysis_repo = AnalysisRepository(db)
        self.incident_repo = IncidentRepository(db)
        self.ioc_repo = IocRepository(db)
        self.cve_repo = CveRepository(db)
        self.email_repo = EmailRepository(db)
        self.threat_intel_repo = ThreatIntelRepository(db)

    def seed(self) -> DemoSeedSummary:
        """Seed all demo screens deterministically inside a single atomic transaction."""
        now = datetime.now(timezone.utc)
        ts_1 = (now - timedelta(minutes=18)).isoformat(timespec="seconds")
        ts_2 = (now - timedelta(hours=2)).isoformat(timespec="seconds")
        ts_3 = (now - timedelta(hours=5)).isoformat(timespec="seconds")
        ts_4 = (now - timedelta(hours=9)).isoformat(timespec="seconds")
        expires_future = (now + timedelta(days=7)).isoformat(timespec="seconds")

        with self.db.transaction():
            # 1. Sample Phishing / Analysis History (Critical, High, Medium, Safe)
            a1 = self.analysis_repo.create(
                analysis_id="ANL-DEMO-001",
                created_at=ts_1,
                source_type="email",
                source_label="Demo E-posta (INBOX)",
                raw_text_for_hash=(
                    f"Acil hesap doğrulama: kurumsal SSO parolanız 2 saat içinde sıfırlanacaktır. "
                    f"Doğrulama adresi: {DEMO_URL_PHISH} (kaynak IP: {DEMO_IP_PRIMARY}, CVE-2024-21413)"
                ),
                risk_score=92,
                risk_level=RiskLevel.CRITICAL,
                analysis_method="Hibrit (Ön Tarama + Demo)",
                findings={
                    "saldiri_kategorisi": "Kimlik Avı / Sahte SSO Doğrulama",
                    "tespit_edilen_taktikler": [
                        "Aciliyet ve hesap askıya alma baskısı",
                        "Şüpheli harici doğrulama bağlantısı (RFC 2606 demo)",
                        "Tekrarlayan tehdit göstergesi eşleşmesi",
                    ],
                    "teknik_analiz": (
                        f"Mesajda acil parola doğrulama baskısı ve {DEMO_DOMAIN_PHISH} adresine yönlendiren "
                        f"bağlantı tespit edildi. Kaynak IP ({DEMO_IP_PRIMARY}) çevrimdışı tehdit listesinde yer alıyor."
                    ),
                    "onerilen_aksiyon": "Bağlantıya tıklamayın; kullanıcı oturumlarını doğrulayın ve olayı inceleyin.",
                    "risk_breakdown": [
                        {"label": "Kimlik avı bağlantısı", "points": 42},
                        {"label": "Aciliyet baskısı", "points": 25},
                        {"label": "Tekrarlayan IOC eşleşmesi", "points": 25},
                    ],
                },
            )
            a2 = self.analysis_repo.create(
                analysis_id="ANL-DEMO-002",
                created_at=ts_2,
                source_type="eml",
                source_label="Demo .eml (fatura_2026.eml)",
                raw_text_for_hash=(
                    f"Gecikmiş fatura bildirimi: ödeme dekontu için {DEMO_URL_INVOICE} adresini açın. "
                    f"Ek dosya özeti: {DEMO_SHA256_ATTACHMENT} ({DEMO_IP_SECONDARY})"
                ),
                risk_score=76,
                risk_level=RiskLevel.HIGH,
                analysis_method="Ön Tarama (Demo)",
                findings={
                    "saldiri_kategorisi": "Sahte Fatura / Zararlı Ek Şüphesi",
                    "tespit_edilen_taktikler": [
                        "Finansal ödeme baskısı",
                        "Şüpheli fatura indirme bağlantısı",
                        "Çevrimdışı feed hash eşleşmesi",
                    ],
                    "teknik_analiz": (
                        f"E-posta ek özeti ve {DEMO_DOMAIN_INVOICE} bağlantısı yerel tehdit feed kayıtlarıyla eşleşti."
                    ),
                    "onerilen_aksiyon": "Göndericiyi kurum içi finans kanalından doğrulayın; eki açmayın.",
                    "risk_breakdown": [
                        {"label": "Sahte fatura kalıbı", "points": 36},
                        {"label": "Şüpheli alan adı ve ek", "points": 40},
                    ],
                },
            )
            a3 = self.analysis_repo.create(
                analysis_id="ANL-DEMO-003",
                created_at=ts_3,
                source_type="manual",
                source_label="Demo Manuel Mesaj",
                raw_text_for_hash="Kargo teslimat adresi doğrulaması için kısa bağlantıyı kontrol ediniz.",
                risk_score=48,
                risk_level=RiskLevel.MEDIUM,
                analysis_method="Ön Tarama (Demo)",
                findings={
                    "saldiri_kategorisi": "Şüpheli Kargo / SMS Oltalama",
                    "tespit_edilen_taktikler": ["Doğrulanmamış teslimat bildirimi"],
                    "teknik_analiz": "Orta riskli sosyal mühendislik ifadesi içeriyor; doğrulama önerilir.",
                    "onerilen_aksiyon": "Resmi kargo uygulamasından gönderi numarasını bağımsız doğrulayın.",
                    "risk_breakdown": [{"label": "Sosyal mühendislik kalıbı", "points": 48}],
                },
            )
            a4 = self.analysis_repo.create(
                analysis_id="ANL-DEMO-004",
                created_at=ts_4,
                source_type="manual",
                source_label="Demo Güvenli Bildirim",
                raw_text_for_hash="Haftalık planlı bakım duyurusu tamamlandı. Ek bir işlem gerekmemektedir.",
                risk_score=8,
                risk_level=RiskLevel.SAFE,
                analysis_method="Ön Tarama (Demo)",
                findings={
                    "saldiri_kategorisi": "Bilgilendirme (Güvenli)",
                    "tespit_edilen_taktikler": [],
                    "teknik_analiz": "Herhangi bir kimlik avı bağlantısı, baskı dili veya zararlı gösterge tespit edilmedi.",
                    "onerilen_aksiyon": "Ek aksiyon gerekmez.",
                    "risk_breakdown": [{"label": "Temel mesaj skoru", "points": 8}],
                },
            )

            # 2. Sample Incidents (NEW, INVESTIGATING, RESOLVED) + Notes, Tags, Tasks, Audit Logs
            inc1 = self.incident_repo.create(
                incident_id="INC-DEMO-001",
                analysis_id=a1.id,
                source="Demo E-posta (INBOX)",
                risk_score=92,
                risk_level=RiskLevel.CRITICAL,
                status=IncidentStatus.NEW,
                summary=f"Kritik kimlik avı girişimi: {DEMO_DOMAIN_PHISH} ve {DEMO_IP_PRIMARY}",
                analyst_notes="Demo: Triyaj bekliyor. Kullanıcı SSO oturumları kontrol edilmeli.",
                related_ids=["INC-DEMO-002"],
            )
            inc2 = self.incident_repo.create(
                incident_id="INC-DEMO-002",
                analysis_id=a2.id,
                source="Demo .eml (fatura_2026.eml)",
                risk_score=76,
                risk_level=RiskLevel.HIGH,
                status=IncidentStatus.INVESTIGATING,
                summary=f"Sahte fatura eki ve şüpheli alan adı: {DEMO_DOMAIN_INVOICE}",
                analyst_notes="Demo: Analist incelemesinde; ortak IP (198.51.100.42) korelasyonu saptandı.",
                related_ids=["INC-DEMO-001"],
            )
            inc3 = self.incident_repo.create(
                incident_id="INC-DEMO-003",
                analysis_id=a3.id,
                source="Demo Manuel Mesaj",
                risk_score=48,
                risk_level=RiskLevel.MEDIUM,
                status=IncidentStatus.RESOLVED,
                summary="Orta riskli kargo SMS bildirimi doğrulandı ve kapatıldı",
                analyst_notes="Demo: Kullanıcı bilgilendirildi, olay çözüldü olarak kapatıldı.",
            )

            self.incident_repo.add_tag(inc1.id, "demo-phishing", actor="demo_seeder")
            self.incident_repo.add_tag(inc1.id, "sso-lure", actor="demo_seeder")
            self.incident_repo.add_task(inc1.id, "Hedef alan adını yerel vekil günlüklerinde kontrol et", actor="demo_seeder")

            self.incident_repo.add_tag(inc2.id, "demo-invoice", actor="demo_seeder")
            self.incident_repo.add_task(inc2.id, "Gönderici SPF/DKIM doğrulamasını gözden geçir", actor="demo_seeder")

            self.incident_repo.add_tag(inc3.id, "demo-resolved", actor="demo_seeder")

            # PAKET 4F: Seed structured case tags & analyst notes inside isolated demo DB
            self.incident_repo.update_case_metadata(
                inc1.id,
                case_status="open",
                case_priority="critical",
                case_tags=["demo-phishing", "sso-lure"],
                actor="demo_seeder",
            )
            self.incident_repo.add_incident_note(
                inc1.id,
                "Demo ilk triyaj: Kullanıcı SSO oturumları ve gelen kutusu yönlendirme kuralları kontrol edilmeli.",
                author="demo_analyst",
            )
            self.incident_repo.update_case_metadata(
                inc2.id,
                case_status="investigating",
                case_priority="high",
                case_tags=["demo-invoice", "correlated-ip"],
                actor="demo_seeder",
            )
            self.incident_repo.add_incident_note(
                inc2.id,
                "Demo korelasyon notu: 198.51.100.42 adresi INC-DEMO-001 ile ortak gözlendi.",
                author="demo_analyst",
            )
            self.incident_repo.update_case_metadata(
                inc3.id,
                case_status="closed",
                case_priority="medium",
                case_tags=["demo-resolved"],
                actor="demo_seeder",
            )
            self.incident_repo.add_incident_note(
                inc3.id,
                "Demo kapanış notu: Kullanıcı bilgilendirildi, risk doğrulanıp kapatıldı.",
                author="demo_analyst",
            )

            # 3. Sample Local CVEs (including CISA KEV entries)
            cves = [
                CveRecord(
                    cve_id="CVE-2024-21413",
                    published="2024-02-13T18:15:00+00:00",
                    modified="2024-03-01T12:00:00+00:00",
                    cvss_score=9.8,
                    cvss_severity="CRITICAL",
                    cvss_version="3.1",
                    kev_listed=True,
                    kev_due_date="2024-03-05",
                    description=(
                        "Demo CVE kaydı: Microsoft Outlook Moniker Link uzaktan kod çalıştırma zafiyeti "
                        "(CISA KEV listesinde yer alır)."
                    ),
                    affected_cpes=[
                        {
                            "criteria": "cpe:2.3:a:microsoft:outlook:2019:*:*:*:*:*:*:*",
                            "vendor": "microsoft",
                            "product": "outlook",
                            "version": "2019",
                        }
                    ],
                    turkish_summary={
                        "ozet": "Outlook içinde özel bağlantılarla korumalı görünümün aşılmasına yol açan kritik zafiyet.",
                        "etki": "Uzaktan kod çalıştırma ve NTLM kimlik bilgisi sızıntısı riski.",
                        "oneri": "Güncel güvenlik yamalarını doğrulayın ve şüpheli e-posta bağlantılarını engelleyin.",
                    },
                ),
                CveRecord(
                    cve_id="CVE-2024-3094",
                    published="2024-03-29T17:15:00+00:00",
                    modified="2024-04-10T09:30:00+00:00",
                    cvss_score=10.0,
                    cvss_severity="CRITICAL",
                    cvss_version="3.1",
                    kev_listed=True,
                    kev_due_date="2024-04-19",
                    description=(
                        "Demo CVE kaydı: XZ Utils 5.6.0/5.6.1 tedarik zinciri arka kapı zafiyeti "
                        "(CISA KEV işaretli kritik kayıt)."
                    ),
                    affected_cpes=[
                        {
                            "criteria": "cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*",
                            "vendor": "tukaani",
                            "product": "xz",
                            "version": "5.6.0",
                        }
                    ],
                ),
                CveRecord(
                    cve_id="CVE-2025-0108",
                    published="2025-02-12T10:00:00+00:00",
                    modified="2025-02-15T14:20:00+00:00",
                    cvss_score=7.5,
                    cvss_severity="HIGH",
                    cvss_version="3.1",
                    kev_listed=False,
                    kev_due_date="",
                    description=(
                        "Demo CVE kaydı: Yönetim web arayüzünde kimlik doğrulama atlatma zafiyeti "
                        "(çevrimdışı önbellek örneği)."
                    ),
                    affected_cpes=[
                        {
                            "criteria": "cpe:2.3:a:example:web_gateway:10.2:*:*:*:*:*:*:*",
                            "vendor": "example",
                            "product": "web_gateway",
                            "version": "10.2",
                        }
                    ],
                ),
            ]
            self.cve_repo.upsert_many(cves)

            self.incident_repo.link_cve(
                incident_id=inc1.id,
                cve_id="CVE-2024-21413",
                relation_type="CVE_TEXT_MENTION",
                origin=AssociationOrigin.AUTO_DETECTED,
                evidence_summary="Demo e-posta içeriğinde CVE-2024-21413 referansı tespit edildi.",
                evidence_source="demo_seed",
                confidence=0.85,
            )

            # 4. Harmless RFC 2606 / RFC 5737 IOC Indicators & Observations
            ind_domain_phish = self.ioc_repo.record_observation(
                ioc_type=IocType.DOMAIN,
                value_norm=DEMO_DOMAIN_PHISH,
                analysis_id=a1.id,
                incident_id=inc1.id,
                risk_level=RiskLevel.CRITICAL,
                context={"source": "demo_seed"},
            )
            ind_url_phish = self.ioc_repo.record_observation(
                ioc_type=IocType.URL,
                value_norm=DEMO_URL_PHISH,
                analysis_id=a1.id,
                incident_id=inc1.id,
                risk_level=RiskLevel.CRITICAL,
                context={"source": "demo_seed"},
            )
            ind_ip_primary = self.ioc_repo.record_observation(
                ioc_type=IocType.IP,
                value_norm=DEMO_IP_PRIMARY,
                analysis_id=a1.id,
                incident_id=inc1.id,
                risk_level=RiskLevel.CRITICAL,
                context={"source": "demo_seed"},
            )
            # Second observation on primary IP to demonstrate recurring IOC correlation
            self.ioc_repo.record_observation(
                ioc_type=IocType.IP,
                value_norm=DEMO_IP_PRIMARY,
                analysis_id=a2.id,
                incident_id=inc2.id,
                risk_level=RiskLevel.HIGH,
                context={"source": "demo_seed"},
            )
            ind_domain_invoice = self.ioc_repo.record_observation(
                ioc_type=IocType.DOMAIN,
                value_norm=DEMO_DOMAIN_INVOICE,
                analysis_id=a2.id,
                incident_id=inc2.id,
                risk_level=RiskLevel.HIGH,
                context={"source": "demo_seed"},
            )
            ind_ip_secondary = self.ioc_repo.record_observation(
                ioc_type=IocType.IP,
                value_norm=DEMO_IP_SECONDARY,
                analysis_id=a2.id,
                incident_id=inc2.id,
                risk_level=RiskLevel.HIGH,
                context={"source": "demo_seed"},
            )
            ind_sha = self.ioc_repo.record_observation(
                ioc_type=IocType.SHA256,
                value_norm=DEMO_SHA256_ATTACHMENT,
                analysis_id=a2.id,
                incident_id=inc2.id,
                risk_level=RiskLevel.HIGH,
                context={"source": "demo_seed"},
            )

            self.incident_repo.link_indicator(
                incident_id=inc1.id,
                indicator_id=int(ind_domain_phish.id or 0),
                relation_type="IOC_OBSERVED",
                origin=AssociationOrigin.AUTO_DETECTED,
                evidence_summary="Kimlik avı bağlantısı hedef alan adı (RFC 2606 demo).",
                evidence_source="demo_seed",
                confidence=0.92,
            )
            self.incident_repo.link_indicator(
                incident_id=inc1.id,
                indicator_id=int(ind_ip_primary.id or 0),
                relation_type="IOC_OBSERVED",
                origin=AssociationOrigin.AUTO_DETECTED,
                evidence_summary="Tekrarlayan RFC 5737 test IP adresi.",
                evidence_source="demo_seed",
                confidence=0.90,
            )
            self.incident_repo.link_indicator(
                incident_id=inc2.id,
                indicator_id=int(ind_domain_invoice.id or 0),
                relation_type="IOC_OBSERVED",
                origin=AssociationOrigin.AUTO_DETECTED,
                evidence_summary="Sahte fatura bağlantısı alan adı (RFC 2606 demo).",
                evidence_source="demo_seed",
                confidence=0.84,
            )
            self.incident_repo.link_indicator(
                incident_id=inc2.id,
                indicator_id=int(ind_sha.id or 0),
                relation_type="IOC_OBSERVED",
                origin=AssociationOrigin.AUTO_DETECTED,
                evidence_summary="Sentetik demo ek dosya SHA-256 özeti.",
                evidence_source="demo_seed",
                confidence=0.88,
            )

            # 5. Offline Threat Feed Import & Entries
            feed_sha = hashlib.sha256(b"kalkan_ai_demo_offline_feed_v1").hexdigest()
            feed_imp = self.threat_intel_repo.create_feed_import(
                feed_name="demo_soc_threat_feed.csv",
                feed_format="CSV",
                file_sha256=feed_sha,
                record_count=4,
                skipped_count=0,
                imported_by="demo_seeder",
            )
            feed_id = int(feed_imp["id"])
            feed_rows = [
                (
                    int(ind_domain_phish.id or 0),
                    "MALICIOUS",
                    0.94,
                    "Demo çevrimdışı feed: kurumsal SSO oltalama kampanyası alan adı.",
                    ["phishing", "sso", "demo"],
                ),
                (
                    int(ind_ip_primary.id or 0),
                    "MALICIOUS",
                    0.89,
                    "Demo çevrimdışı feed: çoklu oltalama gönderimi ile ilişkili TEST-NET IP.",
                    ["c2-demo", "phishing"],
                ),
                (
                    int(ind_domain_invoice.id or 0),
                    "SUSPICIOUS",
                    0.78,
                    "Demo çevrimdışı feed: sahte fatura yönlendirme alan adı.",
                    ["invoice", "demo"],
                ),
                (
                    int(ind_sha.id or 0),
                    "MALICIOUS",
                    0.95,
                    "Demo çevrimdışı feed: sentetik zararlı ek dosya özeti.",
                    ["attachment", "malware-demo"],
                ),
            ]
            for ind_id, verdict, conf, summary, tags in feed_rows:
                self.threat_intel_repo.add_feed_entry(
                    feed_import_id=feed_id,
                    indicator_id=ind_id,
                    verdict=verdict,
                    confidence=conf,
                    summary=summary,
                    tags=tags,
                )

            # 6. Cached External Reputation Enrichments (no live network)
            self.threat_intel_repo.upsert_enrichment(
                indicator_id=int(ind_domain_phish.id or 0),
                source_key="virustotal",
                verdict="MALICIOUS",
                confidence=0.91,
                summary="Demo önbellek: 14/90 motor zararlı olarak işaretledi (simülasyon).",
                details={"malicious": 14, "suspicious": 3, "harmless": 73, "demo": True},
                expires_at=expires_future,
            )
            self.threat_intel_repo.upsert_enrichment(
                indicator_id=int(ind_ip_primary.id or 0),
                source_key="abuseipdb",
                verdict="MALICIOUS",
                confidence=0.87,
                summary="Demo önbellek: %87 kötüye kullanım güven skoru (simülasyon).",
                details={"abuse_confidence_score": 87, "total_reports": 42, "demo": True},
                expires_at=expires_future,
            )
            self.threat_intel_repo.upsert_enrichment(
                indicator_id=int(ind_ip_secondary.id or 0),
                source_key="virustotal",
                verdict="SUSPICIOUS",
                confidence=0.64,
                summary="Demo önbellek: 4/90 motor şüpheli olarak işaretledi (simülasyon).",
                details={"malicious": 1, "suspicious": 3, "harmless": 86, "demo": True},
                expires_at=expires_future,
            )

            # 7. Harmless Allowlist & Audit Logs
            self.email_repo.add_allowlist_entry(DEMO_ALLOWLIST_DOMAIN)
            self.analysis_repo.log_audit(
                action="demo_seed_initialized",
                actor="demo_seeder",
                target_type="database",
                target_id="demo",
                details={"analyses": 4, "incidents": 3, "cves": 3, "indicators": 6},
            )
            self.analysis_repo.log_audit(
                action="incident_created",
                actor="demo_seeder",
                target_type="incident",
                target_id=inc1.id,
                details={"status": inc1.status.value, "risk_score": inc1.risk_score},
            )
            self.analysis_repo.log_audit(
                action="incident_status_changed",
                actor="demo_seeder",
                target_type="incident",
                target_id=inc2.id,
                details={"from": "NEW", "to": "INVESTIGATING"},
            )
            self.analysis_repo.log_audit(
                action="incident_status_changed",
                actor="demo_seeder",
                target_type="incident",
                target_id=inc3.id,
                details={"from": "INVESTIGATING", "to": "RESOLVED"},
            )

        return DemoSeedSummary(
            analyses_count=4,
            incidents_count=3,
            cves_count=len(cves),
            indicators_count=6,
            feed_imports_count=1,
            feed_entries_count=len(feed_rows),
            enrichments_count=3,
            audit_logs_count=4,
        )


__all__ = [
    "DEMO_ALLOWLIST_DOMAIN",
    "DEMO_DOMAIN_INVOICE",
    "DEMO_DOMAIN_PHISH",
    "DEMO_IP_PRIMARY",
    "DEMO_IP_SECONDARY",
    "DEMO_SHA256_ATTACHMENT",
    "DEMO_URL_INVOICE",
    "DEMO_URL_PHISH",
    "DemoSeedService",
    "DemoSeedSummary",
]
