"""DTOs and service definitions for the main CLICKBAIT backend."""

from typing import Dict, Any, List
from pydantic import BaseModel, Field

from clickbait_forensics.models.forensic_case import ForensicCase


class CaseDTO(BaseModel):
    """Database-ready DTO for the cases table."""
    case_id: str
    evidence_hash: str
    timestamp_utc: str
    sender: str
    sender_domain: str
    subject: str
    threat_level: str
    anomaly_count: int
    max_severity: str


class CaseIOCDTO(BaseModel):
    """Database-ready DTO for extracted IOCs."""
    case_id: str
    ioc_type: str  # "url", "domain", "attachment_hash", "ip"
    ioc_value: str
    context: str = ""


class BackendDTOBuilder:
    """Converts ForensicCase into database-ready DTOs for the backend engineer."""

    @staticmethod
    def build_case_dto(case: ForensicCase) -> CaseDTO:
        return CaseDTO(
            case_id=case.case_id,
            evidence_hash=case.evidence_record.evidence_hash,
            timestamp_utc=case.created_at_utc,
            sender=case.email_forensics.from_address or "",
            sender_domain=case.email_forensics.from_domain or "",
            subject=case.email_forensics.subject,
            threat_level=case.deterministic_threat_level.value,
            anomaly_count=case.anomaly_report.total_anomalies,
            max_severity=case.anomaly_report.max_severity.value,
        )

    @staticmethod
    def build_ioc_dtos(case: ForensicCase) -> List[CaseIOCDTO]:
        iocs: List[CaseIOCDTO] = []
        e = case.email_forensics

        for url in e.urls:
            iocs.append(CaseIOCDTO(case_id=case.case_id, ioc_type="url", ioc_value=url.raw_url, context=url.host or ""))

        for domain in e.domains:
            iocs.append(CaseIOCDTO(case_id=case.case_id, ioc_type="domain", ioc_value=domain))

        for att in e.attachments:
            iocs.append(CaseIOCDTO(case_id=case.case_id, ioc_type="attachment_hash", ioc_value=att.sha256_hash, context=att.filename or ""))

        for candidate in e.ip_candidates:
            iocs.append(CaseIOCDTO(case_id=case.case_id, ioc_type="ip", ioc_value=candidate.ip, context=candidate.role))

        return iocs
