"""Unified Forensic Case model aggregating all forensic intelligence layers."""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

from clickbait_forensics.models.email_evidence import ParsedEmailEvidence
from clickbait_forensics.models.geoip import EnrichedIPRecord
from clickbait_forensics.models.anomalies import AnomalyReport, AnomalySeverity
from clickbait_forensics.models.provenance import EvidenceRecord, ProvenanceReceipt


class OverallThreatLevel(str, Enum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TimelineEvent(BaseModel):
    timestamp_iso: Optional[str] = None
    event_type: str  # "HOPS_RELAY", "SUBMISSION", "ANALYSIS_GENERATED", "HASH_REGISTERED"
    source: str
    description: str
    details: Dict[str, Any] = Field(default_factory=dict)


class ForensicCase(BaseModel):
    """Complete, immutable forensic case record for an analyzed email communication."""

    case_id: str
    created_at_utc: str
    evidence_record: EvidenceRecord

    # Core Forensic Intelligence Layers
    email_forensics: ParsedEmailEvidence
    enriched_ips: Dict[str, EnrichedIPRecord] = Field(
        default_factory=dict,
        description="Lookup results for all identified origin & relay IP candidates",
    )
    anomaly_report: AnomalyReport = Field(default_factory=AnomalyReport)

    # Teammate Integration References
    ai_risk_assessment: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Attached assessment from teammate's AI Risk Engine (if available)",
    )
    cryptographic_status: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Attached signature/blockchain verification from teammate's crypto module",
    )
    provenance_receipt: Optional[ProvenanceReceipt] = None

    # Assessment & Timeline
    deterministic_threat_level: OverallThreatLevel = OverallThreatLevel.INFORMATIONAL
    executive_summary: str = ""
    evidence_timeline: List[TimelineEvent] = Field(default_factory=list)
    forensic_version: str = "0.1.0"
