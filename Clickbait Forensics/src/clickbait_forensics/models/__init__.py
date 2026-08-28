"""Models namespace for CLICKBAIT-FORENSICS."""

from clickbait_forensics.models.email_evidence import (
    AuthStatus,
    SPFResult,
    DKIMResult,
    DMARCResult,
    AuthenticationResults,
    ReceivedHop,
    IPCandidate,
    IPCandidateConfidence,
    ExtractedURL,
    AttachmentMetadata,
    ParsedEmailEvidence,
)
from clickbait_forensics.models.geoip import (
    GeoIPRecord,
    ASNRecord,
    InfrastructureContext,
    EnrichedIPRecord,
)
from clickbait_forensics.models.anomalies import (
    AnomalySeverity,
    AnomalyConfidence,
    AnomalyIndicator,
    AnomalyReport,
)
from clickbait_forensics.models.provenance import (
    EvidenceRecord,
    ProvenanceReceipt,
    IntegrityVerificationResult,
)
from clickbait_forensics.models.forensic_case import (
    OverallThreatLevel,
    TimelineEvent,
    ForensicCase,
)

__all__ = [
    "AuthStatus",
    "SPFResult",
    "DKIMResult",
    "DMARCResult",
    "AuthenticationResults",
    "ReceivedHop",
    "IPCandidate",
    "IPCandidateConfidence",
    "ExtractedURL",
    "AttachmentMetadata",
    "ParsedEmailEvidence",
    "GeoIPRecord",
    "ASNRecord",
    "InfrastructureContext",
    "EnrichedIPRecord",
    "AnomalySeverity",
    "AnomalyConfidence",
    "AnomalyIndicator",
    "AnomalyReport",
    "EvidenceRecord",
    "ProvenanceReceipt",
    "IntegrityVerificationResult",
    "OverallThreatLevel",
    "TimelineEvent",
    "ForensicCase",
]
