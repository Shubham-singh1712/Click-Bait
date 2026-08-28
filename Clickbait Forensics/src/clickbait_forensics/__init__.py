"""CLICKBAIT-FORENSICS: AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform.

Module within the CLICKBAIT SIH 2026 platform.
"""

from clickbait_forensics.config import ForensicsConfig, DEFAULT_CONFIG
from clickbait_forensics.pipeline import ClickbaitForensicsPipeline
from clickbait_forensics.parser import EMLParser, HeaderAnalyzer, SafeURLExtractor
from clickbait_forensics.provenance import (
    EvidenceHasher,
    EvidenceProvenanceService,
    InMemoryProvenanceService,
)
from clickbait_forensics.models import (
    ParsedEmailEvidence,
    AuthenticationResults,
    SPFResult,
    DKIMResult,
    DMARCResult,
    ReceivedHop,
    IPCandidate,
    ExtractedURL,
    AttachmentMetadata,
    GeoIPRecord,
    ASNRecord,
    InfrastructureContext,
    EnrichedIPRecord,
    AnomalySeverity,
    AnomalyConfidence,
    AnomalyIndicator,
    AnomalyReport,
    EvidenceRecord,
    ProvenanceReceipt,
    IntegrityVerificationResult,
    OverallThreatLevel,
    TimelineEvent,
    ForensicCase,
)

__version__ = "0.1.0"

__all__ = [
    "ForensicsConfig",
    "DEFAULT_CONFIG",
    "EMLParser",
    "HeaderAnalyzer",
    "SafeURLExtractor",
    "EvidenceHasher",
    "EvidenceProvenanceService",
    "InMemoryProvenanceService",
    "ParsedEmailEvidence",
    "AuthenticationResults",
    "SPFResult",
    "DKIMResult",
    "DMARCResult",
    "ReceivedHop",
    "IPCandidate",
    "ExtractedURL",
    "AttachmentMetadata",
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
