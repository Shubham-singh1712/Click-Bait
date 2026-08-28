"""Unit tests for Pydantic models in clickbait_forensics.models."""

from clickbait_forensics.models import (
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
    ForensicCase,
    OverallThreatLevel,
)


def test_auth_results_defaults():
    auth = AuthenticationResults()
    assert auth.spf == []
    assert auth.dkim == []
    assert auth.dmarc is None

    spf = SPFResult(status=AuthStatus.PASS, sender_ip="1.2.3.4", domain="example.com")
    assert spf.status == AuthStatus.PASS
    assert spf.sender_ip == "1.2.3.4"


def test_anomaly_indicator_structure():
    ind = AnomalyIndicator(
        code="GEO_ANOMALY_001",
        title="Unexpected Geolocation",
        severity=AnomalySeverity.HIGH,
        confidence=AnomalyConfidence.MEDIUM,
        fact="Observed IP is located in Russian Federation",
        inference="Potential foreign infrastructure unauthorized sender",
        limitations=["Sender could be using international cloud CDN or VPN relay"],
    )
    assert ind.code == "GEO_ANOMALY_001"
    assert len(ind.limitations) == 1
    assert ind.severity == AnomalySeverity.HIGH


def test_forensic_case_serialization():
    evidence = EvidenceRecord(
        case_id="CB-TEST-001",
        evidence_hash="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        size_bytes=1024,
        timestamp_utc="2026-08-25T12:00:00Z",
    )
    parsed = ParsedEmailEvidence(
        from_header="Test <test@example.com>",
        from_address="test@example.com",
        from_domain="example.com",
        subject="Urgent action required",
    )
    case = ForensicCase(
        case_id="CB-TEST-001",
        created_at_utc="2026-08-25T12:00:00Z",
        evidence_record=evidence,
        email_forensics=parsed,
        deterministic_threat_level=OverallThreatLevel.MEDIUM,
    )
    json_str = case.model_dump_json()
    assert "CB-TEST-001" in json_str
    assert "test@example.com" in json_str
    assert "MEDIUM" in json_str
