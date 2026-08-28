"""Forensic case aggregator — builds unified immutable case records from all evidence layers."""

import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

from clickbait_forensics.models.email_evidence import ParsedEmailEvidence
from clickbait_forensics.models.geoip import EnrichedIPRecord
from clickbait_forensics.models.anomalies import AnomalyReport, AnomalySeverity
from clickbait_forensics.models.provenance import EvidenceRecord, ProvenanceReceipt
from clickbait_forensics.models.forensic_case import (
    ForensicCase,
    OverallThreatLevel,
    TimelineEvent,
)
from clickbait_forensics.provenance.hasher import EvidenceHasher
from clickbait_forensics.anomaly.engine import AnomalyEngine
from clickbait_forensics.geoip.base import GeoIPProvider


SEVERITY_TO_THREAT = {
    AnomalySeverity.INFO: OverallThreatLevel.INFORMATIONAL,
    AnomalySeverity.LOW: OverallThreatLevel.LOW,
    AnomalySeverity.MEDIUM: OverallThreatLevel.MEDIUM,
    AnomalySeverity.HIGH: OverallThreatLevel.HIGH,
    AnomalySeverity.CRITICAL: OverallThreatLevel.CRITICAL,
}


class ForensicAggregator:
    """Aggregates email forensics, GeoIP, anomaly analysis, and provenance into a unified ForensicCase."""

    def __init__(self, geoip_provider: Optional[GeoIPProvider] = None):
        self.geoip_provider = geoip_provider

    def build_case(
        self,
        raw_email: bytes,
        parsed_evidence: ParsedEmailEvidence,
        case_id: Optional[str] = None,
        ai_risk_assessment: Optional[Dict[str, Any]] = None,
        cryptographic_status: Optional[Dict[str, Any]] = None,
    ) -> ForensicCase:
        """Builds a complete forensic case from parsed evidence."""
        now_utc = datetime.now(timezone.utc).isoformat()
        case_id = case_id or f"CB-CASE-{uuid.uuid4().hex[:12].upper()}"

        # 1. Evidence hashing
        evidence_record = EvidenceHasher.create_evidence_record(
            raw_data=raw_email,
            case_id=case_id,
            content_type="message/rfc822",
        )

        # 2. GeoIP enrichment for all IP candidates
        enriched_ips: Dict[str, EnrichedIPRecord] = {}
        if self.geoip_provider:
            for candidate in parsed_evidence.ip_candidates:
                if candidate.ip not in enriched_ips:
                    enriched_ips[candidate.ip] = self.geoip_provider.lookup_ip(candidate.ip)

        # 3. Anomaly evaluation
        anomaly_report = AnomalyEngine.evaluate(parsed_evidence, enriched_ips)

        # 4. Determine threat level from anomaly max severity
        threat_level = SEVERITY_TO_THREAT.get(
            anomaly_report.max_severity, OverallThreatLevel.INFORMATIONAL
        )

        # 5. Build evidence timeline
        timeline = self._build_timeline(parsed_evidence, evidence_record, now_utc)

        # 6. Generate executive summary
        summary = self._generate_summary(parsed_evidence, anomaly_report, threat_level)

        return ForensicCase(
            case_id=case_id,
            created_at_utc=now_utc,
            evidence_record=evidence_record,
            email_forensics=parsed_evidence,
            enriched_ips=enriched_ips,
            anomaly_report=anomaly_report,
            ai_risk_assessment=ai_risk_assessment,
            cryptographic_status=cryptographic_status,
            deterministic_threat_level=threat_level,
            executive_summary=summary,
            evidence_timeline=timeline,
        )

    def _build_timeline(
        self, evidence: ParsedEmailEvidence, record: EvidenceRecord, analysis_time: str
    ) -> List[TimelineEvent]:
        timeline: List[TimelineEvent] = []

        # Add received chain hops
        for hop in evidence.received_chain:
            timeline.append(TimelineEvent(
                timestamp_iso=hop.timestamp_iso,
                event_type="RELAY_HOP",
                source=f"Hop #{hop.hop_index}",
                description=f"{'from ' + hop.from_host if hop.from_host else 'Unknown'} → {'by ' + hop.by_host if hop.by_host else 'Unknown'} (IP: {hop.from_ip or 'N/A'})",
                details={"hop_index": hop.hop_index, "from_ip": hop.from_ip, "by_host": hop.by_host},
            ))

        # Add email date
        if evidence.date_iso:
            timeline.append(TimelineEvent(
                timestamp_iso=evidence.date_iso,
                event_type="EMAIL_DATE",
                source="Date header",
                description=f"Email dated: {evidence.date_raw}",
            ))

        # Add analysis event
        timeline.append(TimelineEvent(
            timestamp_iso=analysis_time,
            event_type="ANALYSIS_GENERATED",
            source="CLICKBAIT-FORENSICS",
            description=f"Forensic analysis completed. Evidence hash: {record.evidence_hash[:16]}...",
            details={"evidence_hash": record.evidence_hash, "case_id": record.case_id},
        ))

        return timeline

    def _generate_summary(
        self,
        evidence: ParsedEmailEvidence,
        anomaly_report: AnomalyReport,
        threat_level: OverallThreatLevel,
    ) -> str:
        lines = [f"THREAT LEVEL: {threat_level.value}", ""]
        lines.append(f"Sender: {evidence.from_header}")
        lines.append(f"Subject: {evidence.subject}")

        if anomaly_report.total_anomalies == 0:
            lines.append("")
            lines.append("No deterministic anomalies detected.")
        else:
            lines.append(f"")
            lines.append(f"Evidence ({anomaly_report.total_anomalies} indicator(s)):")
            for ind in anomaly_report.indicators:
                lines.append(f"  [{ind.severity.value}] {ind.title}: {ind.fact}")

        lines.append("")
        lines.append("IMPORTANT: This assessment is based on deterministic header/infrastructure analysis only.")
        lines.append("No single indicator alone proves malicious intent.")
        return "\n".join(lines)
