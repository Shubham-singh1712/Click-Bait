"""Anomaly evaluation engine aggregating all deterministic rules."""

from typing import Dict, List

from clickbait_forensics.models.email_evidence import ParsedEmailEvidence
from clickbait_forensics.models.geoip import EnrichedIPRecord
from clickbait_forensics.models.anomalies import (
    AnomalyIndicator,
    AnomalyReport,
    AnomalySeverity,
)
from clickbait_forensics.anomaly.rules import AnomalyRules


SEVERITY_ORDER = {
    AnomalySeverity.INFO: 0,
    AnomalySeverity.LOW: 1,
    AnomalySeverity.MEDIUM: 2,
    AnomalySeverity.HIGH: 3,
    AnomalySeverity.CRITICAL: 4,
}


class AnomalyEngine:
    """Runs all deterministic anomaly rules and produces an aggregated AnomalyReport."""

    @classmethod
    def evaluate(
        cls,
        evidence: ParsedEmailEvidence,
        enriched_ips: Dict[str, EnrichedIPRecord] = None,
    ) -> AnomalyReport:
        enriched_ips = enriched_ips or {}
        all_indicators: List[AnomalyIndicator] = []

        # Header mismatch checks
        reply_to = AnomalyRules.check_reply_to_mismatch(evidence)
        if reply_to:
            all_indicators.append(reply_to)

        return_path = AnomalyRules.check_return_path_mismatch(evidence)
        if return_path:
            all_indicators.append(return_path)

        # Auth failures
        all_indicators.extend(AnomalyRules.check_auth_failures(evidence))

        # Geo anomalies
        all_indicators.extend(AnomalyRules.check_geo_location_anomaly(evidence, enriched_ips))

        # URL anomalies
        all_indicators.extend(AnomalyRules.check_suspicious_urls(evidence))

        # Attachment anomalies
        all_indicators.extend(AnomalyRules.check_dangerous_attachments(evidence))

        # Determine max severity
        max_sev = AnomalySeverity.INFO
        for ind in all_indicators:
            if SEVERITY_ORDER.get(ind.severity, 0) > SEVERITY_ORDER.get(max_sev, 0):
                max_sev = ind.severity

        return AnomalyReport(
            total_anomalies=len(all_indicators),
            max_severity=max_sev,
            indicators=all_indicators,
        )
