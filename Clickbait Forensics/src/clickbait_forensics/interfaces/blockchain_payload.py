"""Blockchain anchoring payload for evidence immutability."""

from typing import Dict, Any

from clickbait_forensics.models.forensic_case import ForensicCase


class BlockchainPayloadBuilder:
    """Builds minimal anchoring payload for the blockchain engineer's smart contract.

    Contains ONLY what needs to be immutably timestamped:
    - Evidence hash (SHA-256 of raw email)
    - Case ID
    - Threat assessment summary
    - Key IOC hashes

    All detailed data stays in the database. Only integrity anchors go on-chain.
    """

    @staticmethod
    def build(case: ForensicCase) -> Dict[str, Any]:
        # Collect attachment hashes for on-chain IOC anchoring
        attachment_hashes = [
            {"filename": a.filename, "sha256": a.sha256_hash}
            for a in case.email_forensics.attachments
        ]

        return {
            "case_id": case.case_id,
            "evidence_hash": case.evidence_record.evidence_hash,
            "timestamp_utc": case.created_at_utc,
            "threat_level": case.deterministic_threat_level.value,
            "anomaly_count": case.anomaly_report.total_anomalies,
            "sender_domain": case.email_forensics.from_domain,
            "origin_ip": case.email_forensics.origin_ip,
            "attachment_hashes": attachment_hashes,
            "forensic_version": case.forensic_version,
        }
