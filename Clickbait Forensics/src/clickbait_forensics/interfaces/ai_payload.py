"""Structured evidence payload for the AI Risk Analysis Engine."""

from typing import Dict, Any, List, Optional

from clickbait_forensics.models.forensic_case import ForensicCase


class AIPayloadBuilder:
    """Builds the structured evidence JSON that feeds into the teammate's AI engine.

    This module does NOT contain any AI logic.
    It only formats forensic evidence for consumption by the AI risk pipeline.
    """

    @staticmethod
    def build(case: ForensicCase) -> Dict[str, Any]:
        e = case.email_forensics
        auth = e.authentication

        # SPF summary
        spf_data = []
        for spf in auth.spf:
            spf_data.append({"result": spf.status.value, "sender_ip": spf.sender_ip, "domain": spf.domain})

        # DKIM summary
        dkim_data = []
        for dkim in auth.dkim:
            dkim_data.append({"result": dkim.status.value, "domain": dkim.domain})

        # DMARC summary
        dmarc_data = None
        if auth.dmarc:
            dmarc_data = {"result": auth.dmarc.status.value, "policy": auth.dmarc.policy, "action": auth.dmarc.action}

        # Origin infrastructure
        origin_infra = None
        if e.origin_ip and e.origin_ip in case.enriched_ips:
            enriched = case.enriched_ips[e.origin_ip]
            origin_infra = {
                "ip": e.origin_ip,
                "confidence": e.origin_ip_confidence.value,
                "country": enriched.geo.country_code if enriched.geo else None,
                "city": enriched.geo.city if enriched.geo else None,
                "asn": enriched.asn.asn if enriched.asn else None,
                "as_org": enriched.asn.as_org if enriched.asn else None,
                "is_cloud": enriched.infrastructure.is_cloud_provider,
                "is_mail_relay": enriched.infrastructure.is_known_mail_relay,
                "is_vpn_proxy": enriched.infrastructure.is_vpn_or_proxy,
            }

        # Geo anomalies
        geo_anomalies = []
        for ind in case.anomaly_report.indicators:
            geo_anomalies.append({
                "code": ind.code,
                "severity": ind.severity.value,
                "confidence": ind.confidence.value,
                "fact": ind.fact,
                "inference": ind.inference,
                "limitations": ind.limitations,
            })

        return {
            "case_id": case.case_id,
            "evidence_hash": case.evidence_record.evidence_hash,
            "headers": {
                "from": e.from_header,
                "from_address": e.from_address,
                "from_domain": e.from_domain,
                "reply_to": e.reply_to,
                "reply_to_domain": e.reply_to_domain,
                "return_path": e.return_path,
                "return_path_domain": e.return_path_domain,
                "subject": e.subject,
                "date": e.date_iso,
                "message_id": e.message_id,
            },
            "authentication": {"spf": spf_data, "dkim": dkim_data, "dmarc": dmarc_data},
            "origin_infrastructure": origin_infra,
            "geo_anomalies": geo_anomalies,
            "extracted_iocs": {
                "domains": e.domains,
                "urls": [u.raw_url for u in e.urls],
                "urls_with_ip_host": [u.raw_url for u in e.urls if u.is_ip_host],
                "attachments": [{"filename": a.filename, "sha256": a.sha256_hash, "is_executable": a.is_executable} for a in e.attachments],
            },
            "body_preview": e.body_text_preview,
            "deterministic_threat_level": case.deterministic_threat_level.value,
        }
