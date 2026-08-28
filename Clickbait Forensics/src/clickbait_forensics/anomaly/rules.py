"""Deterministic anomaly detection rules for geolocation and infrastructure analysis."""

from typing import List, Optional, Dict, Any

from clickbait_forensics.models.email_evidence import ParsedEmailEvidence
from clickbait_forensics.models.geoip import EnrichedIPRecord
from clickbait_forensics.models.anomalies import (
    AnomalyIndicator,
    AnomalySeverity,
    AnomalyConfidence,
)


# Known institutional email domains and their expected countries/ASNs
# This serves as a baseline; the real system will use a configurable registry
KNOWN_INSTITUTIONAL_DOMAINS: Dict[str, Dict[str, Any]] = {
    "sbi.co.in": {"expected_countries": ["IN"], "org_name": "State Bank of India"},
    "icicibank.com": {"expected_countries": ["IN"], "org_name": "ICICI Bank"},
    "hdfcbank.com": {"expected_countries": ["IN"], "org_name": "HDFC Bank"},
    "rbi.org.in": {"expected_countries": ["IN"], "org_name": "Reserve Bank of India"},
    "gov.in": {"expected_countries": ["IN"], "org_name": "Government of India"},
    "nic.in": {"expected_countries": ["IN"], "org_name": "National Informatics Centre"},
    "irctc.co.in": {"expected_countries": ["IN"], "org_name": "IRCTC"},
}


class AnomalyRules:
    """Deterministic, explainable anomaly detection rules.

    Every rule produces structured evidence with FACT, INFERENCE, and LIMITATION.
    No rule alone proves malicious intent.
    """

    @staticmethod
    def check_reply_to_mismatch(evidence: ParsedEmailEvidence) -> Optional[AnomalyIndicator]:
        """Detects Reply-To domain differing from From domain."""
        if not evidence.reply_to_domain or not evidence.from_domain:
            return None

        if evidence.reply_to_domain.lower() != evidence.from_domain.lower():
            return AnomalyIndicator(
                code="REPLY_TO_MISMATCH",
                title="Reply-To Domain Mismatch",
                severity=AnomalySeverity.MEDIUM,
                confidence=AnomalyConfidence.HIGH,
                fact=f"From domain is '{evidence.from_domain}' but Reply-To domain is '{evidence.reply_to_domain}'.",
                inference="Replies to this email would be directed to a different domain than the claimed sender.",
                limitations=[
                    "Legitimate organizations sometimes use separate reply-handling domains (e.g., ticketing systems, CRM platforms).",
                    "Marketing emails often use different Reply-To addresses for tracking.",
                ],
                context_data={
                    "from_domain": evidence.from_domain,
                    "reply_to_domain": evidence.reply_to_domain,
                },
            )
        return None

    @staticmethod
    def check_return_path_mismatch(evidence: ParsedEmailEvidence) -> Optional[AnomalyIndicator]:
        """Detects Return-Path domain differing from From domain."""
        if not evidence.return_path_domain or not evidence.from_domain:
            return None

        if evidence.return_path_domain.lower() != evidence.from_domain.lower():
            return AnomalyIndicator(
                code="RETURN_PATH_MISMATCH",
                title="Return-Path Domain Mismatch",
                severity=AnomalySeverity.LOW,
                confidence=AnomalyConfidence.MEDIUM,
                fact=f"From domain is '{evidence.from_domain}' but Return-Path is '{evidence.return_path_domain}'.",
                inference="Bounce notifications would be sent to a different domain than the claimed sender.",
                limitations=[
                    "Third-party email services (SendGrid, Mailgun, SES) routinely set different Return-Path domains.",
                    "This is common in legitimate transactional and marketing email flows.",
                ],
                context_data={
                    "from_domain": evidence.from_domain,
                    "return_path_domain": evidence.return_path_domain,
                },
            )
        return None

    @staticmethod
    def check_auth_failures(evidence: ParsedEmailEvidence) -> List[AnomalyIndicator]:
        """Detects SPF, DKIM, and DMARC failures."""
        indicators: List[AnomalyIndicator] = []
        auth = evidence.authentication

        from clickbait_forensics.models.email_evidence import AuthStatus

        # SPF failure
        if auth.spf:
            for spf in auth.spf:
                if spf.status in (AuthStatus.FAIL, AuthStatus.SOFTFAIL):
                    sev = AnomalySeverity.HIGH if spf.status == AuthStatus.FAIL else AnomalySeverity.MEDIUM
                    indicators.append(AnomalyIndicator(
                        code="SPF_FAILURE",
                        title=f"SPF {spf.status.value.upper()}",
                        severity=sev,
                        confidence=AnomalyConfidence.HIGH,
                        fact=f"SPF evaluation returned {spf.status.value} for sender IP {spf.sender_ip or 'unknown'} claiming domain '{spf.domain or evidence.from_domain}'.",
                        inference="The sending IP is not authorized by the domain's SPF DNS record to send email on behalf of this domain.",
                        limitations=[
                            "SPF failures can occur with legitimate forwarded email.",
                            "Mailing lists and auto-forwarding services may break SPF alignment.",
                        ],
                        context_data={"status": spf.status.value, "sender_ip": spf.sender_ip, "domain": spf.domain},
                    ))

        # DKIM failure
        if auth.dkim:
            for dkim in auth.dkim:
                if dkim.status == AuthStatus.FAIL:
                    indicators.append(AnomalyIndicator(
                        code="DKIM_FAILURE",
                        title="DKIM Signature FAIL",
                        severity=AnomalySeverity.HIGH,
                        confidence=AnomalyConfidence.HIGH,
                        fact=f"DKIM signature verification failed for domain '{dkim.domain or 'unknown'}'.",
                        inference="The email content or headers were modified in transit, or the DKIM signature was forged.",
                        limitations=[
                            "Some mailing list managers modify headers or body content, breaking DKIM signatures.",
                        ],
                        context_data={"status": dkim.status.value, "domain": dkim.domain},
                    ))

        # DMARC failure
        if auth.dmarc and auth.dmarc.status == AuthStatus.FAIL:
            indicators.append(AnomalyIndicator(
                code="DMARC_FAILURE",
                title="DMARC Policy FAIL",
                severity=AnomalySeverity.HIGH,
                confidence=AnomalyConfidence.HIGH,
                fact=f"DMARC evaluation failed for domain '{auth.dmarc.domain or evidence.from_domain}'. Policy: {auth.dmarc.policy or 'unknown'}, Action: {auth.dmarc.action or 'unknown'}.",
                inference="Neither SPF nor DKIM passed in alignment with the From domain, violating the domain's published DMARC policy.",
                limitations=[
                    "DMARC failures combined with SPF and DKIM failures are a strong but not conclusive indicator of spoofing.",
                ],
                context_data={"status": auth.dmarc.status.value, "policy": auth.dmarc.policy, "action": auth.dmarc.action},
            ))

        return indicators

    @staticmethod
    def check_geo_location_anomaly(
        evidence: ParsedEmailEvidence,
        enriched_ips: Dict[str, EnrichedIPRecord],
    ) -> List[AnomalyIndicator]:
        """Compares claimed sender domain against observed sending infrastructure location."""
        indicators: List[AnomalyIndicator] = []
        from_domain = (evidence.from_domain or "").lower()

        # Find matching institutional context
        domain_context = None
        for known_domain, ctx in KNOWN_INSTITUTIONAL_DOMAINS.items():
            if from_domain == known_domain or from_domain.endswith("." + known_domain):
                domain_context = ctx
                break

        if not domain_context:
            return indicators

        expected_countries = domain_context.get("expected_countries", [])
        org_name = domain_context.get("org_name", from_domain)

        for ip_str, enriched in enriched_ips.items():
            if not enriched.geo or not enriched.geo.country_code:
                continue

            actual_country = enriched.geo.country_code.upper()

            if actual_country not in [c.upper() for c in expected_countries]:
                sev = AnomalySeverity.HIGH
                conf = AnomalyConfidence.MEDIUM

                # Lower severity if it's a known cloud/relay provider
                if enriched.infrastructure.is_cloud_provider or enriched.infrastructure.is_known_mail_relay:
                    sev = AnomalySeverity.MEDIUM
                    conf = AnomalyConfidence.LOW

                limitations = [
                    f"{org_name} may legitimately use international cloud email providers or CDNs.",
                    "Geographic mismatch alone does NOT prove the email is malicious.",
                ]
                if enriched.infrastructure.is_cloud_provider:
                    limitations.append(
                        f"Sending infrastructure is hosted on {enriched.infrastructure.cloud_provider_name or 'a cloud provider'}, which operates globally."
                    )
                if enriched.infrastructure.is_known_mail_relay:
                    limitations.append(
                        f"Email was sent via {enriched.infrastructure.mail_relay_brand or 'a known mail relay service'}."
                    )

                indicators.append(AnomalyIndicator(
                    code="GEO_LOCATION_ANOMALY",
                    title="Sending Infrastructure Geographic Mismatch",
                    severity=sev,
                    confidence=conf,
                    fact=f"Email claims to be from {org_name} ({from_domain}), expected infrastructure in {', '.join(expected_countries)}. Sending IP {ip_str} resolves to {enriched.geo.country_name} ({actual_country}), AS{enriched.asn.asn if enriched.asn else 'unknown'}.",
                    inference=f"The sending infrastructure location ({actual_country}) differs from the expected institutional origin ({', '.join(expected_countries)}).",
                    limitations=limitations,
                    context_data={
                        "ip": ip_str,
                        "expected_countries": expected_countries,
                        "actual_country": actual_country,
                        "asn": enriched.asn.asn if enriched.asn else None,
                        "as_org": enriched.asn.as_org if enriched.asn else None,
                    },
                ))

        return indicators

    @staticmethod
    def check_suspicious_urls(evidence: ParsedEmailEvidence) -> List[AnomalyIndicator]:
        """Flags URLs with high-risk characteristics."""
        indicators: List[AnomalyIndicator] = []
        for url in evidence.urls:
            if url.is_ip_host:
                indicators.append(AnomalyIndicator(
                    code="URL_IP_HOST",
                    title="URL Uses Direct IP Address",
                    severity=AnomalySeverity.MEDIUM,
                    confidence=AnomalyConfidence.HIGH,
                    fact=f"Email body contains URL with direct IP host: {url.host}",
                    inference="Legitimate institutions rarely use raw IP addresses in links; this may indicate infrastructure designed to evade domain-based reputation checks.",
                    limitations=["Some internal or development URLs may legitimately use IP addresses."],
                    context_data={"url": url.raw_url, "host": url.host},
                ))
            if url.has_credentials:
                indicators.append(AnomalyIndicator(
                    code="URL_EMBEDDED_CREDENTIALS",
                    title="URL Contains Embedded Credentials",
                    severity=AnomalySeverity.HIGH,
                    confidence=AnomalyConfidence.HIGH,
                    fact=f"URL contains embedded username/password in the authority component.",
                    inference="URLs with embedded credentials are a known phishing technique to deceive users about the actual destination.",
                    limitations=["Extremely rare in legitimate communications."],
                    context_data={"url": url.raw_url},
                ))
        return indicators

    @staticmethod
    def check_dangerous_attachments(evidence: ParsedEmailEvidence) -> List[AnomalyIndicator]:
        """Flags executable or suspicious file attachments."""
        indicators: List[AnomalyIndicator] = []
        for att in evidence.attachments:
            if att.is_executable or att.is_suspicious_extension:
                indicators.append(AnomalyIndicator(
                    code="DANGEROUS_ATTACHMENT",
                    title=f"Suspicious Attachment: {att.filename}",
                    severity=AnomalySeverity.CRITICAL if att.is_executable else AnomalySeverity.HIGH,
                    confidence=AnomalyConfidence.HIGH,
                    fact=f"Email contains attachment '{att.filename}' ({att.content_type}, {att.size_bytes} bytes, SHA-256: {att.sha256_hash[:16]}...).",
                    inference="Executable or script file attachments are a primary malware delivery vector.",
                    limitations=["Some legitimate IT communications include executables (e.g., software patches), though this is increasingly rare."],
                    context_data={"filename": att.filename, "content_type": att.content_type, "sha256": att.sha256_hash},
                ))
        return indicators
