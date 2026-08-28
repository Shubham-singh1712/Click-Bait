"""Unit tests for the Anomaly Engine and deterministic rules."""

from clickbait_forensics.anomaly.engine import AnomalyEngine
from clickbait_forensics.anomaly.rules import AnomalyRules
from clickbait_forensics.models.email_evidence import (
    ParsedEmailEvidence, AuthenticationResults, SPFResult, DKIMResult, DMARCResult,
    AuthStatus, ExtractedURL, AttachmentMetadata, IPCandidate, IPCandidateConfidence,
)
from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord, EnrichedIPRecord, InfrastructureContext
from clickbait_forensics.models.anomalies import AnomalySeverity


class TestReplyToMismatch:

    def test_mismatch_detected(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            reply_to_domain="sbi-alerts-verify.com",
        )
        result = AnomalyRules.check_reply_to_mismatch(evidence)
        assert result is not None
        assert result.code == "REPLY_TO_MISMATCH"
        assert result.severity == AnomalySeverity.MEDIUM
        assert "sbi-alerts-verify.com" in result.fact
        assert len(result.limitations) > 0

    def test_no_mismatch(self):
        evidence = ParsedEmailEvidence(from_domain="sbi.co.in", reply_to_domain="sbi.co.in")
        result = AnomalyRules.check_reply_to_mismatch(evidence)
        assert result is None

    def test_no_reply_to(self):
        evidence = ParsedEmailEvidence(from_domain="sbi.co.in")
        result = AnomalyRules.check_reply_to_mismatch(evidence)
        assert result is None


class TestReturnPathMismatch:

    def test_mismatch_detected(self):
        evidence = ParsedEmailEvidence(
            from_domain="icicibank.com",
            return_path_domain="bounce.sendgrid.net",
        )
        result = AnomalyRules.check_return_path_mismatch(evidence)
        assert result is not None
        assert result.code == "RETURN_PATH_MISMATCH"


class TestAuthFailures:

    def test_spf_fail_high_severity(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            authentication=AuthenticationResults(
                spf=[SPFResult(status=AuthStatus.FAIL, sender_ip="185.220.101.5", domain="sbi.co.in")],
            ),
        )
        indicators = AnomalyRules.check_auth_failures(evidence)
        assert len(indicators) == 1
        assert indicators[0].code == "SPF_FAILURE"
        assert indicators[0].severity == AnomalySeverity.HIGH

    def test_spf_softfail_medium_severity(self):
        evidence = ParsedEmailEvidence(
            from_domain="example.com",
            authentication=AuthenticationResults(
                spf=[SPFResult(status=AuthStatus.SOFTFAIL, sender_ip="1.2.3.4")],
            ),
        )
        indicators = AnomalyRules.check_auth_failures(evidence)
        assert len(indicators) == 1
        assert indicators[0].severity == AnomalySeverity.MEDIUM

    def test_dkim_fail(self):
        evidence = ParsedEmailEvidence(
            authentication=AuthenticationResults(
                dkim=[DKIMResult(status=AuthStatus.FAIL, domain="sbi.co.in")],
            ),
        )
        indicators = AnomalyRules.check_auth_failures(evidence)
        assert any(i.code == "DKIM_FAILURE" for i in indicators)

    def test_dmarc_fail(self):
        evidence = ParsedEmailEvidence(
            authentication=AuthenticationResults(
                dmarc=DMARCResult(status=AuthStatus.FAIL, domain="sbi.co.in", policy="reject"),
            ),
        )
        indicators = AnomalyRules.check_auth_failures(evidence)
        assert any(i.code == "DMARC_FAILURE" for i in indicators)

    def test_all_pass_no_anomalies(self):
        evidence = ParsedEmailEvidence(
            authentication=AuthenticationResults(
                spf=[SPFResult(status=AuthStatus.PASS)],
                dkim=[DKIMResult(status=AuthStatus.PASS)],
                dmarc=DMARCResult(status=AuthStatus.PASS),
            ),
        )
        indicators = AnomalyRules.check_auth_failures(evidence)
        assert len(indicators) == 0


class TestGeoLocationAnomaly:

    def test_indian_bank_from_russia_high_severity(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            ip_candidates=[IPCandidate(ip="185.220.101.5", hop_index=0, role="first_external_hop")],
        )
        enriched_ips = {
            "185.220.101.5": EnrichedIPRecord(
                ip="185.220.101.5", ip_version=4,
                geo=GeoIPRecord(ip="185.220.101.5", country_code="RU", country_name="Russian Federation"),
                asn=ASNRecord(asn=44152, as_org="HostingProvider LLC"),
                infrastructure=InfrastructureContext(),
                provider_source="mock", lookup_success=True,
            ),
        }
        indicators = AnomalyRules.check_geo_location_anomaly(evidence, enriched_ips)
        assert len(indicators) == 1
        assert indicators[0].code == "GEO_LOCATION_ANOMALY"
        assert indicators[0].severity == AnomalySeverity.HIGH
        assert "India" in indicators[0].fact or "IN" in indicators[0].fact

    def test_cloud_hosted_reduces_severity(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            ip_candidates=[IPCandidate(ip="54.239.28.85", hop_index=0, role="first_external_hop")],
        )
        enriched_ips = {
            "54.239.28.85": EnrichedIPRecord(
                ip="54.239.28.85", ip_version=4,
                geo=GeoIPRecord(ip="54.239.28.85", country_code="US", country_name="United States"),
                asn=ASNRecord(asn=16509, as_org="Amazon.com Inc."),
                infrastructure=InfrastructureContext(is_cloud_provider=True, cloud_provider_name="AWS"),
                provider_source="mock", lookup_success=True,
            ),
        }
        indicators = AnomalyRules.check_geo_location_anomaly(evidence, enriched_ips)
        assert len(indicators) == 1
        assert indicators[0].severity == AnomalySeverity.MEDIUM

    def test_matching_country_no_anomaly(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            ip_candidates=[IPCandidate(ip="14.140.120.10", hop_index=0, role="first_external_hop")],
        )
        enriched_ips = {
            "14.140.120.10": EnrichedIPRecord(
                ip="14.140.120.10", ip_version=4,
                geo=GeoIPRecord(ip="14.140.120.10", country_code="IN", country_name="India"),
                asn=ASNRecord(asn=9829, as_org="BSNL"),
                infrastructure=InfrastructureContext(),
                provider_source="mock", lookup_success=True,
            ),
        }
        indicators = AnomalyRules.check_geo_location_anomaly(evidence, enriched_ips)
        assert len(indicators) == 0


class TestSuspiciousURLs:

    def test_ip_host_url_flagged(self):
        evidence = ParsedEmailEvidence(
            urls=[ExtractedURL(raw_url="http://185.220.101.5/login", host="185.220.101.5", is_ip_host=True)],
        )
        indicators = AnomalyRules.check_suspicious_urls(evidence)
        assert any(i.code == "URL_IP_HOST" for i in indicators)

    def test_credential_url_flagged(self):
        evidence = ParsedEmailEvidence(
            urls=[ExtractedURL(raw_url="http://user:pass@evil.com/steal", host="evil.com", has_credentials=True)],
        )
        indicators = AnomalyRules.check_suspicious_urls(evidence)
        assert any(i.code == "URL_EMBEDDED_CREDENTIALS" for i in indicators)


class TestDangerousAttachments:

    def test_executable_flagged_critical(self):
        evidence = ParsedEmailEvidence(
            attachments=[AttachmentMetadata(
                filename="update.exe", content_type="application/x-msdownload",
                size_bytes=4096, sha256_hash="a" * 64, is_executable=True,
            )],
        )
        indicators = AnomalyRules.check_dangerous_attachments(evidence)
        assert len(indicators) == 1
        assert indicators[0].severity == AnomalySeverity.CRITICAL


class TestAnomalyEngine:

    def test_full_engine_aggregation(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            reply_to_domain="fake-sbi-alerts.com",
            authentication=AuthenticationResults(
                spf=[SPFResult(status=AuthStatus.FAIL, sender_ip="185.220.101.5", domain="sbi.co.in")],
            ),
            urls=[ExtractedURL(raw_url="http://185.220.101.5/login", host="185.220.101.5", is_ip_host=True)],
            attachments=[AttachmentMetadata(
                filename="statement.exe", content_type="application/x-msdownload",
                size_bytes=8192, sha256_hash="b" * 64, is_executable=True,
            )],
        )
        report = AnomalyEngine.evaluate(evidence)
        assert report.total_anomalies >= 3
        assert report.max_severity == AnomalySeverity.CRITICAL

    def test_clean_email_no_anomalies(self):
        evidence = ParsedEmailEvidence(
            from_domain="sbi.co.in",
            from_address="noreply@sbi.co.in",
            authentication=AuthenticationResults(
                spf=[SPFResult(status=AuthStatus.PASS)],
                dkim=[DKIMResult(status=AuthStatus.PASS)],
                dmarc=DMARCResult(status=AuthStatus.PASS),
            ),
        )
        report = AnomalyEngine.evaluate(evidence)
        assert report.total_anomalies == 0
        assert report.max_severity == AnomalySeverity.INFO
