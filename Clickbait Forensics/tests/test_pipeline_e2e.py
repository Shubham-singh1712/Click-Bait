"""End-to-end integration tests for the CLICKBAIT-FORENSICS pipeline."""

import json

from clickbait_forensics.pipeline import ClickbaitForensicsPipeline
from clickbait_forensics.geoip.mock_provider import MockGeoIPProvider
from clickbait_forensics.forensic.report_generator import ReportGenerator


# ============================================================
# Test Email Fixtures
# ============================================================

PHISHING_EMAIL = b"""\
Return-Path: <attacker@evil-phish.com>
Received: from mail.evil-phish.com (185.220.101.5)
        by mx.google.com with ESMTP id abc123;
        Sat, 23 Aug 2026 10:00:00 -0700 (PDT)
Received: from localhost (127.0.0.1) by mail.evil-phish.com;
        Sat, 23 Aug 2026 09:59:50 -0700 (PDT)
Authentication-Results: mx.google.com;
       spf=fail (sender IP is 185.220.101.5) smtp.mailfrom=sbi.co.in;
       dkim=fail header.d=sbi.co.in;
       dmarc=fail (p=REJECT) header.from=sbi.co.in
From: SBI Alert <noreply@sbi.co.in>
Reply-To: verify-sbi@sbi-alerts-verify.com
To: victim@gmail.com
Subject: URGENT: Your SBI Account Will Be Suspended
Date: Sat, 23 Aug 2026 10:00:00 -0700
Message-ID: <fake-msg-id-1234@evil-phish.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY123"

--BOUNDARY123
Content-Type: text/plain; charset="utf-8"

Dear Customer,

Your State Bank of India account has been flagged for suspicious activity.
Click below to verify your identity immediately:

http://185.220.101.5/sbi-verify/login
http://sbi-update-security.xyz/verify

Failure to verify within 24 hours will result in permanent suspension.

SBI Security Team

--BOUNDARY123
Content-Type: application/x-msdownload; name="SBI_Security_Update.exe"
Content-Disposition: attachment; filename="SBI_Security_Update.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAA
--BOUNDARY123--
"""

LEGIT_EMAIL = b"""\
Return-Path: <noreply@sbi.co.in>
Received: from mailrelay.sbi.co.in (14.140.120.10)
        by mx.google.com with ESMTPS id xyz789;
        Fri, 22 Aug 2026 08:30:00 +0530 (IST)
Authentication-Results: mx.google.com;
       spf=pass (sender IP is 14.140.120.10) smtp.mailfrom=sbi.co.in;
       dkim=pass header.d=sbi.co.in;
       dmarc=pass (p=REJECT) header.from=sbi.co.in
From: SBI <noreply@sbi.co.in>
To: customer@gmail.com
Subject: Your Monthly Statement is Ready
Date: Fri, 22 Aug 2026 08:30:00 +0530
Message-ID: <genuine-msg-id-5678@sbi.co.in>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Dear Customer,

Your monthly account statement for July 2026 is now available on YONO SBI.

Login to YONO SBI to view your statement.

Regards,
State Bank of India
"""


class TestEndToEndPipeline:

    def setup_method(self):
        self.pipeline = ClickbaitForensicsPipeline(
            geoip_provider=MockGeoIPProvider()
        )

    def test_phishing_email_full_analysis(self):
        """E2E: Phishing email should produce HIGH/CRITICAL threat level."""
        case = self.pipeline.analyze(PHISHING_EMAIL, case_id="TEST-PHISH-001")

        assert case.case_id == "TEST-PHISH-001"
        assert case.evidence_record.evidence_hash  # SHA-256 present
        assert case.email_forensics.from_domain == "sbi.co.in"
        assert case.email_forensics.subject == "URGENT: Your SBI Account Will Be Suspended"

        # Auth failures detected
        assert case.anomaly_report.total_anomalies >= 3

        # Threat level should be HIGH or CRITICAL
        assert case.deterministic_threat_level.value in ("HIGH", "CRITICAL")

        # Executive summary present
        assert "THREAT LEVEL" in case.executive_summary

        # Evidence timeline populated
        assert len(case.evidence_timeline) >= 1

    def test_phishing_email_anomaly_details(self):
        """E2E: Verify specific anomaly codes are detected."""
        case = self.pipeline.analyze(PHISHING_EMAIL)

        codes = [i.code for i in case.anomaly_report.indicators]
        assert "REPLY_TO_MISMATCH" in codes
        assert "SPF_FAILURE" in codes

        # Every indicator has FACT, INFERENCE, and LIMITATION
        for ind in case.anomaly_report.indicators:
            assert ind.fact, f"Missing fact for {ind.code}"
            assert ind.inference, f"Missing inference for {ind.code}"
            assert len(ind.limitations) > 0, f"Missing limitations for {ind.code}"

    def test_legitimate_email_clean(self):
        """E2E: Legitimate email should produce INFORMATIONAL threat level."""
        case = self.pipeline.analyze(LEGIT_EMAIL, case_id="TEST-LEGIT-001")

        assert case.case_id == "TEST-LEGIT-001"
        assert case.email_forensics.from_domain == "sbi.co.in"

        # Should have zero or very few anomalies
        assert case.deterministic_threat_level.value in ("INFORMATIONAL", "LOW")

    def test_report_generation(self):
        """E2E: Report generator produces complete text report."""
        case = self.pipeline.analyze(PHISHING_EMAIL)

        report = self.pipeline.generate_report(case)
        assert "CLICKBAIT FORENSIC INTELLIGENCE REPORT" in report
        assert "THREAT ASSESSMENT" in report
        assert "EMAIL METADATA" in report
        assert "EMAIL AUTHENTICATION" in report
        assert "ANOMALY INDICATORS" in report
        assert "DISCLAIMER" in report

    def test_json_serialization(self):
        """E2E: Full case serializes cleanly to JSON."""
        case = self.pipeline.analyze(PHISHING_EMAIL)
        json_str = self.pipeline.generate_json(case)

        # Should parse without errors
        data = json.loads(json_str)
        assert data["case_id"]
        assert data["evidence_record"]["evidence_hash"]
        assert data["anomaly_report"]["total_anomalies"] >= 1

    def test_ai_payload_generation(self):
        """E2E: AI payload has all required fields."""
        case = self.pipeline.analyze(PHISHING_EMAIL)
        payload = self.pipeline.get_ai_payload(case)

        assert payload["case_id"]
        assert payload["evidence_hash"]
        assert payload["headers"]["from_domain"] == "sbi.co.in"
        assert isinstance(payload["geo_anomalies"], list)
        assert isinstance(payload["extracted_iocs"], dict)

    def test_backend_dto_generation(self):
        """E2E: Backend DTOs have correct structure."""
        case = self.pipeline.analyze(PHISHING_EMAIL)
        dtos = self.pipeline.get_backend_dtos(case)

        assert dtos["case"]["case_id"]
        assert dtos["case"]["sender_domain"] == "sbi.co.in"
        assert isinstance(dtos["iocs"], list)

    def test_blockchain_payload_generation(self):
        """E2E: Blockchain anchoring payload is minimal and correct."""
        case = self.pipeline.analyze(PHISHING_EMAIL)
        payload = self.pipeline.get_blockchain_payload(case)

        assert payload["case_id"]
        assert payload["evidence_hash"]
        assert payload["threat_level"] in ("HIGH", "CRITICAL")
        assert isinstance(payload["attachment_hashes"], list)

    def test_evidence_hash_determinism(self):
        """E2E: Same email always produces same evidence hash."""
        case1 = self.pipeline.analyze(PHISHING_EMAIL)
        case2 = self.pipeline.analyze(PHISHING_EMAIL)
        assert case1.evidence_record.evidence_hash == case2.evidence_record.evidence_hash
