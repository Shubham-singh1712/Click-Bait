"""Unit tests for EMLParser."""

import pytest
from clickbait_forensics.parser.eml_parser import EMLParser
from clickbait_forensics.config import ForensicsConfig
from clickbait_forensics.models.email_evidence import AuthStatus, IPCandidateConfidence


SAMPLE_LEGIT_EML = b"""Delivered-To: recipient@institution.edu
Received: by 2002:a05:6512:285:: with SMTP id l5csp123456
Authentication-Results: mx.google.com;
 spf=pass (google.com: domain of alert@institution.edu designates 209.85.220.41 as permitted sender) smtp.mailfrom=alert@institution.edu;
 dkim=pass header.i=@institution.edu;
 dmarc=pass header.from=institution.edu
From: Institution Alerts <alert@institution.edu>
Reply-To: alert@institution.edu
Return-Path: <alert@institution.edu>
To: recipient@institution.edu
Date: Tue, 25 Aug 2026 10:15:00 +0000
Subject: Semester Registration Open
Message-ID: <msg-20260825-01@institution.edu>
Content-Type: text/plain; charset="utf-8"

Dear Student,

Semester registration is now open at https://portal.institution.edu/register.
Please complete by next week.
"""

SAMPLE_PHISHING_EML = b"""Delivered-To: victim@company.com
Received: from fake-mta.host.net (fake-mta.host.net. [185.220.101.5])
        by mx.company.com with ESMTP id threat123;
        Tue, 25 Aug 2026 11:30:00 +0000
Authentication-Results: mx.company.com;
 spf=fail smtp.mailfrom=attacker@fake-host.net (sender IP is 185.220.101.5);
 dkim=fail;
 dmarc=fail action=none header.from=company.com
From: IT Helpdesk <admin@company.com>
Reply-To: credential-harvest@phish-gateway.xyz
Return-Path: <bounce@fake-host.net>
To: victim@company.com
Date: Tue, 25 Aug 2026 11:30:00 +0000
Subject: URGENT: Password Expiry Notification
Message-ID: <threat-99881@company.com>
Content-Type: multipart/mixed; boundary="BOUNDARY-12345"

--BOUNDARY-12345
Content-Type: text/html; charset="utf-8"

<p>Your password expires in 1 hour. Reset now: <a href="http://185.220.101.5/login.php">Click Here</a></p>

--BOUNDARY-12345
Content-Type: application/x-msdownload; name="VPN_Fix.exe"
Content-Disposition: attachment; filename="VPN_Fix.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
--BOUNDARY-12345--
"""


def test_parse_legit_email():
    parser = EMLParser()
    evidence = parser.parse(SAMPLE_LEGIT_EML)

    assert evidence.from_address == "alert@institution.edu"
    assert evidence.from_domain == "institution.edu"
    assert evidence.reply_to == "alert@institution.edu"
    assert evidence.subject == "Semester Registration Open"
    assert evidence.authentication.spf[0].status == AuthStatus.PASS
    assert evidence.authentication.dkim[0].status == AuthStatus.PASS
    assert evidence.authentication.dmarc.status == AuthStatus.PASS
    assert len(evidence.urls) == 1
    assert evidence.urls[0].registered_domain == "institution.edu"
    assert len(evidence.attachments) == 0
    assert evidence.origin_ip == "209.85.220.41"
    assert evidence.origin_ip_confidence == IPCandidateConfidence.HIGH


def test_parse_phishing_email_with_malicious_attachment_and_urls():
    parser = EMLParser()
    evidence = parser.parse(SAMPLE_PHISHING_EML)

    assert evidence.from_address == "admin@company.com"
    assert evidence.reply_to == "credential-harvest@phish-gateway.xyz"
    assert evidence.return_path == "bounce@fake-host.net"
    assert evidence.reply_to_domain == "phish-gateway.xyz"

    # Auth failures
    assert evidence.authentication.spf[0].status == AuthStatus.FAIL
    assert evidence.authentication.dkim[0].status == AuthStatus.FAIL
    assert evidence.authentication.dmarc.status == AuthStatus.FAIL

    # IP extraction
    assert evidence.origin_ip == "185.220.101.5"
    assert evidence.origin_ip_confidence == IPCandidateConfidence.HIGH
    assert len(evidence.received_chain) == 1
    assert evidence.received_chain[0].from_ip == "185.220.101.5"

    # URL detection
    assert len(evidence.urls) >= 1
    assert any(u.is_ip_host for u in evidence.urls)

    # Attachment detection
    assert len(evidence.attachments) == 1
    att = evidence.attachments[0]
    assert att.filename == "VPN_Fix.exe"
    assert att.is_executable is True
    assert att.is_suspicious_extension is True
    assert len(att.sha256_hash) == 64


def test_parse_malformed_empty_headers():
    parser = EMLParser()
    evidence = parser.parse(b"Subject: Empty Body Only\n\nJust text.")

    assert evidence.subject == "Empty Body Only"
    assert evidence.from_address is None
    assert evidence.authentication.spf == []
    assert evidence.has_html is False
    assert evidence.received_chain == []


def test_email_size_limit_exceeded():
    config = ForensicsConfig(max_email_size_bytes=100)
    parser = EMLParser(config=config)

    with pytest.raises(ValueError, match="exceeds maximum security limit"):
        parser.parse(b"A" * 105)
