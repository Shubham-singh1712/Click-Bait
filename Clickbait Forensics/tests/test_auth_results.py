"""Unit tests for HeaderAnalyzer and Authentication-Results parsing."""

import email
import email.policy
from clickbait_forensics.models.email_evidence import AuthStatus
from clickbait_forensics.parser.header_analyzer import HeaderAnalyzer


def test_auth_results_pass():
    raw_email = b"""Authentication-Results: mx.google.com;
 spf=pass (google.com: domain of support@legit.com designates 209.85.220.41 as permitted sender) smtp.mailfrom=support@legit.com;
 dkim=pass header.i=@legit.com header.s=20230601 header.b=AbCdEf;
 dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=legit.com
From: Legit Support <support@legit.com>
Subject: Legitimate Notification

Hello user.
"""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    auth = HeaderAnalyzer.parse_authentication_results(msg)

    assert len(auth.spf) > 0
    assert auth.spf[0].status == AuthStatus.PASS
    assert auth.spf[0].sender_ip == "209.85.220.41"

    assert len(auth.dkim) > 0
    assert auth.dkim[0].status == AuthStatus.PASS
    assert auth.dkim[0].domain == "legit.com"

    assert auth.dmarc is not None
    assert auth.dmarc.status == AuthStatus.PASS


def test_auth_results_fail_and_softfail():
    raw_email = b"""Authentication-Results: mx.google.com;
 spf=fail (google.com: domain of spoof@victim.org does not designate 185.220.101.5 as permitted sender) smtp.mailfrom=spoof@victim.org;
 dkim=fail (bad signature) header.i=@victim.org;
 dmarc=fail (p=REJECT action=reject) header.from=victim.org
From: Victim Org <spoof@victim.org>
Subject: Spoofed Security Alert

This is a spoofed message.
"""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    auth = HeaderAnalyzer.parse_authentication_results(msg)

    assert auth.spf[0].status == AuthStatus.FAIL
    assert auth.spf[0].sender_ip == "185.220.101.5"
    assert auth.dkim[0].status == AuthStatus.FAIL
    assert auth.dmarc.status == AuthStatus.FAIL
    assert auth.dmarc.action == "reject"


def test_fallback_received_spf():
    raw_email = b"""Received-SPF: pass (client-ip=198.51.100.25; envelope-from=newsletter@service.com)
From: service@service.com
Subject: Weekly Newsletter

Content here.
"""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    auth = HeaderAnalyzer.parse_authentication_results(msg)

    assert len(auth.spf) == 1
    assert auth.spf[0].status == AuthStatus.PASS
    assert auth.spf[0].sender_ip == "198.51.100.25"


def test_missing_authentication_headers():
    raw_email = b"""From: user@domain.com
Subject: No auth headers

Plain message.
"""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    auth = HeaderAnalyzer.parse_authentication_results(msg)

    assert len(auth.spf) == 0
    assert len(auth.dkim) == 0
    assert auth.dmarc is None
