"""Unit tests for IPExtractor."""

import email
import email.policy
from clickbait_forensics.models.email_evidence import (
    ReceivedHop,
    IPCandidateConfidence,
    AuthenticationResults,
    SPFResult,
    AuthStatus,
)
from clickbait_forensics.parser.ip_extractor import IPExtractor


def test_ip_extraction_with_authenticated_spf_ingress():
    hops = [
        ReceivedHop(hop_index=0, from_ip="192.168.1.50", is_private_ip=True),
        ReceivedHop(hop_index=1, from_ip="185.220.101.5", is_private_ip=False),
    ]
    auth = AuthenticationResults(
        spf=[SPFResult(status=AuthStatus.FAIL, sender_ip="185.220.101.5")]
    )

    candidates, origin_ip, conf = IPExtractor.extract_candidates(hops=hops, auth_results=auth)

    assert origin_ip == "185.220.101.5"
    assert conf == IPCandidateConfidence.HIGH
    assert len(candidates) >= 2

    # Verify limitations are documented
    spf_candidate = [c for c in candidates if c.role == "authenticated_ingress_ip"][0]
    assert len(spf_candidate.limitations) > 0


def test_ip_extraction_custom_x_originating_header():
    raw_email = b"""X-Originating-IP: [203.0.113.195]
From: user@example.com
Subject: Test
"""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    candidates, origin_ip, conf = IPExtractor.extract_candidates(hops=[], auth_results=None, message=msg)

    assert origin_ip == "203.0.113.195"
    assert conf == IPCandidateConfidence.MEDIUM
    assert any("client_submission_header" in c.role for c in candidates)


def test_private_only_ips_downgraded():
    hops = [
        ReceivedHop(hop_index=0, from_ip="10.0.0.1", is_private_ip=True),
        ReceivedHop(hop_index=1, from_ip="192.168.1.1", is_private_ip=True),
    ]
    candidates, origin_ip, conf = IPExtractor.extract_candidates(hops=hops, auth_results=None)

    assert conf == IPCandidateConfidence.LOW
    assert origin_ip in {"10.0.0.1", "192.168.1.1"}
