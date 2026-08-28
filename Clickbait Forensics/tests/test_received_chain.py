"""Unit tests for ReceivedChainParser."""

import email
import email.policy
from clickbait_forensics.parser.received_chain import ReceivedChainParser


SAMPLE_MULTI_HOP_EMAIL = b"""Delivered-To: recipient@bank.com
Received: from mx2.bank.com (mx2.bank.com. [10.0.1.50])
        by internal-store.bank.com with SMTP id xyz123;
        Tue, 25 Aug 2026 12:05:00 +0000
Received: from mail-relay.partner.org (mail-relay.partner.org. [198.51.100.77])
        by mx2.bank.com with ESMTP id abc888;
        Tue, 25 Aug 2026 12:04:30 +0000
Received: from client-workstation.local (192.168.1.105)
        by mail-relay.partner.org with ESMTPSA id sub999;
        Tue, 25 Aug 2026 12:03:00 +0000
From: sender@partner.org
Subject: Multi-Hop Email
"""


def test_received_chain_chronological_ordering():
    msg = email.message_from_bytes(SAMPLE_MULTI_HOP_EMAIL, policy=email.policy.default)
    hops = ReceivedChainParser.parse_chain(msg)

    # 3 hops total
    assert len(hops) == 3

    # Hop 0 should be earliest (sender side: client-workstation.local)
    assert hops[0].hop_index == 0
    assert hops[0].from_ip == "192.168.1.105"
    assert hops[0].is_private_ip is True

    # Hop 1 should be intermediate external (198.51.100.77)
    assert hops[1].hop_index == 1
    assert hops[1].from_ip == "198.51.100.77"
    assert hops[1].is_private_ip is False

    # Hop 2 should be internal recipient delivery (10.0.1.50)
    assert hops[2].hop_index == 2
    assert hops[2].from_ip == "10.0.1.50"
    assert hops[2].is_private_ip is True


def test_received_chain_ipv6_handling():
    raw = b"""Received: from mail.cloud.net (mail.cloud.net [2607:f8b0:4003:c00::229])
        by mx.target.org with ESMTPS id 12345;
        Tue, 25 Aug 2026 12:00:00 +0000
Subject: IPv6 Test
"""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    hops = ReceivedChainParser.parse_chain(msg)

    assert len(hops) == 1
    assert hops[0].from_ip == "2607:f8b0:4003:c00::229"
    assert hops[0].is_private_ip is False


def test_empty_received_chain():
    raw = b"Subject: Direct Injection\n\nNo received headers."
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    hops = ReceivedChainParser.parse_chain(msg)
    assert hops == []
