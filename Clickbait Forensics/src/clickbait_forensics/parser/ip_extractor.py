"""Origin and sending IP candidate extraction and confidence scoring engine."""

import ipaddress
import re
from typing import List, Optional, Tuple
from email.message import EmailMessage

from clickbait_forensics.models.email_evidence import (
    ReceivedHop,
    IPCandidate,
    IPCandidateConfidence,
    AuthenticationResults,
)
from clickbait_forensics.parser.received_chain import is_internal_private_ip


class IPExtractor:
    """Extracts, categorizes, and scores origin/sending IP candidates from email headers."""

    ORIGINATING_IP_HEADERS = [
        "X-Originating-IP",
        "X-Sender-IP",
        "X-Real-IP",
        "X-Client-IP",
        "X-Authenticated-Sender-IP",
    ]

    IPV4_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    @classmethod
    def extract_candidates(
        cls,
        hops: List[ReceivedHop],
        auth_results: Optional[AuthenticationResults] = None,
        message: Optional[EmailMessage] = None,
    ) -> Tuple[List[IPCandidate], Optional[str], IPCandidateConfidence]:
        """Extracts candidate sending/origin IPs and selects the most reliable primary origin IP."""
        candidates: List[IPCandidate] = []
        seen_ips = set()

        # 1. Inspect custom X-Originating-IP style headers
        if message:
            for hdr_name in cls.ORIGINATING_IP_HEADERS:
                val = message.get(hdr_name)
                if val:
                    ip_match = cls.IPV4_PATTERN.search(str(val))
                    if ip_match:
                        ip_str = ip_match.group(0)
                        if ip_str not in seen_ips:
                            seen_ips.add(ip_str)
                            is_priv = cls._is_private_ip(ip_str)
                            conf = IPCandidateConfidence.LOW if is_priv else IPCandidateConfidence.MEDIUM
                            candidates.append(
                                IPCandidate(
                                    ip=ip_str,
                                    ip_version=4,
                                    hop_index=0,
                                    role="client_submission_header",
                                    confidence=conf,
                                    reasons=[f"Explicitly declared in {hdr_name} header."],
                                    limitations=[
                                        "Custom X-Originating headers are client/relay-controlled and unverified by receiving MTA."
                                    ],
                                )
                            )

        # 2. Corroborate with SPF sender IP (Authenticated by receiving boundary MTA)
        auth_spf_ip = None
        if auth_results and auth_results.spf:
            for spf_entry in auth_results.spf:
                if spf_entry.sender_ip:
                    auth_spf_ip = spf_entry.sender_ip
                    if auth_spf_ip not in seen_ips:
                        seen_ips.add(auth_spf_ip)
                        candidates.append(
                            IPCandidate(
                                ip=auth_spf_ip,
                                ip_version=6 if ":" in auth_spf_ip else 4,
                                hop_index=len(hops) - 1 if hops else 0,
                                role="authenticated_ingress_ip",
                                confidence=IPCandidateConfidence.HIGH,
                                reasons=["Authenticated sender IP recorded by receiving MTA during SPF evaluation."],
                                limitations=[
                                    "Identifies the connecting sending MTA gateway; does not identify individual mailbox user location."
                                ],
                            )
                        )

        # 3. Analyze Received hop chain
        for hop in hops:
            if not hop.from_ip or hop.from_ip in seen_ips:
                continue

            seen_ips.add(hop.from_ip)
            is_priv = hop.is_private_ip or hop.is_loopback
            ip_ver = 6 if ":" in hop.from_ip else 4

            if hop.hop_index == 0:
                conf = IPCandidateConfidence.LOW if is_priv else IPCandidateConfidence.MEDIUM
                role = "first_recorded_hop"
                reasons = ["Extracted from the earliest chronologically recorded Received: header (Hop 0)."]
                limitations = [
                    "Hop 0 was recorded by an upstream server outside the destination boundary and may be spoofed in open SMTP relays."
                ]
            elif hop.hop_index == len(hops) - 1:
                conf = IPCandidateConfidence.HIGH if not is_priv else IPCandidateConfidence.LOW
                role = "ingress_boundary_mta"
                reasons = ["Directly observed connecting peer IP by the receiving institutional mail server."]
                limitations = ["Represents the final relay MTA in the delivery route."]
            else:
                conf = IPCandidateConfidence.MEDIUM if not is_priv else IPCandidateConfidence.LOW
                role = "intermediate_relay"
                reasons = [f"Observed at intermediate delivery hop #{hop.hop_index}."]
                limitations = ["Transit relay; masks the original initiating client."]

            candidates.append(
                IPCandidate(
                    ip=hop.from_ip,
                    ip_version=ip_ver,
                    hop_index=hop.hop_index,
                    role=role,
                    confidence=conf,
                    reasons=reasons,
                    limitations=limitations,
                )
            )

        # 4. Determine Primary Origin IP
        primary_ip = None
        primary_conf = IPCandidateConfidence.LOW

        public_candidates = [c for c in candidates if not cls._is_private_ip(c.ip)]

        if public_candidates:
            high_conf = [c for c in public_candidates if c.confidence == IPCandidateConfidence.HIGH]
            if high_conf:
                primary_ip = high_conf[0].ip
                primary_conf = IPCandidateConfidence.HIGH
            else:
                primary_ip = public_candidates[0].ip
                primary_conf = public_candidates[0].confidence
        elif candidates:
            primary_ip = candidates[0].ip
            primary_conf = IPCandidateConfidence.LOW

        return candidates, primary_ip, primary_conf

    @staticmethod
    def _is_private_ip(ip_str: str) -> bool:
        """Checks if an IP string is strictly private (RFC 1918), loopback, or link-local."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return is_internal_private_ip(ip_obj)
        except ValueError:
            return True
