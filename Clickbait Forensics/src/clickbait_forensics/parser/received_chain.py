"""Hop-by-hop Received header parser and relay chain validator."""

import re
import ipaddress
import email.utils
from datetime import timezone
from typing import List, Optional, Tuple
from email.message import EmailMessage

from clickbait_forensics.models.email_evidence import ReceivedHop


INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]


def is_internal_private_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    """Accurately checks if an IP belongs to RFC 1918, CGNAT, Loopback, or Link-Local."""
    return any(ip_obj in net for net in INTERNAL_NETWORKS)


class ReceivedChainParser:
    """Parses, normalizes, and classifies RFC 5321/5322 Received: header chains."""

    IPV4_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    BRACKETED_IP_PATTERN = re.compile(r'\[([a-fA-F0-9:.]+)\]|\((?:[^()]*?\b)?([a-fA-F0-9:.]+)\)')

    FROM_PATTERN = re.compile(r'(?:^|\s)from\s+([^\s(]+)(?:\s*\(([^)]+)\))?', re.IGNORECASE)
    BY_PATTERN = re.compile(r'(?:^|\s)by\s+([^\s(]+)(?:\s*\(([^)]+)\))?', re.IGNORECASE)
    WITH_PATTERN = re.compile(r'(?:^|\s)with\s+([^\s;]+)', re.IGNORECASE)
    FOR_PATTERN = re.compile(r'(?:^|\s)for\s+<([^>]+)>', re.IGNORECASE)
    ID_PATTERN = re.compile(r'(?:^|\s)id\s+([^\s;]+)', re.IGNORECASE)

    @classmethod
    def parse_chain(cls, message: EmailMessage) -> List[ReceivedHop]:
        """Extracts and orders Received: hops chronologically from Sender (Hop 0) to Recipient (Hop N)."""
        raw_received_headers = message.get_all("Received", [])
        if not raw_received_headers:
            return []

        chronological_headers = list(reversed(raw_received_headers))
        hops: List[ReceivedHop] = []

        for idx, raw_hdr in enumerate(chronological_headers):
            clean_str = " ".join(str(raw_hdr).split())
            hop = cls._parse_single_hop(idx, clean_str)
            hops.append(hop)

        return hops

    @classmethod
    def _parse_single_hop(cls, hop_index: int, raw_header: str) -> ReceivedHop:
        """Parses a single Received header line into a structured ReceivedHop object."""
        parts = raw_header.rsplit(";", 1)
        routing_clause = parts[0].strip()
        timestamp_raw = parts[1].strip() if len(parts) > 1 else None

        timestamp_iso = None
        if timestamp_raw:
            try:
                dt = email.utils.parsedate_to_datetime(timestamp_raw)
                if dt:
                    timestamp_iso = dt.astimezone(timezone.utc).isoformat()
            except Exception:
                pass

        from_host, from_ip = cls._extract_from_clause(routing_clause)
        by_host = cls._extract_by_clause(routing_clause)

        with_match = cls.WITH_PATTERN.search(routing_clause)
        with_protocol = with_match.group(1) if with_match else None

        for_match = cls.FOR_PATTERN.search(routing_clause)
        for_recipient = for_match.group(1) if for_match else None

        is_private = False
        is_loopback = False
        if from_ip:
            try:
                ip_obj = ipaddress.ip_address(from_ip)
                is_private = is_internal_private_ip(ip_obj)
                is_loopback = ip_obj.is_loopback
            except ValueError:
                pass

        return ReceivedHop(
            hop_index=hop_index,
            from_host=from_host,
            from_ip=from_ip,
            by_host=by_host,
            with_protocol=with_protocol,
            for_recipient=for_recipient,
            timestamp_raw=timestamp_raw,
            timestamp_iso=timestamp_iso,
            is_private_ip=is_private,
            is_loopback=is_loopback,
            is_trusted_hop=False,
            raw_hop_header=raw_header,
        )

    @classmethod
    def _extract_from_clause(cls, routing_clause: str) -> Tuple[Optional[str], Optional[str]]:
        """Extracts from_host and from_ip from the routing clause."""
        from_match = cls.FROM_PATTERN.search(routing_clause)
        from_host = None
        from_ip = None

        if from_match:
            from_host = from_match.group(1).strip()
            comment = from_match.group(2) or ""

            from_ip = cls._find_first_ip(comment)
            if not from_ip:
                from_ip = cls._find_first_ip(from_host)

        if not from_ip:
            by_idx = routing_clause.lower().find(" by ")
            subclause = routing_clause[:by_idx] if by_idx != -1 else routing_clause
            from_ip = cls._find_first_ip(subclause)

        return from_host, from_ip

    @classmethod
    def _extract_by_clause(cls, routing_clause: str) -> Optional[str]:
        """Extracts by_host from the routing clause."""
        by_match = cls.BY_PATTERN.search(routing_clause)
        if by_match:
            return by_match.group(1).strip()
        return None

    @classmethod
    def _find_first_ip(cls, text: str) -> Optional[str]:
        """Finds the first valid IPv4 or IPv6 in a text snippet."""
        if not text:
            return None

        # Check explicit bracketed IPs [x.x.x.x] or [2001:...]
        for m in cls.BRACKETED_IP_PATTERN.finditer(text):
            candidate = m.group(1) or m.group(2)
            if candidate:
                clean_cand = candidate.strip().rstrip(".")
                try:
                    ipaddress.ip_address(clean_cand)
                    return clean_cand
                except ValueError:
                    pass

        # Try standard IPv4 pattern
        v4_match = cls.IPV4_PATTERN.search(text)
        if v4_match:
            ip_str = v4_match.group(0)
            try:
                ipaddress.IPv4Address(ip_str)
                return ip_str
            except ValueError:
                pass

        # Tokenize by space to catch loose IPv6 strings
        tokens = re.split(r'[\s\(\)\[\]]+', text)
        for tok in tokens:
            cleaned = tok.strip(" ,;:[]()")
            if ":" in cleaned and len(cleaned) >= 2:
                try:
                    ipaddress.IPv6Address(cleaned)
                    return cleaned
                except ValueError:
                    pass

        return None
