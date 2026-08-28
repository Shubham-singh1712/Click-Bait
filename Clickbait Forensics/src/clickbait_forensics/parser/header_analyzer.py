"""Authentication-Results and header integrity analyzer."""

import re
from typing import List, Optional, Tuple
from email.message import EmailMessage

from clickbait_forensics.models.email_evidence import (
    AuthStatus,
    SPFResult,
    DKIMResult,
    DMARCResult,
    AuthenticationResults,
)


def _map_auth_status(raw_status: Optional[str]) -> AuthStatus:
    if not raw_status:
        return AuthStatus.UNKNOWN
    status = raw_status.strip().lower()
    if status == "pass":
        return AuthStatus.PASS
    elif status == "fail":
        return AuthStatus.FAIL
    elif status == "softfail":
        return AuthStatus.SOFTFAIL
    elif status == "neutral":
        return AuthStatus.NEUTRAL
    elif status == "none":
        return AuthStatus.NONE
    elif status == "temperror":
        return AuthStatus.TEMPERROR
    elif status == "permerror":
        return AuthStatus.PERMERROR
    return AuthStatus.UNKNOWN


class HeaderAnalyzer:
    """Parses email authentication headers (SPF, DKIM, DMARC) and analyzes alignment discrepancies."""

    # Robust regex patterns for Authentication-Results parsing (RFC 8601)
    SPF_CLAUSE_REGEX = re.compile(
        r'spf=(pass|fail|softfail|neutral|none|temperror|permerror)(.*?)(?:;|\s+(?:dkim|dmarc|arc|header\.)=|$)',
        re.IGNORECASE,
    )
    DKIM_CLAUSE_REGEX = re.compile(
        r'dkim=(pass|fail|neutral|none|temperror|permerror)(.*?)(?:;|\s+(?:spf|dmarc|arc|header\.)=|$)',
        re.IGNORECASE,
    )
    DMARC_CLAUSE_REGEX = re.compile(
        r'dmarc=(pass|fail|none|temperror|permerror)(.*?)(?:;|\s+(?:spf|dkim|arc|header\.)=|$)',
        re.IGNORECASE,
    )

    IPV4_EXTRACT_REGEX = re.compile(
        r'(?:designates\s+|sender\s+IP\s+is\s+|client-ip=|ip=|\()(\d{1,3}(?:\.\d{1,3}){3})',
        re.IGNORECASE,
    )

    @classmethod
    def parse_authentication_results(cls, message: EmailMessage) -> AuthenticationResults:
        """Extracts and parses all Authentication-Results or legacy Received-SPF headers."""
        auth_results_headers = message.get_all("Authentication-Results", [])
        arc_auth_results = message.get_all("ARC-Authentication-Results", [])

        all_auth_headers = list(auth_results_headers) + list(arc_auth_results)

        parsed_spf_list: List[SPFResult] = []
        parsed_dkim_list: List[DKIMResult] = []
        parsed_dmarc: Optional[DMARCResult] = None
        auth_serv_id = None
        raw_header_str = None

        if all_auth_headers:
            primary_header = str(all_auth_headers[0]).replace("\n", " ").replace("\r", " ")
            raw_header_str = primary_header

            if ";" in primary_header:
                auth_serv_id = primary_header.split(";")[0].strip()

            # Parse SPF entries
            for match in cls.SPF_CLAUSE_REGEX.finditer(primary_header):
                status_str = match.group(1)
                clause_body = match.group(2) or ""

                # Extract domain
                dom_match = re.search(r'(?:smtp\.(?:mailfrom|helo)=|identity=|domain of\s+)([a-zA-Z0-9.\-_@]+)', clause_body, re.IGNORECASE)
                domain = dom_match.group(1).lstrip("@") if dom_match else None

                # Extract IP
                ip_match = cls.IPV4_EXTRACT_REGEX.search(clause_body)
                if not ip_match:
                    ip_match = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', clause_body)

                sender_ip = ip_match.group(1) if ip_match else None

                parsed_spf_list.append(
                    SPFResult(
                        status=_map_auth_status(status_str),
                        domain=domain,
                        sender_ip=sender_ip,
                        raw_details=match.group(0).strip(),
                    )
                )

            # Parse DKIM entries
            for match in cls.DKIM_CLAUSE_REGEX.finditer(primary_header):
                status_str = match.group(1)
                clause_body = match.group(2) or ""

                dom_match = re.search(r'(?:header\.(?:d|i)=|domain=)([a-zA-Z0-9.\-_@]+)', clause_body, re.IGNORECASE)
                domain = dom_match.group(1).lstrip("@") if dom_match else None

                sel_match = re.search(r'header\.s=([a-zA-Z0-9.\-_]+)', clause_body, re.IGNORECASE)
                selector = sel_match.group(1) if sel_match else None

                parsed_dkim_list.append(
                    DKIMResult(
                        status=_map_auth_status(status_str),
                        domain=domain,
                        selector=selector,
                        raw_details=match.group(0).strip(),
                    )
                )

            # Parse DMARC entries
            dmarc_match = cls.DMARC_CLAUSE_REGEX.search(primary_header)
            if dmarc_match:
                status_str = dmarc_match.group(1)
                clause_body = dmarc_match.group(2) or ""

                domain_match = re.search(r'header\.from=([a-zA-Z0-9.\-_@]+)', clause_body, re.IGNORECASE)
                domain = domain_match.group(1).lstrip("@") if domain_match else None

                action_match = re.search(r'action=([a-zA-Z]+)', clause_body, re.IGNORECASE)
                action = action_match.group(1).lower() if action_match else None

                policy_match = re.search(r'p=([a-zA-Z]+)', clause_body, re.IGNORECASE)
                policy = policy_match.group(1).lower() if policy_match else None

                parsed_dmarc = DMARCResult(
                    status=_map_auth_status(status_str),
                    domain=domain,
                    action=action,
                    policy=policy,
                    raw_details=dmarc_match.group(0).strip(),
                )

        # Fallback: Check Received-SPF if SPF was not found in Authentication-Results
        if not parsed_spf_list:
            received_spf_headers = message.get_all("Received-SPF", [])
            for spf_hdr in received_spf_headers:
                spf_str = str(spf_hdr).replace("\n", " ")
                status_match = re.match(r'^(pass|fail|softfail|neutral|none|temperror|permerror)', spf_str, re.IGNORECASE)
                if status_match:
                    status_str = status_match.group(1)
                    ip_match = cls.IPV4_EXTRACT_REGEX.search(spf_str)
                    if not ip_match:
                        ip_match = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', spf_str)
                    sender_ip = ip_match.group(1) if ip_match else None
                    parsed_spf_list.append(
                        SPFResult(
                            status=_map_auth_status(status_str),
                            sender_ip=sender_ip,
                            raw_details=spf_str.strip(),
                        )
                    )

        # If still no DMARC found, create a NONE record if auth headers existed
        if not parsed_dmarc and all_auth_headers:
            parsed_dmarc = DMARCResult(status=AuthStatus.NONE, raw_details="No DMARC record evaluated in header")

        return AuthenticationResults(
            spf=parsed_spf_list,
            dkim=parsed_dkim_list,
            dmarc=parsed_dmarc,
            auth_serv_id=auth_serv_id,
            raw_header=raw_header_str,
        )

    @staticmethod
    def extract_clean_email_and_domain(header_value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """Extracts clean email address and registered domain from standard RFC header (e.g. 'Name <user@domain.com>')."""
        if not header_value:
            return None, None

        match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', header_value)
        if match:
            email_addr = match.group(0).lower()
            domain = email_addr.split("@")[1]
            return email_addr, domain
        return None, None
