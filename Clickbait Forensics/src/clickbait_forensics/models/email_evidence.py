"""Data models for parsed email forensics, headers, authentication, and extracted IOCs."""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class AuthStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    UNKNOWN = "unknown"


class SPFResult(BaseModel):
    status: AuthStatus = AuthStatus.UNKNOWN
    sender_ip: Optional[str] = None
    identity: Optional[str] = None  # mailfrom or helo
    domain: Optional[str] = None
    raw_details: Optional[str] = None


class DKIMResult(BaseModel):
    status: AuthStatus = AuthStatus.UNKNOWN
    domain: Optional[str] = None
    selector: Optional[str] = None
    raw_details: Optional[str] = None


class DMARCResult(BaseModel):
    status: AuthStatus = AuthStatus.UNKNOWN
    domain: Optional[str] = None
    action: Optional[str] = None  # none, quarantine, reject
    policy: Optional[str] = None  # p=
    raw_details: Optional[str] = None


class AuthenticationResults(BaseModel):
    spf: List[SPFResult] = Field(default_factory=list)
    dkim: List[DKIMResult] = Field(default_factory=list)
    dmarc: Optional[DMARCResult] = None
    auth_serv_id: Optional[str] = None
    raw_header: Optional[str] = None


class ReceivedHop(BaseModel):
    hop_index: int = Field(description="Order in chain (0 = closest to sender / earliest, N = final recipient MTA)")
    from_host: Optional[str] = None
    from_ip: Optional[str] = None
    by_host: Optional[str] = None
    with_protocol: Optional[str] = None
    for_recipient: Optional[str] = None
    timestamp_raw: Optional[str] = None
    timestamp_iso: Optional[str] = None
    is_private_ip: bool = False
    is_loopback: bool = False
    is_trusted_hop: bool = False
    raw_hop_header: str = ""


class IPCandidateConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNTRUSTED = "UNTRUSTED"


class IPCandidate(BaseModel):
    ip: str
    ip_version: int = 4  # 4 or 6
    hop_index: int
    role: str = Field(description="Role in delivery chain: 'first_external_hop', 'client_submission', 'internal_relay', 'intermediate_mta'")
    confidence: IPCandidateConfidence = IPCandidateConfidence.LOW
    reasons: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class ExtractedURL(BaseModel):
    raw_url: str
    scheme: Optional[str] = None
    host: Optional[str] = None
    registered_domain: Optional[str] = None
    tld: Optional[str] = None
    path: Optional[str] = None
    is_ip_host: bool = False
    has_credentials: bool = False
    has_hex_obfuscation: bool = False
    risk_notes: List[str] = Field(default_factory=list)


class AttachmentMetadata(BaseModel):
    filename: Optional[str] = None
    content_type: str = "application/octet-stream"
    size_bytes: int = 0
    sha256_hash: str
    is_executable: bool = False
    is_archive: bool = False
    is_suspicious_extension: bool = False
    risk_notes: List[str] = Field(default_factory=list)


class ParsedEmailEvidence(BaseModel):
    """Normalized structured representation of parsed email forensics."""
    message_id: Optional[str] = None
    date_raw: Optional[str] = None
    date_iso: Optional[str] = None
    from_header: str = ""
    from_address: Optional[str] = None
    from_domain: Optional[str] = None
    to_headers: List[str] = Field(default_factory=list)
    reply_to: Optional[str] = None
    reply_to_domain: Optional[str] = None
    return_path: Optional[str] = None
    return_path_domain: Optional[str] = None
    subject: str = ""
    
    # Forensic components
    authentication: AuthenticationResults = Field(default_factory=AuthenticationResults)
    received_chain: List[ReceivedHop] = Field(default_factory=list)
    ip_candidates: List[IPCandidate] = Field(default_factory=list)
    origin_ip: Optional[str] = None
    origin_ip_confidence: IPCandidateConfidence = IPCandidateConfidence.LOW
    
    # Extracted IOCs
    domains: List[str] = Field(default_factory=list)
    urls: List[ExtractedURL] = Field(default_factory=list)
    attachments: List[AttachmentMetadata] = Field(default_factory=list)
    
    # Body snippets (defensive preview, no full raw dump)
    body_text_preview: Optional[str] = None
    has_html: bool = False
    raw_header_names: List[str] = Field(default_factory=list)
    parsing_warnings: List[str] = Field(default_factory=list)
