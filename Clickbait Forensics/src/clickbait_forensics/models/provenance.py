"""Data models for Cryptographic Evidence Provenance and Integrity Verification."""

from typing import Optional, Dict, Any
from pydantic import BaseModel, Field


class EvidenceRecord(BaseModel):
    case_id: str
    evidence_hash: str = Field(description="Cryptographic SHA-256 hash of raw input artifact")
    hash_algorithm: str = "sha256"
    size_bytes: int
    content_type: str = "message/rfc822"
    timestamp_utc: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ProvenanceReceipt(BaseModel):
    receipt_id: str
    case_id: str
    evidence_hash: str
    status: str = "REGISTERED"
    timestamp_utc: str
    signature: Optional[str] = None
    blockchain_tx_id: Optional[str] = None
    ledger_reference: Optional[str] = None


class IntegrityVerificationResult(BaseModel):
    is_valid: bool
    computed_hash: str
    expected_hash: str
    match: bool
    details: str
