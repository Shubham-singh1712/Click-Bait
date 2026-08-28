"""Abstract interface for blockchain/tamper-evident provenance registry."""

from abc import ABC, abstractmethod
from typing import Optional, Dict
import uuid
from datetime import datetime, timezone

from clickbait_forensics.models.provenance import (
    EvidenceRecord,
    ProvenanceReceipt,
    IntegrityVerificationResult,
)
from clickbait_forensics.provenance.hasher import EvidenceHasher


class EvidenceProvenanceService(ABC):
    """Clean interface for registering and verifying evidence provenance.
    
    The blockchain / cryptographic engineer will implement the concrete ledger / Ed25519 backend.
    """

    @abstractmethod
    def register_evidence(self, record: EvidenceRecord) -> ProvenanceReceipt:
        """Register the artifact hash and case metadata in the tamper-evident registry."""
        pass

    @abstractmethod
    def get_evidence_record(self, evidence_hash: str) -> Optional[EvidenceRecord]:
        """Fetch stored provenance registration by SHA-256 hash."""
        pass

    @abstractmethod
    def verify_evidence_integrity(
        self, raw_data: bytes, expected_hash: str
    ) -> IntegrityVerificationResult:
        """Verify that an incoming raw artifact matches the expected cryptographic hash."""
        pass


class InMemoryProvenanceService(EvidenceProvenanceService):
    """In-memory mock implementation of Provenance Service for testing and local development."""

    def __init__(self):
        self._store: Dict[str, EvidenceRecord] = {}
        self._receipts: Dict[str, ProvenanceReceipt] = {}

    def register_evidence(self, record: EvidenceRecord) -> ProvenanceReceipt:
        self._store[record.evidence_hash] = record
        receipt = ProvenanceReceipt(
            receipt_id=f"RCPT-{uuid.uuid4().hex[:8].upper()}",
            case_id=record.case_id,
            evidence_hash=record.evidence_hash,
            status="REGISTERED",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            ledger_reference="MOCK-LOCAL-LEDGER-001",
        )
        self._receipts[record.evidence_hash] = receipt
        return receipt

    def get_evidence_record(self, evidence_hash: str) -> Optional[EvidenceRecord]:
        return self._store.get(evidence_hash.lower())

    def get_receipt(self, evidence_hash: str) -> Optional[ProvenanceReceipt]:
        return self._receipts.get(evidence_hash.lower())

    def verify_evidence_integrity(
        self, raw_data: bytes, expected_hash: str
    ) -> IntegrityVerificationResult:
        return EvidenceHasher.verify_integrity(raw_data, expected_hash)
