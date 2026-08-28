"""Cryptographic evidence hashing and integrity verification."""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Union, BinaryIO, Dict, Any, Optional

from clickbait_forensics.models.provenance import EvidenceRecord, IntegrityVerificationResult


class EvidenceHasher:
    """Computes and verifies deterministic SHA-256 cryptographic hashes for forensic evidence."""

    @staticmethod
    def compute_sha256(data: Union[bytes, str, BinaryIO]) -> str:
        """Compute standard SHA-256 digest of input bytes, string, or file-like stream."""
        hasher = hashlib.sha256()

        if isinstance(data, str):
            hasher.update(data.encode("utf-8"))
        elif isinstance(data, bytes):
            hasher.update(data)
        elif hasattr(data, "read"):
            # Stream reading in 64KB chunks
            for chunk in iter(lambda: data.read(65536), b""):
                hasher.update(chunk)
        else:
            raise TypeError(f"Unsupported data type for hashing: {type(data)}")

        return hasher.hexdigest().lower()

    @classmethod
    def create_evidence_record(
        cls,
        raw_data: Union[bytes, str],
        case_id: Optional[str] = None,
        content_type: str = "message/rfc822",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EvidenceRecord:
        """Creates an immutable EvidenceRecord with SHA-256 digest and UTC timestamp."""
        if isinstance(raw_data, str):
            raw_bytes = raw_data.encode("utf-8")
        else:
            raw_bytes = raw_data

        evidence_hash = cls.compute_sha256(raw_bytes)
        now_utc = datetime.now(timezone.utc).isoformat()
        generated_case_id = case_id or f"CB-CASE-{uuid.uuid4().hex[:12].upper()}"

        return EvidenceRecord(
            case_id=generated_case_id,
            evidence_hash=evidence_hash,
            hash_algorithm="sha256",
            size_bytes=len(raw_bytes),
            content_type=content_type,
            timestamp_utc=now_utc,
            metadata=metadata or {},
        )

    @classmethod
    def verify_integrity(
        cls,
        raw_data: Union[bytes, str],
        expected_hash: str,
    ) -> IntegrityVerificationResult:
        """Verifies if raw input data matches expected cryptographic hash."""
        computed = cls.compute_sha256(raw_data)
        matches = computed.lower() == expected_hash.strip().lower()

        return IntegrityVerificationResult(
            is_valid=matches,
            computed_hash=computed,
            expected_hash=expected_hash,
            match=matches,
            details="Cryptographic SHA-256 match verified" if matches else "Hash mismatch: Evidence was altered or corrupted",
        )
