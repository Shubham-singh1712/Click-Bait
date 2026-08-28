"""Unit tests for Evidence Hasher and Provenance Service."""

import io
from clickbait_forensics.provenance import EvidenceHasher, InMemoryProvenanceService


def test_sha256_computation_string_and_bytes():
    data_str = "From: attacker@evil.com\nSubject: Malicious Invoice"
    data_bytes = data_str.encode("utf-8")

    hash_str = EvidenceHasher.compute_sha256(data_str)
    hash_bytes = EvidenceHasher.compute_sha256(data_bytes)

    assert hash_str == hash_bytes
    assert len(hash_str) == 64
    # Known SHA-256 length & lowercase hex
    assert all(c in "0123456789abcdef" for c in hash_str)


def test_sha256_stream_hashing():
    raw_content = b"Received: from mail.example.com\n\nBody content"
    stream = io.BytesIO(raw_content)

    hash_from_stream = EvidenceHasher.compute_sha256(stream)
    hash_from_bytes = EvidenceHasher.compute_sha256(raw_content)

    assert hash_from_stream == hash_from_bytes


def test_evidence_record_creation():
    content = b"MIME-Version: 1.0\nFrom: test@domain.com\n\nHello"
    record = EvidenceHasher.create_evidence_record(
        raw_data=content,
        case_id="CB-CUSTOM-ID-123",
        metadata={"filename": "suspicious.eml"},
    )

    assert record.case_id == "CB-CUSTOM-ID-123"
    assert record.size_bytes == len(content)
    assert record.hash_algorithm == "sha256"
    assert record.evidence_hash == EvidenceHasher.compute_sha256(content)
    assert record.metadata["filename"] == "suspicious.eml"


def test_integrity_verification_pass_and_tampered():
    original = b"Original authentic raw email content."
    tampered = b"Original authentic raw email content modified."

    orig_hash = EvidenceHasher.compute_sha256(original)

    # Valid check
    res_valid = EvidenceHasher.verify_integrity(original, orig_hash)
    assert res_valid.is_valid is True
    assert res_valid.match is True

    # Tampered check
    res_tampered = EvidenceHasher.verify_integrity(tampered, orig_hash)
    assert res_tampered.is_valid is False
    assert res_tampered.match is False
    assert "mismatch" in res_tampered.details.lower()


def test_in_memory_provenance_service():
    service = InMemoryProvenanceService()
    raw = b"Sample email bytes"
    record = EvidenceHasher.create_evidence_record(raw, case_id="CASE-001")

    # Register
    receipt = service.register_evidence(record)
    assert receipt.case_id == "CASE-001"
    assert receipt.evidence_hash == record.evidence_hash
    assert receipt.status == "REGISTERED"

    # Fetch
    fetched = service.get_evidence_record(record.evidence_hash)
    assert fetched is not None
    assert fetched.case_id == "CASE-001"

    # Verify integrity via service
    verif = service.verify_evidence_integrity(raw, record.evidence_hash)
    assert verif.is_valid is True
