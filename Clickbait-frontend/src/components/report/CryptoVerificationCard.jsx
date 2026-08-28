import {
  LockKeyhole,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  KeyRound,
  FileCheck2,
  Copy,
  Check,
  Building2,
  FileCode2,
  Info,
} from "lucide-react";
import { useState } from "react";

export function CryptoVerificationCard({ cryptoData }) {
  const [copied, setCopied] = useState(false);

  if (!cryptoData) {
    return null;
  }

  const {
    institution_name = "Unknown Issuer",
    institution_id,
    signature_status = "UNAVAILABLE",
    content_integrity = "UNKNOWN",
    notice_status = "UNKNOWN",
    public_key_registered = false,
    public_key_fingerprint,
    evidence_hash_sha256 = "",
    expected_hash_sha256,
    blockchain_tx_id,
    revocation_reason,
  } = cryptoData;

  const copyHash = () => {
    if (evidence_hash_sha256) {
      navigator.clipboard.writeText(evidence_hash_sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const getStatusBadge = (status, type) => {
    const s = status?.toUpperCase();
    if (s === "VALID" || s === "MATCH" || s === "ACTIVE") {
      return (
        <span className="status-pill status-green">
          <CheckCircle2 size={13} /> {status}
        </span>
      );
    }
    if (s === "INVALID" || s === "MODIFIED" || s === "REVOKED") {
      return (
        <span className="status-pill status-red">
          <XCircle size={13} /> {status}
        </span>
      );
    }
    return (
      <span className="status-pill status-yellow">
        <AlertTriangle size={13} /> {status}
      </span>
    );
  };

  return (
    <div className="report-card crypto-verification-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <LockKeyhole size={20} className="text-orange" />
          <h3>Cryptographic Verification</h3>
        </div>
        <span className="crypto-standard-pill">Ed25519 Deterministic Proof</span>
      </div>

      <p className="section-description">
        Direct mathematical verification against the trusted institutional public key registry and immutable notice anchors.
      </p>

      {/* CRYPTO STATUS GRID */}
      <div className="crypto-grid">
        <div className="crypto-field-box">
          <div className="field-label">
            <Building2 size={15} />
            <span>Issuing Institution</span>
          </div>
          <strong className="field-value highlight">{institution_name}</strong>
          {institution_id && <span className="field-sub mono-text">{institution_id}</span>}
        </div>

        <div className="crypto-field-box">
          <div className="field-label">
            <KeyRound size={15} />
            <span>Digital Signature</span>
          </div>
          <div className="field-value">
            {getStatusBadge(signature_status, "signature")}
          </div>
          <span className="field-sub">
            {signature_status === "VALID"
              ? "Signed with institutional Ed25519 key"
              : signature_status === "INVALID"
              ? "Signature verification failed"
              : "No digital signature attached"}
          </span>
        </div>

        <div className="crypto-field-box">
          <div className="field-label">
            <FileCheck2 size={15} />
            <span>Content Integrity</span>
          </div>
          <div className="field-value">
            {getStatusBadge(content_integrity, "integrity")}
          </div>
          <span className="field-sub">
            {content_integrity === "MATCH"
              ? "Exact document hash matched"
              : content_integrity === "MODIFIED"
              ? "Hash mismatch: text altered"
              : "Integrity unanchored"}
          </span>
        </div>

        <div className="crypto-field-box">
          <div className="field-label">
            <FileCode2 size={15} />
            <span>Notice Status</span>
          </div>
          <div className="field-value">
            {getStatusBadge(notice_status, "notice")}
          </div>
          <span className="field-sub">
            {notice_status === "ACTIVE"
              ? "Official notice currently in effect"
              : notice_status === "REVOKED"
              ? "Revoked by issuing authority"
              : "Unregistered notice record"}
          </span>
        </div>
      </div>

      {/* REVOCATION ALERT IF REVOKED */}
      {revocation_reason && (
        <div className="revocation-banner">
          <XCircle size={18} className="text-red" />
          <div>
            <strong>Issuing Authority Revocation Notice:</strong>
            <p>{revocation_reason}</p>
          </div>
        </div>
      )}

      {/* HASH & REGISTRY DETAILS */}
      <div className="hash-provenance-box">
        <div className="hash-row">
          <span className="hash-label">Evidence SHA-256:</span>
          <code className="hash-code">
            {evidence_hash_sha256
              ? `${evidence_hash_sha256.slice(0, 16)}...${evidence_hash_sha256.slice(-16)}`
              : "No hash computed"}
          </code>
          {evidence_hash_sha256 && (
            <button
              type="button"
              className="copy-hash-btn"
              onClick={copyHash}
              title="Copy Full SHA-256 Hash"
            >
              {copied ? <Check size={14} className="text-green" /> : <Copy size={14} />}
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
          )}
        </div>

        {public_key_fingerprint && (
          <div className="key-fingerprint-row">
            <span className="hash-label">Public Key Fingerprint:</span>
            <code className="key-code">{public_key_fingerprint}</code>
            <span className="status-pill status-green small">Registered</span>
          </div>
        )}
      </div>

      {/* CRITICAL EPISTEMIC NOTICE */}
      <div className="crypto-epistemic-footer">
        <Info size={16} />
        <span>
          <strong>Epistemic Principle:</strong> Cryptographic proof is deterministic. AI risk analysis does <strong>NOT</strong> override valid cryptographic verification.
        </span>
      </div>
    </div>
  );
}

export default CryptoVerificationCard;
