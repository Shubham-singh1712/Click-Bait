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
  ChevronDown,
  ChevronUp,
  Shield,
} from "lucide-react";
import { useState } from "react";

export function CryptoVerificationCard({ cryptoData }) {
  const [copied, setCopied] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);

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

  const getStatusBadge = (status) => {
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

  const isVerified = signature_status === "VALID" && content_integrity === "MATCH";
  const isRevoked = notice_status === "REVOKED";

  return (
    <div className="report-card crypto-verification-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <LockKeyhole size={20} className="text-orange" />
          <h3>Digital Authenticity & Integrity Check</h3>
        </div>
        <span className="crypto-standard-pill">Mathematical Verification</span>
      </div>

      {/* STUDENT SUMMARY BANNER */}
      <div className={`crypto-student-summary ${isVerified ? "verified-banner" : isRevoked ? "revoked-banner" : "unanchored-banner"}`}>
        <Shield size={18} />
        <div>
          <strong>
            {isVerified
              ? "Official digital seal confirmed"
              : isRevoked
              ? "Notice officially withdrawn by issuer"
              : "Standard notice (No institutional digital seal)"}
          </strong>
          <p>
            {isVerified
              ? "This document was digitally signed with the authorized cryptographic key of the issuing organization."
              : isRevoked
              ? "The issuing institution has recorded this notice as revoked or superseded in the central registry."
              : "This notice does not have an embedded institutional cryptographic seal. Verification relies on email headers and risk signals."}
          </p>
        </div>
      </div>

      {/* 4 CORE CHECKPOINTS GRID */}
      <div className="crypto-grid">
        <div className="crypto-field-box">
          <div className="field-label">
            <Building2 size={15} />
            <span>Issuing Organization</span>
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
            {getStatusBadge(signature_status)}
          </div>
          <span className="field-sub">
            {signature_status === "VALID"
              ? "Signed with institutional key"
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
            {getStatusBadge(content_integrity)}
          </div>
          <span className="field-sub">
            {content_integrity === "MATCH"
              ? "Exact document hash matched"
              : content_integrity === "MODIFIED"
              ? "Hash mismatch: text altered"
              : "Content hash not in registry"}
          </span>
        </div>

        <div className="crypto-field-box">
          <div className="field-label">
            <FileCode2 size={15} />
            <span>Notice Status</span>
          </div>
          <div className="field-value">
            {getStatusBadge(notice_status)}
          </div>
          <span className="field-sub">
            {notice_status === "ACTIVE"
              ? "Notice is currently active"
              : notice_status === "REVOKED"
              ? "Revoked by issuing authority"
              : "Unregistered notice record"}
          </span>
        </div>
      </div>

      {/* EXPANDABLE TECHNICAL EVIDENCE (PROGRESSIVE DISCLOSURE) */}
      <div className="progressive-disclosure-section">
        <button
          type="button"
          className="toggle-tech-details-btn"
          onClick={() => setShowTechDetails(!showTechDetails)}
        >
          <span>{showTechDetails ? "Hide cryptographic technical evidence" : "View cryptographic technical evidence (Keys & Hashes)"}</span>
          {showTechDetails ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
        </button>

        {showTechDetails && (
          <div className="crypto-raw-details-drawer">
            {/* SHA-256 HASH */}
            {evidence_hash_sha256 && (
              <div className="hash-display-card">
                <div className="hash-header">
                  <span>CANONICAL SHA-256 EVIDENCE DIGEST</span>
                  <button type="button" className="copy-button" onClick={copyHash}>
                    {copied ? <Check size={13} className="text-green" /> : <Copy size={13} />}
                    <span>{copied ? "Copied" : "Copy Hash"}</span>
                  </button>
                </div>
                <div className="hash-box-value mono-text">{evidence_hash_sha256}</div>
              </div>
            )}

            {public_key_fingerprint && (
              <div className="hash-display-card">
                <div className="hash-header">
                  <span>REGISTERED PUBLIC KEY FINGERPRINT</span>
                </div>
                <div className="hash-box-value mono-text">{public_key_fingerprint}</div>
              </div>
            )}

            {blockchain_tx_id && (
              <div className="hash-display-card">
                <div className="hash-header">
                  <span>REGISTRY ANCHOR IDENTIFIER</span>
                </div>
                <div className="hash-box-value mono-text">{blockchain_tx_id}</div>
              </div>
            )}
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
