import {
  Check,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Clock,
  KeyRound,
  Database,
} from "lucide-react";

import ResultBadge from "./ResultBadge";

function VerificationResult({ result }) {
  if (!result) {
    return null;
  }

  const status =
    result.verification_status?.toUpperCase();

  const highRisk =
    status === "HIGH_RISK" ||
    status === "HIGH RISK";

  const verified =
    status === "VERIFIED";

  const indicators =
    result.indicators || [];

  return (
    <div className="result-container">

      <div
        className={`result-hero ${
          verified
            ? "result-verified"
            : highRisk
            ? "result-danger"
            : "result-warning"
        }`}
      >
        <div className="result-icon-large">
          {verified ? (
            <ShieldCheck size={42} />
          ) : highRisk ? (
            <ShieldAlert size={42} />
          ) : (
            <AlertTriangle size={42} />
          )}
        </div>

        <ResultBadge status={status} />

        <h1>
          {verified
            ? "Looks genuine"
            : highRisk
            ? "Something looks dangerous"
            : status === "REVOKED"
            ? "This notice is no longer valid"
            : "We couldn't confirm it"}
        </h1>

        <p>
          {result.explanation ||
            (verified
              ? "We confirmed the sender and found verified evidence supporting the authenticity of this notice."
              : highRisk
              ? "We found multiple warning signs that could indicate impersonation, fraud, or a malicious communication."
              : status === "REVOKED"
              ? "This notice may have been genuine before, but the issuing organization has withdrawn or replaced it."
              : "We don't have enough evidence to say this notice is genuine. Verify before acting.")}
        </p>
      </div>

      <div className="result-grid">

        <div className="result-card">
          <div className="result-card-heading">
            <KeyRound size={19} />
            Issuer
          </div>

          <strong>
            {result.claimed_issuer || "Unknown"}
          </strong>
        </div>

        <div className="result-card">
          <div className="result-card-heading">
            <ShieldCheck size={19} />
            Signature
          </div>

          <strong>
            {result.signature_valid
              ? "Valid"
              : "Not Valid / Missing"}
          </strong>
        </div>

        <div className="result-card">
          <div className="result-card-heading">
            <Database size={19} />
            Integrity
          </div>

          <strong>
            {result.integrity_valid
              ? "Valid"
              : "Cannot Confirm"}
          </strong>
        </div>

        <div className="result-card">
          <div className="result-card-heading">
            <Clock size={19} />
            Notice Status
          </div>

          <strong>
            {result.notice_status || "UNKNOWN"}
          </strong>
        </div>

      </div>

      {indicators.length > 0 && (
        <div className="threat-card">
          <div className="section-title">
            <ShieldAlert size={21} />
            Threat Indicators
          </div>

          <div className="indicator-list">
            {indicators.map((indicator, index) => (
              <div
                className="indicator"
                key={`${indicator}-${index}`}
              >
                <span className="indicator-dot" />
                {indicator}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="recommendation-card">
        <div className="section-title">
          <AlertTriangle size={21} />
          Recommended Action
        </div>

        <p>
          {result.recommended_action ||
            "Verify the communication directly with the claimed institution before taking action."}
        </p>
      </div>

      {verified && (
        <div className="success-note">
          <Check size={18} />
          This communication passed the available
          verification checks.
        </div>
      )}

      {highRisk && (
        <div className="danger-note">
          <ShieldAlert size={18} />
          Do not click suspicious links or provide
          passwords, OTPs or financial information.
        </div>
      )}

    </div>
  );
}

export default VerificationResult;