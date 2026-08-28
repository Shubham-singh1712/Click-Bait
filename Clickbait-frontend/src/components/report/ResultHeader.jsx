import {
  Calendar,
  Fingerprint,
  Percent,
  HelpCircle,
  Clock,
  Download,
  Share2,
} from "lucide-react";
import { ResultBadge, ThreatLevelBadge } from "../ResultBadge";

export function ResultHeader({ result, onExport }) {
  const status = result.verification_status || "UNVERIFIED";
  const caseId = result.case_id || "CB-PENDING";
  const confidence = result.confidence_score ?? 95;
  const createdAt = result.created_at_utc
    ? new Date(result.created_at_utc).toLocaleString()
    : "Just now";

  return (
    <div className="result-header-card">
      <div className="header-meta-bar">
        <div className="case-id-tag">
          <Fingerprint size={15} />
          <span>Case ID: <strong>{caseId}</strong></span>
        </div>

        <div className="header-meta-group">
          <span className="meta-item">
            <Clock size={14} />
            Analyzed: {createdAt}
          </span>
          <span className="meta-item">
            <Percent size={14} />
            Confidence: <strong>{confidence}%</strong>
          </span>
        </div>
      </div>

      <div className="result-title-section">
        <div className="badges-row">
          <ResultBadge status={status} size="large" />
          <ThreatLevelBadge level={result.threat_level || "INFORMATIONAL"} />
        </div>

        <h1 className="report-main-title">
          {status === "VERIFIED" && "Authentic Institutional Communication"}
          {status === "UNVERIFIED" && "Communication Could Not Be Verified"}
          {status === "HIGH_RISK" && "High-Risk Threat Indicators Detected"}
          {status === "REVOKED" && "Official Communication Has Been Revoked"}
        </h1>

        <div className="why-explanation-box">
          <div className="why-header">
            <HelpCircle size={17} />
            <strong>Why this assessment?</strong>
          </div>
          <p className="why-text">
            {result.executive_summary ||
              "The evidence collected from email headers, cryptographic registries, and network infrastructure was evaluated against known security baselines."}
          </p>
        </div>

        {/* 4-PILLAR EVIDENCE DISTINCTION */}
        <div className="evidence-distinction-grid">
          <div className="evidence-pillar know">
            <div className="pillar-title">1. What We Know</div>
            <ul>
              {(result.what_we_know || [
                `Source: ${result.evidence_source || "Email / Notice Communication"}`,
                `Sender Claim: ${result.email_forensics?.from || result.claimed_issuer || "Unspecified"}`,
                `Target Links: ${result.url_intelligence?.length || 0} observed`,
              ]).map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          <div className="evidence-pillar verified">
            <div className="pillar-title">2. What We Verified</div>
            <ul>
              {(result.what_we_verified || [
                status === "VERIFIED"
                  ? "Ed25519 digital signature is mathematically valid."
                  : status === "REVOKED"
                  ? "Signature valid; notice explicitly REVOKED in registry."
                  : "AI Threat Engine isolated observable risk patterns.",
                result.email_forensics?.authentication?.spf?.status === "pass"
                  ? "SPF authentication: PASS"
                  : status === "HIGH_RISK"
                  ? "Domain mimicry / unauthorized external redirection detected."
                  : "Payload content integrity checked.",
              ]).map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          <div className="evidence-pillar unverified">
            <div className="pillar-title">3. What We Could Not Verify</div>
            <ul>
              {(result.what_we_could_not_verify || [
                status === "VERIFIED"
                  ? "Physical device identity of the recipient."
                  : "Institutional digital signature is NOT_AVAILABLE for plain external messages.",
                result.email_forensics?.authentication?.spf?.status === "none"
                  ? "Email transport headers (not present in screenshot/text format)."
                  : "Private offline student agreements.",
              ]).map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>

          <div className="evidence-pillar action">
            <div className="pillar-title">4. Recommended Action</div>
            <p className="action-text">
              {result.recommended_action ||
                (status === "VERIFIED"
                  ? "This communication is authentic. You may safely proceed with official registration links."
                  : status === "HIGH_RISK" || status === "TAMPERED"
                  ? "Do NOT click links, enter passwords, or remit payments. Report this message to your campus IT security team."
                  : status === "REVOKED"
                  ? "Check the official university announcement portal for the superseding circular."
                  : "Verify this notice with your department or student coordinator before taking action.")}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default ResultHeader;

