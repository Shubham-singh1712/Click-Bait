import { useState } from "react";
import {
  Fingerprint,
  Percent,
  Clock,
  HelpCircle,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  RotateCcw,
  CheckCircle2,
  XCircle,
  ChevronDown,
  ChevronUp,
  Info,
  ExternalLink,
  Shield,
  AlertOctagon,
} from "lucide-react";
import { ResultBadge, ThreatLevelBadge } from "../ResultBadge";

export function ResultHeader({ result }) {
  const [expandedFinding, setExpandedFinding] = useState(null);

  const status = result.verification_status || "UNVERIFIED";
  const caseId = result.case_id || "CB-PENDING";
  const confidence = result.confidence_score ?? 95;
  const createdAt = result.created_at_utc
    ? new Date(result.created_at_utc).toLocaleString()
    : "Just now";

  const isVerified = status === "VERIFIED";
  const isUnverified = status === "UNVERIFIED";
  const isHighRisk = status === "HIGH_RISK" || status === "HIGH RISK";
  const isRevoked = status === "REVOKED";

  const toggleFinding = (idx) => {
    setExpandedFinding(expandedFinding === idx ? null : idx);
  };

  // Structured 4 core findings
  const findings = [
    {
      num: "01",
      title: isVerified
        ? "Sender identity confirmed"
        : isHighRisk
        ? "Sender couldn't be verified"
        : "Sender verification incomplete",
      explanation: isVerified
        ? "The message mathematically matches the authorized digital signature of the issuing institution."
        : isHighRisk
        ? "The sender address is unauthenticated or attempting to spoof an institutional domain."
        : "We could not find an institutional cryptographic key or verified mail transport signature.",
      techKey: "AUTHENTICITY",
      techDetail: isVerified
        ? `Ed25519 Signature: VALID • Public Key: ${result.cryptographic_verification?.institution_name || "Registered Issuer"}`
        : `SPF: ${result.email_forensics?.authentication?.spf?.status?.toUpperCase() || "FAIL"} • DKIM: ${result.email_forensics?.authentication?.dkim?.status?.toUpperCase() || "FAIL"} • DMARC: ${result.email_forensics?.authentication?.dmarc?.status?.toUpperCase() || "FAIL"}`,
    },
    {
      num: "02",
      title: result.url_intelligence?.some((u) => u.risk_level === "HIGH" || u.risk_level === "CRITICAL")
        ? "Suspicious link detected"
        : result.url_intelligence?.length > 0
        ? "Links observed in message"
        : "No external links detected",
      explanation: result.url_intelligence?.some((u) => u.risk_level === "HIGH" || u.risk_level === "CRITICAL")
        ? "One or more links redirect to external, unverified, or potentially unsafe domains."
        : result.url_intelligence?.length > 0
        ? "Notice contains web links. Always verify the domain name in your browser address bar."
        : "The notice does not request you to visit any external website.",
      techKey: "URL INTEL",
      techDetail: `${result.url_intelligence?.length || 0} URL(s) scanned • Risk classification: ${result.url_intelligence?.[0]?.risk_level || "CLEAN"}`,
    },
    {
      num: "03",
      title: result.geolocation_intelligence?.is_anomaly
        ? "Unusual sending location"
        : "Expected sending origin",
      explanation: result.geolocation_intelligence?.is_anomaly
        ? "The message originated from network infrastructure not normally used by this organization."
        : "The network origin matches standard mail routing without known proxy hops.",
      techKey: "NETWORK TELEMETRY",
      techDetail: `IP: ${result.geolocation_intelligence?.origin_ip || "127.0.0.1"} • ASN: AS${result.geolocation_intelligence?.asn || "0"} (${result.geolocation_intelligence?.as_org || "Local"}) • Country: ${result.geolocation_intelligence?.country_name || "Unknown"}`,
    },
    {
      num: "04",
      title: result.ai_threat_analysis?.urgency_manipulation?.level === "HIGH" || result.ai_threat_analysis?.credential_harvesting?.level === "HIGH"
        ? "Suspicious wording & pressure signals"
        : "Standard communication style",
      explanation: result.ai_threat_analysis?.urgency_manipulation?.level === "HIGH"
        ? "The notice creates artificial urgency (e.g. 'account suspension within 24h') to pressure you into acting quickly."
        : "No extreme emotional pressure, threats of immediate suspension, or credential harvesting detected.",
      techKey: "AI COGNITIVE SIGNALS",
      techDetail: `Social Eng: ${result.ai_threat_analysis?.social_engineering?.level || "LOW"} • Credential Harvest: ${result.ai_threat_analysis?.credential_harvesting?.level || "LOW"} • Urgency: ${result.ai_threat_analysis?.urgency_manipulation?.level || "LOW"}`,
    },
  ];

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

        {/* HUMAN-READABLE PRIMARY LABEL & EXPLANATION */}
        <div className="human-verdict-box">
          <h1 className="report-main-title">
            {isVerified && "Looks genuine"}
            {isUnverified && "We couldn't confirm it"}
            {isHighRisk && "Something looks dangerous"}
            {isRevoked && "This notice is no longer valid"}
          </h1>

          <p className="human-verdict-desc">
            {isVerified &&
              "We confirmed the sender and found verified evidence supporting the authenticity of this notice."}
            {isUnverified &&
              "We don't have enough evidence to say this notice is genuine. This does not automatically mean it is malicious, but you should verify before acting."}
            {isHighRisk &&
              "We found multiple warning signs that could indicate impersonation, fraud, or a malicious communication."}
            {isRevoked &&
              "This notice may have been genuine before, but the issuing organization has withdrawn or replaced it."}
          </p>
        </div>

        {/* WHAT SHOULD YOU DO? BANNER */}
        <div className={`student-action-callout ${isVerified ? "action-safe" : isHighRisk ? "action-danger" : isRevoked ? "action-revoked" : "action-caution"}`}>
          <div className="action-callout-header">
            <Shield size={18} />
            <strong>WHAT SHOULD YOU DO?</strong>
          </div>
          <p className="action-callout-text">
            {isVerified &&
              "You can proceed safely. Double-check that any links in the notice match your official university domain."}
            {isUnverified &&
              "Verify this notice through your department office, student portal, or official campus circular board before clicking links or sharing any information."}
            {isHighRisk &&
              "Don't click the link, enter your password, upload documents, or share payment information until you verify the notice through the organization's official website or portal."}
            {isRevoked &&
              "Do not act on this notice. Look for the updated or replacement notice on the official student announcement portal."}
          </p>
        </div>

        {/* WHAT WE FOUND - 4 STRUCTURED FINDINGS */}
        <div className="what-we-found-section">
          <div className="what-we-found-header">
            <strong>WHAT WE FOUND</strong>
            <span>4 Key Security Checks</span>
          </div>

          <div className="findings-cards-grid">
            {findings.map((f, idx) => {
              const isExpanded = expandedFinding === idx;
              return (
                <div key={idx} className="finding-summary-card">
                  <div className="finding-card-top">
                    <span className="finding-num-tag">{f.num}</span>
                    <strong className="finding-card-title">{f.title}</strong>
                  </div>
                  <p className="finding-card-desc">{f.explanation}</p>

                  <button
                    type="button"
                    className="view-tech-evidence-btn"
                    onClick={() => toggleFinding(idx)}
                  >
                    <span>{isExpanded ? "Hide technical evidence" : "View technical evidence"}</span>
                    {isExpanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                  </button>

                  {isExpanded && (
                    <div className="finding-tech-drawer">
                      <span className="drawer-tech-tag">{f.techKey}</span>
                      <p className="drawer-tech-val mono-text">{f.techDetail}</p>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}

export default ResultHeader;

