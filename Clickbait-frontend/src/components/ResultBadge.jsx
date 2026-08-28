import {
  CheckCircle2,
  AlertTriangle,
  XCircle,
  AlertOctagon,
  ShieldCheck,
  ShieldAlert,
} from "lucide-react";

export function ResultBadge({ status, size = "default" }) {
  const normalized = status?.toUpperCase() || "UNVERIFIED";

  if (normalized === "VERIFIED") {
    return (
      <div className={`result-badge verified ${size === "large" ? "large" : ""}`}>
        <CheckCircle2 size={size === "large" ? 22 : 16} />
        VERIFIED
      </div>
    );
  }

  if (normalized === "REVOKED") {
    return (
      <div className={`result-badge revoked ${size === "large" ? "large" : ""}`}>
        <AlertOctagon size={size === "large" ? 22 : 16} />
        REVOKED
      </div>
    );
  }

  if (normalized === "HIGH_RISK" || normalized === "HIGH RISK" || normalized === "CRITICAL") {
    return (
      <div className={`result-badge high-risk ${size === "large" ? "large" : ""}`}>
        <XCircle size={size === "large" ? 22 : 16} />
        HIGH RISK
      </div>
    );
  }

  return (
    <div className={`result-badge unverified ${size === "large" ? "large" : ""}`}>
      <AlertTriangle size={size === "large" ? 22 : 16} />
      UNVERIFIED
    </div>
  );
}

export function ThreatLevelBadge({ level }) {
  const normalized = level?.toUpperCase() || "INFORMATIONAL";

  if (normalized === "CRITICAL" || normalized === "HIGH") {
    return (
      <span className="threat-badge critical">
        <ShieldAlert size={14} />
        {normalized} THREAT
      </span>
    );
  }

  if (normalized === "MEDIUM") {
    return (
      <span className="threat-badge medium">
        <AlertTriangle size={14} />
        MEDIUM THREAT
      </span>
    );
  }

  if (normalized === "LOW") {
    return (
      <span className="threat-badge low">
        <ShieldCheck size={14} />
        LOW THREAT
      </span>
    );
  }

  return (
    <span className="threat-badge info">
      <ShieldCheck size={14} />
      INFORMATIONAL
    </span>
  );
}

export default ResultBadge;