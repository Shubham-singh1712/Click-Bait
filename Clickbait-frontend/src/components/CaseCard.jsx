import { useNavigate } from "react-router-dom";
import {
  Globe2,
  LockKeyhole,
  Clock,
  ChevronRight,
  ShieldCheck,
  ShieldAlert,
  Server,
} from "lucide-react";
import { ResultBadge, ThreatLevelBadge } from "./ResultBadge";
import { useVerification } from "../context/VerificationContext";

export function CaseCard({ item }) {
  const navigate = useNavigate();
  const { setResult } = useVerification();

  const handleOpenCase = () => {
    setResult(item);
    navigate("/result", { state: { result: item } });
  };

  const sender =
    item.email_forensics?.from ||
    item.email_forensics?.from_address ||
    item.claimed_issuer ||
    "Unknown Sender";

  const subject =
    item.email_forensics?.subject ||
    item.explanation ||
    "Forensic Investigation Case";

  const originIp =
    item.geolocation_intelligence?.origin_ip ||
    item.email_forensics?.origin_ip ||
    "127.0.0.1";

  const location =
    item.geolocation_intelligence?.country_name ||
    item.geolocation_intelligence?.city ||
    "Network Origin";

  const sigStatus =
    item.cryptographic_verification?.signature_status ||
    (item.signature_valid ? "VALID" : "UNAVAILABLE");

  const formattedDate = item.created_at_utc
    ? new Date(item.created_at_utc).toLocaleDateString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "Recently";

  return (
    <div
      className="investigation-case-card"
      onClick={handleOpenCase}
      role="button"
      tabIndex={0}
    >
      <div className="case-card-left">
        <div className="case-card-header-row">
          <span className="case-id-badge">{item.case_id || `CB-${item.id}`}</span>
          <ResultBadge status={item.verification_status} />
          {item.threat_level && <ThreatLevelBadge level={item.threat_level} />}
        </div>

        <h3 className="case-card-subject">{subject}</h3>

        <div className="case-card-details-grid">
          <div className="case-detail-item">
            <span className="detail-label">Sender:</span>
            <strong className="detail-val">{sender}</strong>
          </div>

          <div className="case-detail-item">
            <span className="detail-label">Origin IP:</span>
            <span className="detail-val mono-text">
              <Server size={13} /> {originIp}
            </span>
          </div>

          <div className="case-detail-item">
            <span className="detail-label">Location:</span>
            <span className="detail-val">
              <Globe2 size={13} /> {location}
            </span>
          </div>

          <div className="case-detail-item">
            <span className="detail-label">Signature:</span>
            <span
              className={`detail-val ${
                sigStatus === "VALID"
                  ? "text-green"
                  : sigStatus === "INVALID"
                  ? "text-red"
                  : "text-muted"
              }`}
            >
              <LockKeyhole size={13} /> {sigStatus}
            </span>
          </div>
        </div>
      </div>

      <div className="case-card-right">
        <div className="case-risk-pill">
          <span className="risk-num">{item.risk_score ?? "--"}</span>
          <span className="risk-label">Risk Score</span>
        </div>

        <div className="case-date-row">
          <Clock size={13} />
          <span>{formattedDate}</span>
        </div>

        <div className="open-report-prompt">
          <span>Inspect Case</span>
          <ChevronRight size={16} />
        </div>
      </div>
    </div>
  );
}

export default CaseCard;
