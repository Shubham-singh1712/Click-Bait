import { useNavigate } from "react-router-dom";
import {
  Clock,
  ChevronRight,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  Fingerprint,
} from "lucide-react";
import { ResultBadge, ThreatLevelBadge } from "./ResultBadge";
import { useVerification } from "../context/VerificationContext";

function HistoryCard({ item }) {
  const navigate = useNavigate();
  const { setResult } = useVerification();

  const handleOpen = () => {
    setResult(item);
    navigate("/result", { state: { result: item } });
  };

  const status = item.verification_status?.toUpperCase() || "UNVERIFIED";

  const getStatusIcon = () => {
    if (status === "VERIFIED") return <ShieldCheck size={22} className="text-green" />;
    if (status === "REVOKED") return <AlertOctagon size={22} className="text-purple" />;
    if (status === "HIGH_RISK" || status === "HIGH RISK")
      return <ShieldAlert size={22} className="text-red" />;
    return <AlertTriangle size={22} className="text-yellow" />;
  };

  const sender =
    item.email_forensics?.from ||
    item.email_forensics?.from_address ||
    item.claimed_issuer ||
    "Unknown Sender";

  const subject =
    item.email_forensics?.subject ||
    item.explanation ||
    "Forensic Analysis Record";

  const formattedDate = item.created_at_utc
    ? new Date(item.created_at_utc).toLocaleString()
    : "Recently";

  return (
    <div
      className="history-case-row-card"
      onClick={handleOpen}
      role="button"
      tabIndex={0}
    >
      <div className="history-row-icon">{getStatusIcon()}</div>

      <div className="history-row-main">
        <div className="history-top-meta">
          <span className="case-id-chip">
            <Fingerprint size={13} />
            {item.case_id || `CB-${item.id}`}
          </span>
          <span className="history-date">
            <Clock size={12} />
            {formattedDate}
          </span>
        </div>

        <strong className="history-subject">{subject}</strong>
        <span className="history-sender">Sender: {sender}</span>
      </div>

      <div className="history-row-right">
        <ResultBadge status={status} />
        {item.risk_score !== undefined && (
          <span className="history-score-chip">Risk: {item.risk_score}/100</span>
        )}
        <ChevronRight size={18} className="text-muted" />
      </div>
    </div>
  );
}

export default HistoryCard;