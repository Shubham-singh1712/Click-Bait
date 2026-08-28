import {
  History as HistoryIcon,
  Trash2,
  RefreshCw,
  Plus,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import HistoryCard from "../components/HistoryCard";
import { useVerification } from "../context/VerificationContext";

function History() {
  const { history, clearHistory, resetToDemoSeeds } = useVerification();

  return (
    <div className="page history-page">
      <div className="page-header-row">
        <div>
          <div className="orange-label">
            <HistoryIcon size={14} />
            AUDIT TRAIL
          </div>

          <h1>Forensic Analysis History</h1>

          <p className="page-subtitle">
            Chronological audit ledger of all analyzed communications and case assessments stored in your local session.
          </p>
        </div>

        <div className="header-action-group">
          {history.length > 0 && (
            <button
              type="button"
              className="danger-outline-button"
              onClick={clearHistory}
            >
              <Trash2 size={16} />
              Clear History
            </button>
          )}

          <button
            type="button"
            className="secondary-button"
            onClick={resetToDemoSeeds}
            title="Reset to initial demo scenarios"
          >
            <RefreshCw size={15} />
            Reset Samples
          </button>
        </div>
      </div>

      {history.length === 0 ? (
        <div className="empty-state-box">
          <HistoryIcon size={42} className="text-muted" />
          <h2>No Analysis History Found</h2>
          <p>You have not analyzed any emails in this session yet.</p>
          <div className="empty-actions">
            <Link to="/analyze" className="primary-button">
              <Plus size={16} />
              Analyze an Email
            </Link>
            <button
              type="button"
              className="secondary-button"
              onClick={resetToDemoSeeds}
            >
              <RefreshCw size={15} />
              Load Sample Scenarios
            </button>
          </div>
        </div>
      ) : (
        <div className="history-list-wrapper">
          {history.map((item, idx) => (
            <HistoryCard
              key={item.case_id || item.id || idx}
              item={item}
            />
          ))}
        </div>
      )}

      <div className="history-security-footer">
        <ShieldCheck size={18} className="text-green" />
        <span>
          <strong>Privacy Assurance:</strong> Session history is stored locally in your browser storage. Student personal communications are never exposed publicly without explicit cryptographic verification.
        </span>
      </div>
    </div>
  );
}

export default History;