import {
  ShieldAlert,
  AlertTriangle,
  Info,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ShieldCheck,
  HelpCircle,
} from "lucide-react";
import { useState } from "react";

export function RiskScoreCard({ riskScore = 0, anomalies = [] }) {
  const [expandedIndex, setExpandedIndex] = useState(null);

  const getScoreColor = (score) => {
    if (score >= 70) return "score-red";
    if (score >= 40) return "score-yellow";
    return "score-green";
  };

  const getSeverityBadge = (severity) => {
    const s = severity?.toUpperCase() || "LOW";
    if (s === "CRITICAL" || s === "HIGH") {
      return <span className="indicator-severity high">HIGH</span>;
    }
    if (s === "MEDIUM") {
      return <span className="indicator-severity medium">MODERATE</span>;
    }
    if (s === "LOW") {
      return <span className="indicator-severity low">LOW</span>;
    }
    return <span className="indicator-severity info">INFO</span>;
  };

  const toggleExpand = (idx) => {
    setExpandedIndex(expandedIndex === idx ? null : idx);
  };

  const getScoreMeaning = (score) => {
    if (score >= 70) {
      return {
        label: "Multiple Warning Signals",
        desc: "We found strong indicators of potential impersonation, dangerous links, or unauthorized sending origins.",
        action: "Do not click links or provide credentials.",
      };
    }
    if (score >= 40) {
      return {
        label: "Moderate Caution Advised",
        desc: "Some verification checks could not be completed, or minor anomalies were observed.",
        action: "Verify with the sender through official channels before acting.",
      };
    }
    return {
      label: "Low Threat Indicators",
      desc: "No critical warnings or suspicious signals detected in headers or content.",
      action: "Standard communication safety precautions apply.",
    };
  };

  const scoreMeaning = getScoreMeaning(riskScore);

  return (
    <div className="report-card risk-score-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <ShieldAlert size={20} className="text-orange" />
          <h3>Observed Threat Signals & Risk Context</h3>
        </div>
        <span className="card-hint">Multi-factor security signals</span>
      </div>

      <div className="score-summary-layout">
        {/* SCORE DIAL & STUDENT SUMMARY */}
        <div className="score-dial-column">
          <div className={`score-dial-box ${getScoreColor(riskScore)}`}>
            <div className="score-number-display">
              <span className="score-value">{riskScore}</span>
              <span className="score-max">/ 100</span>
            </div>
            <span className="score-tier-label">{scoreMeaning.label}</span>
          </div>

          <div className="score-plain-expl">
            <p className="score-desc-text">{scoreMeaning.desc}</p>
            <div className="score-action-box">
              <strong>Tip:</strong> {scoreMeaning.action}
            </div>
            <span className="epistemic-disclaimer">
              * The score aggregates observable technical indicators rather than predicting certainty.
            </span>
          </div>
        </div>

        {/* EVIDENCE BREAKDOWN ACCORDION */}
        <div className="contributing-evidence-column">
          <div className="evidence-list-title">
            <strong>Detailed Checklist of Observed Signals:</strong>
            <span>{anomalies.length} signal{anomalies.length === 1 ? "" : "s"} evaluated</span>
          </div>

          {anomalies.length === 0 ? (
            <div className="no-indicators-note">
              <CheckCircle2 size={18} className="text-green" />
              <span>No critical anomalies or threat indicators detected in headers or payload.</span>
            </div>
          ) : (
            <div className="anomalies-accordion">
              {anomalies.map((anom, idx) => {
                const isExpanded = expandedIndex === idx;
                return (
                  <div
                    key={`${anom.code}-${idx}`}
                    className={`anomaly-item-card ${anom.severity?.toLowerCase() || "low"}`}
                  >
                    <div
                      className="anomaly-item-header"
                      onClick={() => toggleExpand(idx)}
                      role="button"
                      tabIndex={0}
                    >
                      <div className="anomaly-header-left">
                        {getSeverityBadge(anom.severity)}
                        <strong className="anomaly-title">{anom.title}</strong>
                      </div>
                      <div className="anomaly-header-right">
                        <span className="epistemic-tag">
                          {isExpanded ? "Hide evidence" : "View technical evidence"}
                        </span>
                        {isExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                      </div>
                    </div>

                    <p className="anomaly-inference-text">
                      {anom.inference || anom.title}
                    </p>

                    {isExpanded && (
                      <div className="anomaly-details-drawer">
                        {anom.fact && (
                          <div className="drawer-fact-row">
                            <span className="drawer-label">TECHNICAL FACT:</span>
                            <p className="drawer-val mono-text">{anom.fact}</p>
                          </div>
                        )}
                        {anom.limitations && anom.limitations.length > 0 && (
                          <div className="drawer-limitation-row">
                            <span className="drawer-label">KNOWN LIMITATIONS:</span>
                            <ul className="drawer-limitations-list">
                              {anom.limitations.map((lim, lIdx) => (
                                <li key={lIdx}>{lim}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default RiskScoreCard;
