import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  ArrowLeft,
  ScanSearch,
  History,
  Download,
  FolderSearch2,
  Share2,
  Check,
  ChevronDown,
  ChevronUp,
  Layers,
  FileCode2,
  Copy,
  CheckCircle2,
  Shield,
} from "lucide-react";
import { useVerification } from "../context/VerificationContext";
import ResultHeader from "../components/report/ResultHeader";
import RiskScoreCard from "../components/report/RiskScoreCard";
import CryptoVerificationCard from "../components/report/CryptoVerificationCard";
import EmailForensicsCard from "../components/report/EmailForensicsCard";
import GeoLocationCard from "../components/report/GeoLocationCard";
import URLIntelligenceCard from "../components/report/URLIntelligenceCard";
import AIThreatAnalysisCard from "../components/report/AIThreatAnalysisCard";
import EvidenceTimelineCard from "../components/report/EvidenceTimelineCard";

function Result() {
  const location = useLocation();
  const navigate = useNavigate();
  const { result: contextResult } = useVerification();
  const [showAllTech, setShowAllTech] = useState(true);
  const [showRawInspector, setShowRawInspector] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);

  const result = location.state?.result || contextResult;

  if (!result) {
    return (
      <div className="page empty-page text-center">
        <div className="empty-state-icon">
          <ScanSearch size={48} className="text-orange" />
        </div>
        <h1>No Active Notice Case</h1>
        <p className="empty-desc">
          Submit an email file, raw headers, or select a scenario preset to generate an evidence-driven verification report.
        </p>
        <Link to="/analyze" className="primary-button">
          Check a Notice
        </Link>
      </div>
    );
  }

  const copyRawJSON = () => {
    navigator.clipboard.writeText(JSON.stringify(result, null, 2));
    setCopiedRaw(true);
    setTimeout(() => setCopiedRaw(false), 2000);
  };

  return (
    <div className="page result-page">
      {/* TOP NAVIGATION BAR */}
      <div className="result-top-toolbar">
        <Link to="/analyze" className="back-link">
          <ArrowLeft size={16} />
          <span>Check Another Notice</span>
        </Link>

        <div className="toolbar-right-actions">
          <Link to="/investigations" className="secondary-button small">
            <FolderSearch2 size={15} />
            <span>All Checks</span>
          </Link>

          <Link to="/history" className="secondary-button small">
            <History size={15} />
            <span>Audit History</span>
          </Link>
        </div>
      </div>

      {/* LAYER 1: STUDENT VERDICT, ACTION CALLOUT, & WHAT WE FOUND */}
      <ResultHeader result={result} />

      {/* RISK SCORE & OBSERVED SIGNALS */}
      <RiskScoreCard
        riskScore={result.risk_score ?? 0}
        anomalies={result.anomalies || []}
      />

      {/* LAYER 2: DETAILED TECHNICAL FORENSIC EVIDENCE SECTION */}
      <div className="technical-evidence-master-section">
        <div className="tech-section-header">
          <div className="tech-title-group">
            <Layers size={20} className="text-orange" />
            <div>
              <h3>Detailed Technical Evidence</h3>
              <p className="tech-section-sub">
                In-depth forensic records for security analysts and institutional auditors.
              </p>
            </div>
          </div>

          <button
            type="button"
            className="secondary-button small toggle-all-btn"
            onClick={() => setShowAllTech(!showAllTech)}
          >
            <span>{showAllTech ? "Collapse Technical Panels" : "Expand All Technical Panels"}</span>
            {showAllTech ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>
        </div>

        {showAllTech && (
          <div className="technical-cards-stack">
            {/* 1. DETERMINISTIC CRYPTOGRAPHIC PROOF */}
            <CryptoVerificationCard
              cryptoData={result.cryptographic_verification}
            />

            {/* 2. EMAIL HEADER FORENSICS & RECEIVED CHAIN */}
            <EmailForensicsCard
              forensics={result.email_forensics}
            />

            {/* 3. GEOLOCATION & INFRASTRUCTURE INTELLIGENCE */}
            <GeoLocationCard
              geoData={result.geolocation_intelligence}
            />

            {/* 4. URL & DOMAIN THREAT INTEL */}
            <URLIntelligenceCard
              urls={result.url_intelligence || []}
            />

            {/* 5. AI CONTEXTUAL THREAT ENGINE */}
            <AIThreatAnalysisCard
              aiData={result.ai_threat_analysis}
            />

            {/* 6. FORENSIC EVIDENCE TIMELINE & EXPORT */}
            <EvidenceTimelineCard
              timeline={result.timeline || []}
              result={result}
            />
          </div>
        )}
      </div>

      {/* FULL FORENSIC REPORT / RAW TELEMETRY INSPECTOR (FOR JUDGES & AUDITORS) */}
      <div className="report-card raw-inspector-card">
        <div className="raw-inspector-header" onClick={() => setShowRawInspector(!showRawInspector)} role="button" tabIndex={0}>
          <div className="card-title-group">
            <FileCode2 size={18} className="text-orange" />
            <div>
              <strong>Open Detailed Forensic Telemetry</strong>
              <span className="raw-hint">Raw JSON payload & immutable proof anchors</span>
            </div>
          </div>
          <button type="button" className="secondary-button small">
            <span>{showRawInspector ? "Close Detailed Telemetry" : "Open Detailed Report"}</span>
            {showRawInspector ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          </button>
        </div>

        {showRawInspector && (
          <div className="raw-inspector-drawer">
            <div className="raw-toolbar">
              <span className="mono-text">Case Payload: {result.case_id || "CB-CASE"}</span>
              <button type="button" className="copy-button" onClick={copyRawJSON}>
                {copiedRaw ? <Check size={13} className="text-green" /> : <Copy size={13} />}
                <span>{copiedRaw ? "Copied JSON" : "Copy Raw JSON"}</span>
              </button>
            </div>
            <pre className="raw-json-pre">{JSON.stringify(result, null, 2)}</pre>
          </div>
        )}
      </div>
    </div>
  );
}

export default Result;