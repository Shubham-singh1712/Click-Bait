import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  ArrowLeft,
  ScanSearch,
  History,
  Download,
  FolderSearch2,
  Share2,
  Check,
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

  const result = location.state?.result || contextResult;

  if (!result) {
    return (
      <div className="page empty-page text-center">
        <div className="empty-state-icon">
          <ScanSearch size={48} className="text-orange" />
        </div>
        <h1>No Active Forensic Case</h1>
        <p className="empty-desc">
          Submit an email file, raw headers, or select a scenario preset to generate an evidence-driven forensic intelligence report.
        </p>
        <Link to="/analyze" className="primary-button">
          Analyze an Email
        </Link>
      </div>
    );
  }

  return (
    <div className="page result-page">
      {/* TOP NAVIGATION BAR */}
      <div className="result-top-toolbar">
        <Link to="/analyze" className="back-link">
          <ArrowLeft size={16} />
          <span>Analyze Another Email</span>
        </Link>

        <div className="toolbar-right-actions">
          <Link to="/investigations" className="secondary-button small">
            <FolderSearch2 size={15} />
            <span>All Investigations</span>
          </Link>

          <Link to="/history" className="secondary-button small">
            <History size={15} />
            <span>Audit History</span>
          </Link>
        </div>
      </div>

      {/* 1. REPORT HEADER & VERDICT */}
      <ResultHeader result={result} />

      {/* 2. RISK SCORE & CONTRIBUTING ANOMALIES */}
      <RiskScoreCard
        riskScore={result.risk_score ?? 0}
        anomalies={result.anomalies || []}
      />

      {/* 3. DETERMINISTIC CRYPTOGRAPHIC PROOF CARD */}
      <CryptoVerificationCard
        cryptoData={result.cryptographic_verification}
      />

      {/* 4. EMAIL HEADER FORENSICS & RECEIVED CHAIN */}
      <EmailForensicsCard
        forensics={result.email_forensics}
      />

      {/* 5. GEOLOCATION & INFRASTRUCTURE INTELLIGENCE */}
      <GeoLocationCard
        geoData={result.geolocation_intelligence}
      />

      {/* 6. URL & DOMAIN THREAT INTEL */}
      <URLIntelligenceCard
        urls={result.url_intelligence || []}
      />

      {/* 7. AI CONTEXTUAL THREAT ENGINE */}
      <AIThreatAnalysisCard
        aiData={result.ai_threat_analysis}
      />

      {/* 8. FORENSIC EVIDENCE TIMELINE & EXPORT */}
      <EvidenceTimelineCard
        timeline={result.timeline || []}
        result={result}
      />
    </div>
  );
}

export default Result;