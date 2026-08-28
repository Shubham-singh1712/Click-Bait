import { Link } from "react-router-dom";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  AlertOctagon,
  Activity,
  ArrowRight,
  Globe2,
  LockKeyhole,
  Cpu,
  Server,
  Layers,
  Sparkles,
  Link as LinkIcon,
  ChevronRight,
  ScanSearch,
} from "lucide-react";
import { useVerification } from "../context/VerificationContext";
import { ResultBadge } from "../components/ResultBadge";

function Dashboard() {
  const { history } = useVerification();

  const totalAnalyzed = history.length;
  const verifiedCount = history.filter(
    (c) => c.verification_status === "VERIFIED"
  ).length;
  const unverifiedCount = history.filter(
    (c) => c.verification_status === "UNVERIFIED"
  ).length;
  const highRiskCount = history.filter(
    (c) =>
      c.verification_status === "HIGH_RISK" ||
      c.verification_status === "HIGH RISK" ||
      c.threat_level === "CRITICAL"
  ).length;
  const revokedCount = history.filter(
    (c) => c.verification_status === "REVOKED"
  ).length;

  // Compute Auth failures from history
  const spfFailures = history.filter(
    (c) => c.email_forensics?.authentication?.spf?.status === "fail"
  ).length;
  const dkimFailures = history.filter(
    (c) => c.email_forensics?.authentication?.dkim?.status === "fail"
  ).length;
  const dmarcFailures = history.filter(
    (c) => c.email_forensics?.authentication?.dmarc?.status === "fail"
  ).length;

  // Compute Geo / Infrastructure Anomalies
  const infraAnomalies = history.filter(
    (c) => c.geolocation_intelligence?.is_anomaly
  ).length;

  return (
    <div className="page dashboard-page">
      <div className="page-header-row">
        <div>
          <div className="orange-label">
            <Activity size={14} />
            SECURITY INTELLIGENCE
          </div>
          <h1>Forensic Threat Intelligence Dashboard</h1>
          <p className="page-subtitle">
            Real-time telemetry on analyzed email communications, authentication failures, cryptographic signatures, and sending infrastructure anomalies.
          </p>
        </div>

        <div className="header-action-group">
          <Link to="/analyze" className="primary-button small">
            <ScanSearch size={16} />
            Analyze Email
          </Link>
        </div>
      </div>

      {/* TOP METRICS 5-GRID */}
      <div className="stats-grid-5">
        <div className="stat-card stat-orange">
          <div className="stat-icon">
            <Activity size={20} />
          </div>
          <span className="stat-label">Total Analyzed</span>
          <strong className="stat-value">{totalAnalyzed}</strong>
          <span className="stat-caption">Processed emails</span>
        </div>

        <div className="stat-card stat-green">
          <div className="stat-icon">
            <ShieldCheck size={20} />
          </div>
          <span className="stat-label">Cryptographically Verified</span>
          <strong className="stat-value">{verifiedCount}</strong>
          <span className="stat-caption">Valid Ed25519 signature</span>
        </div>

        <div className="stat-card stat-yellow">
          <div className="stat-icon">
            <AlertTriangle size={20} />
          </div>
          <span className="stat-label">Unverified / Modified</span>
          <strong className="stat-value">{unverifiedCount}</strong>
          <span className="stat-caption">Integrity unanchored</span>
        </div>

        <div className="stat-card stat-red">
          <div className="stat-icon">
            <ShieldAlert size={20} />
          </div>
          <span className="stat-label">High Risk Threats</span>
          <strong className="stat-value">{highRiskCount}</strong>
          <span className="stat-caption">Phishing & spoofing</span>
        </div>

        <div className="stat-card stat-purple">
          <div className="stat-icon">
            <AlertOctagon size={20} />
          </div>
          <span className="stat-label">Revoked Notices</span>
          <strong className="stat-value">{revokedCount}</strong>
          <span className="stat-caption">Superseded on-chain</span>
        </div>
      </div>

      {/* 2-COLUMN INTELLIGENCE METRICS */}
      <div className="dashboard-two-column-grid">
        {/* LEFT COLUMN: AUTHENTICATION & INFRASTRUCTURE */}
        <div className="intel-card">
          <div className="intel-card-header">
            <div className="card-title-group">
              <Server size={18} className="text-orange" />
              <h3>Authentication & Infrastructure Health</h3>
            </div>
          </div>

          <div className="breakdown-list">
            <div className="breakdown-item">
              <div className="breakdown-info">
                <strong>SPF Authentication Failures</strong>
                <span>Unauthorized sender IPs attempting domain spoofing</span>
              </div>
              <span className={`breakdown-count ${spfFailures > 0 ? "text-red" : "text-green"}`}>
                {spfFailures}
              </span>
            </div>

            <div className="breakdown-item">
              <div className="breakdown-info">
                <strong>DKIM Signature Failures</strong>
                <span>Tampered message headers or invalid cryptographic keys</span>
              </div>
              <span className={`breakdown-count ${dkimFailures > 0 ? "text-red" : "text-green"}`}>
                {dkimFailures}
              </span>
            </div>

            <div className="breakdown-item">
              <div className="breakdown-info">
                <strong>DMARC Strict Policy Rejections</strong>
                <span>Failed domain alignment policy enforcement</span>
              </div>
              <span className={`breakdown-count ${dmarcFailures > 0 ? "text-red" : "text-green"}`}>
                {dmarcFailures}
              </span>
            </div>

            <div className="breakdown-item">
              <div className="breakdown-info">
                <strong>Sending Infrastructure Anomalies</strong>
                <span>Foreign VPS, Tor exit nodes, or anomalous ASN origins</span>
              </div>
              <span className={`breakdown-count ${infraAnomalies > 0 ? "text-yellow" : "text-green"}`}>
                {infraAnomalies}
              </span>
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: CORE SECURITY PRINCIPLE & VERIFICATION MODEL */}
        <div className="intel-card">
          <div className="intel-card-header">
            <div className="card-title-group">
              <LockKeyhole size={18} className="text-orange" />
              <h3>Evidentiary Architecture</h3>
            </div>
          </div>

          <div className="architecture-box">
            <div className="arch-layer">
              <div className="layer-tag deterministic">Layer 1: Deterministic Proof</div>
              <p>
                Ed25519 digital signatures and SHA-256 hash matching against the institutional public key registry.
              </p>
            </div>

            <div className="arch-layer">
              <div className="layer-tag forensic">Layer 2: Header & GeoIP Forensics</div>
              <p>
                RFC822 hop chain tracing, SPF/DKIM validation, and Autonomous System (ASN) route inspection.
              </p>
            </div>

            <div className="arch-layer">
              <div className="layer-tag probabilistic">Layer 3: AI Cognitive Threat Model</div>
              <p>
                Identifies psychological urgency, credential harvesting intent, and institutional impersonation.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* RECENT INVESTIGATIONS FEED */}
      <div className="intel-card recent-cases-section">
        <div className="intel-card-header">
          <div className="card-title-group">
            <Activity size={18} className="text-orange" />
            <h3>Recent Forensic Investigations</h3>
          </div>
          <Link to="/investigations" className="card-header-link">
            View All Investigations <ChevronRight size={15} />
          </Link>
        </div>

        <div className="recent-cases-table">
          <div className="table-header-row">
            <span>Case ID</span>
            <span>Sender</span>
            <span>Subject</span>
            <span>Verdict</span>
            <span>Origin IP</span>
            <span>Date</span>
          </div>

          {history.slice(0, 5).map((c, idx) => (
            <Link
              key={c.case_id || idx}
              to="/result"
              state={{ result: c }}
              className="table-data-row"
            >
              <span className="mono-text case-col">{c.case_id || `CB-${c.id}`}</span>
              <span className="sender-col">
                {c.email_forensics?.from || c.claimed_issuer || "Unknown"}
              </span>
              <span className="subject-col">
                {c.email_forensics?.subject || c.explanation || "Case Record"}
              </span>
              <span className="badge-col">
                <ResultBadge status={c.verification_status} />
              </span>
              <span className="mono-text ip-col">
                {c.geolocation_intelligence?.origin_ip || "127.0.0.1"}
              </span>
              <span className="date-col">
                {c.created_at_utc ? new Date(c.created_at_utc).toLocaleDateString() : "Today"}
              </span>
            </Link>
          ))}
        </div>
      </div>
    </div>
  );
}

export default Dashboard;