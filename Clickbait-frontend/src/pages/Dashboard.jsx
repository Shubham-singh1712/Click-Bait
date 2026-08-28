import { useState } from "react";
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
  ChevronDown,
  ChevronUp,
  ScanSearch,
  HelpCircle,
  CheckCircle2,
  XCircle,
  Info,
} from "lucide-react";
import { useVerification } from "../context/VerificationContext";
import { ResultBadge } from "../components/ResultBadge";

function Dashboard() {
  const { history } = useVerification();
  const [expandedHealth, setExpandedHealth] = useState(null);
  const [expandedArch, setExpandedArch] = useState(null);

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

  const toggleHealth = (key) => {
    setExpandedHealth(expandedHealth === key ? null : key);
  };

  const toggleArch = (key) => {
    setExpandedArch(expandedArch === key ? null : key);
  };

  return (
    <div className="page dashboard-page">
      <div className="page-header-row">
        <div>
          <div className="orange-label">
            <Activity size={14} />
            SECURITY OVERVIEW
          </div>
          <h1>Notice Verification & Threat Overview</h1>
          <p className="page-subtitle">
            See how notices and emails sent to students were evaluated across authenticity, warning signals, and safety checks.
          </p>
        </div>

        <div className="header-action-group">
          <Link to="/analyze" className="primary-button small">
            <ScanSearch size={16} />
            Check a Notice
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
          <span className="stat-caption">Notices processed</span>
        </div>

        <div className="stat-card stat-green">
          <div className="stat-icon">
            <ShieldCheck size={20} />
          </div>
          <span className="stat-label">Looks Genuine</span>
          <strong className="stat-value">{verifiedCount}</strong>
          <span className="stat-caption">Confirmed authentic</span>
        </div>

        <div className="stat-card stat-yellow">
          <div className="stat-icon">
            <AlertTriangle size={20} />
          </div>
          <span className="stat-label">Couldn't Confirm</span>
          <strong className="stat-value">{unverifiedCount}</strong>
          <span className="stat-caption">Verify before acting</span>
        </div>

        <div className="stat-card stat-red">
          <div className="stat-icon">
            <ShieldAlert size={20} />
          </div>
          <span className="stat-label">Warning Signs</span>
          <strong className="stat-value">{highRiskCount}</strong>
          <span className="stat-caption">Potential fraud or phishing</span>
        </div>

        <div className="stat-card stat-purple">
          <div className="stat-icon">
            <AlertOctagon size={20} />
          </div>
          <span className="stat-label">No Longer Valid</span>
          <strong className="stat-value">{revokedCount}</strong>
          <span className="stat-caption">Withdrawn / Replaced</span>
        </div>
      </div>

      {/* 2-COLUMN INTELLIGENCE METRICS */}
      <div className="dashboard-two-column-grid">
        {/* LEFT COLUMN: WHY SHOULD I BE CAREFUL? */}
        <div className="intel-card">
          <div className="intel-card-header">
            <div className="card-title-group">
              <Server size={18} className="text-orange" />
              <h3>Why should I be careful?</h3>
            </div>
            <span className="card-hint">Common warning signals</span>
          </div>

          <div className="student-findings-list">
            {/* Finding 1: SPF */}
            <div className={`student-finding-card ${spfFailures > 0 ? "has-warning" : "is-clean"}`}>
              <div
                className="finding-main-row"
                onClick={() => toggleHealth("spf")}
                role="button"
                tabIndex={0}
              >
                <div className="finding-header-info">
                  <div className="finding-title-row">
                    <strong>Sender couldn't be verified</strong>
                    <span className={`status-pill ${spfFailures > 0 ? "status-red" : "status-green"}`}>
                      {spfFailures > 0 ? `${spfFailures} flagged` : "All clear"}
                    </span>
                  </div>
                  <p className="finding-explanation">
                    The email could not be fully verified as coming from the organization it claims to represent.
                  </p>
                  <div className="finding-action-tip">
                    <span className="tip-label">Action:</span> Verify the sender address directly through the official campus portal.
                  </div>
                </div>
                <button type="button" className="expand-evidence-btn" aria-label="Toggle technical evidence">
                  {expandedHealth === "spf" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedHealth === "spf" && (
                <div className="technical-evidence-drawer">
                  <div className="drawer-heading">
                    <Info size={13} />
                    <span>TECHNICAL EVIDENCE (SPF AUTHENTICATION)</span>
                  </div>
                  <div className="tech-meta-grid">
                    <div className="tech-meta-item">
                      <span className="tech-key">Mechanism:</span>
                      <span className="tech-val">Sender Policy Framework (RFC 7208)</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Observed Failures:</span>
                      <span className="tech-val mono-text">{spfFailures} total in audit log</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Technical Meaning:</span>
                      <span className="tech-val">Sending IP was not authorized in the DNS TXT SPF record of the claimed From domain.</span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Finding 2: DKIM */}
            <div className={`student-finding-card ${dkimFailures > 0 ? "has-warning" : "is-clean"}`}>
              <div
                className="finding-main-row"
                onClick={() => toggleHealth("dkim")}
                role="button"
                tabIndex={0}
              >
                <div className="finding-header-info">
                  <div className="finding-title-row">
                    <strong>Email authenticity is uncertain</strong>
                    <span className={`status-pill ${dkimFailures > 0 ? "status-red" : "status-green"}`}>
                      {dkimFailures > 0 ? `${dkimFailures} flagged` : "All clear"}
                    </span>
                  </div>
                  <p className="finding-explanation">
                    We couldn't confirm that the message remained untouched while being sent.
                  </p>
                  <div className="finding-action-tip">
                    <span className="tip-label">Action:</span> Check if links or attachments look different from typical official announcements.
                  </div>
                </div>
                <button type="button" className="expand-evidence-btn" aria-label="Toggle technical evidence">
                  {expandedHealth === "dkim" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedHealth === "dkim" && (
                <div className="technical-evidence-drawer">
                  <div className="drawer-heading">
                    <Info size={13} />
                    <span>TECHNICAL EVIDENCE (DKIM SIGNATURES)</span>
                  </div>
                  <div className="tech-meta-grid">
                    <div className="tech-meta-item">
                      <span className="tech-key">Mechanism:</span>
                      <span className="tech-val">DomainKeys Identified Mail (RFC 6376)</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Observed Failures:</span>
                      <span className="tech-val mono-text">{dkimFailures} total in audit log</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Technical Meaning:</span>
                      <span className="tech-val">Cryptographic signature verification failed or body hash diverged in transit.</span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Finding 3: DMARC */}
            <div className={`student-finding-card ${dmarcFailures > 0 ? "has-warning" : "is-clean"}`}>
              <div
                className="finding-main-row"
                onClick={() => toggleHealth("dmarc")}
                role="button"
                tabIndex={0}
              >
                <div className="finding-header-info">
                  <div className="finding-title-row">
                    <strong>Sender and domain don't match</strong>
                    <span className={`status-pill ${dmarcFailures > 0 ? "status-red" : "status-green"}`}>
                      {dmarcFailures > 0 ? `${dmarcFailures} flagged` : "All clear"}
                    </span>
                  </div>
                  <p className="finding-explanation">
                    The sender information doesn't fully match the domain claiming to represent the organization.
                  </p>
                  <div className="finding-action-tip">
                    <span className="tip-label">Action:</span> Watch out for lookalike email addresses with slight spelling differences.
                  </div>
                </div>
                <button type="button" className="expand-evidence-btn" aria-label="Toggle technical evidence">
                  {expandedHealth === "dmarc" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedHealth === "dmarc" && (
                <div className="technical-evidence-drawer">
                  <div className="drawer-heading">
                    <Info size={13} />
                    <span>TECHNICAL EVIDENCE (DMARC POLICY ALIGNMENT)</span>
                  </div>
                  <div className="tech-meta-grid">
                    <div className="tech-meta-item">
                      <span className="tech-key">Mechanism:</span>
                      <span className="tech-val">Domain-based Message Authentication (RFC 7489)</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Observed Rejections:</span>
                      <span className="tech-val mono-text">{dmarcFailures} total in audit log</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Technical Meaning:</span>
                      <span className="tech-val">Domain alignment failed strict or relaxed policy enforcement.</span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Finding 4: Infrastructure */}
            <div className={`student-finding-card ${infraAnomalies > 0 ? "has-warning" : "is-clean"}`}>
              <div
                className="finding-main-row"
                onClick={() => toggleHealth("infra")}
                role="button"
                tabIndex={0}
              >
                <div className="finding-header-info">
                  <div className="finding-title-row">
                    <strong>Email came from an unusual location</strong>
                    <span className={`status-pill ${infraAnomalies > 0 ? "status-yellow" : "status-green"}`}>
                      {infraAnomalies > 0 ? `${infraAnomalies} unusual origins` : "Expected routes"}
                    </span>
                  </div>
                  <p className="finding-explanation">
                    The message appears to have originated from infrastructure that may not normally be associated with the claimed sender.
                  </p>
                  <div className="finding-action-tip">
                    <span className="tip-label">Action:</span> Do not trust payment or login links inside this email without confirmation.
                  </div>
                </div>
                <button type="button" className="expand-evidence-btn" aria-label="Toggle technical evidence">
                  {expandedHealth === "infra" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedHealth === "infra" && (
                <div className="technical-evidence-drawer">
                  <div className="drawer-heading">
                    <Info size={13} />
                    <span>TECHNICAL EVIDENCE (NETWORK & ASN TELEMETRY)</span>
                  </div>
                  <div className="tech-meta-grid">
                    <div className="tech-meta-item">
                      <span className="tech-key">Mechanism:</span>
                      <span className="tech-val">GeoIP & Autonomous System Number (ASN) Classification</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Observed Anomalies:</span>
                      <span className="tech-val mono-text">{infraAnomalies} flagged in audit log</span>
                    </div>
                    <div className="tech-meta-item">
                      <span className="tech-key">Technical Meaning:</span>
                      <span className="tech-val">Sender IP mapped to foreign VPS host, bulletproof hosting, or unassociated cloud provider.</span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN: HOW CLICKBAIT REACHED THIS RESULT */}
        <div className="intel-card">
          <div className="intel-card-header">
            <div className="card-title-group">
              <LockKeyhole size={18} className="text-orange" />
              <h3>How CLICKBAIT reached this result</h3>
            </div>
            <span className="card-hint">Multi-layer evaluation</span>
          </div>

          <div className="architecture-box">
            {/* Step 1 */}
            <div className="arch-layer">
              <div
                className="arch-layer-head"
                onClick={() => toggleArch("step1")}
                role="button"
                tabIndex={0}
              >
                <div>
                  <div className="layer-tag deterministic">1. Is the message genuinely from the organization?</div>
                  <p className="arch-plain-text">
                    We check registered identity, digital signatures, and message integrity.
                  </p>
                </div>
                <button type="button" className="expand-evidence-btn">
                  {expandedArch === "step1" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedArch === "step1" && (
                <div className="arch-tech-details">
                  <span className="tech-heading">Technical Mechanisms:</span>
                  <ul>
                    <li>Ed25519 asymmetric cryptographic signatures</li>
                    <li>SHA-256 canonical body & attachment hashing</li>
                    <li>Institutional Public Key & Notice Status Registry</li>
                  </ul>
                </div>
              )}
            </div>

            {/* Step 2 */}
            <div className="arch-layer">
              <div
                className="arch-layer-head"
                onClick={() => toggleArch("step2")}
                role="button"
                tabIndex={0}
              >
                <div>
                  <div className="layer-tag forensic">2. Does anything look technically suspicious?</div>
                  <p className="arch-plain-text">
                    We examine the sender, links, email route, domain, and origin.
                  </p>
                </div>
                <button type="button" className="expand-evidence-btn">
                  {expandedArch === "step2" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedArch === "step2" && (
                <div className="arch-tech-details">
                  <span className="tech-heading">Technical Mechanisms:</span>
                  <ul>
                    <li>RFC822 Received hop chain tracing & MTA timestamp analysis</li>
                    <li>SPF, DKIM, and DMARC alignment verification</li>
                    <li>GeoIP, ASN routing & bulletproof host detection</li>
                    <li>URL token analysis & IP-based redirection checking</li>
                  </ul>
                </div>
              )}
            </div>

            {/* Step 3 */}
            <div className="arch-layer">
              <div
                className="arch-layer-head"
                onClick={() => toggleArch("step3")}
                role="button"
                tabIndex={0}
              >
                <div>
                  <div className="layer-tag probabilistic">3. Does the message show signs of fraud or manipulation?</div>
                  <p className="arch-plain-text">
                    Our AI looks for suspicious language, impersonation, urgency, credential requests, and other warning signs.
                  </p>
                </div>
                <button type="button" className="expand-evidence-btn">
                  {expandedArch === "step3" ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </button>
              </div>

              {expandedArch === "step3" && (
                <div className="arch-tech-details">
                  <span className="tech-heading">Technical Mechanisms:</span>
                  <ul>
                    <li>Social engineering & psychological pressure classification</li>
                    <li>Credential harvesting intent extraction</li>
                    <li>Artificial urgency & financial extortion heuristics</li>
                    <li>AI findings explicitly surfaced with confidence bounds</li>
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* RECENT INVESTIGATIONS FEED */}
      <div className="intel-card recent-cases-section">
        <div className="intel-card-header">
          <div className="card-title-group">
            <Activity size={18} className="text-orange" />
            <h3>Recent Verification Checks</h3>
          </div>
          <Link to="/investigations" className="card-header-link">
            See All Checks <ChevronRight size={15} />
          </Link>
        </div>

        <div className="recent-cases-table">
          <div className="table-header-row">
            <span>Case ID</span>
            <span>Sender</span>
            <span>Subject</span>
            <span>Verdict</span>
            <span>Origin</span>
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
                {c.email_forensics?.subject || c.explanation || "Notice Check"}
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