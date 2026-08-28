import { Link, useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  ShieldAlert,
  ArrowRight,
  CheckCircle2,
  Globe2,
  LockKeyhole,
  Cpu,
  Fingerprint,
  MailCheck,
  Sparkles,
  AlertTriangle,
  XCircle,
  AlertOctagon,
  ChevronRight,
  Radio,
  FileText,
  RotateCcw,
  ArrowDown,
} from "lucide-react";
import { useVerification } from "../context/VerificationContext";
import { DEMO_CASES } from "../services/demoCases";

function Home() {
  const navigate = useNavigate();
  const { addHistory, setResult } = useVerification();

  const handleLaunchDemo = (caseKey) => {
    const selectedCase = DEMO_CASES[caseKey];
    if (selectedCase) {
      addHistory(selectedCase);
      setResult(selectedCase);
      navigate("/result", { state: { result: selectedCase } });
    }
  };

  return (
    <div className="page home-page">
      {/* HERO SECTION */}
      <section className="hero">
        <div className="hero-badge">
          <span className="pulse-dot" />
          FORENSIC INTELLIGENCE & THREAT DETECTION
        </div>

        <h1>
          CLICKBAIT
          <br />
          <span className="gradient-text">Don't Guess. Verify.</span>
        </h1>

        <p className="hero-description">
          AI-powered email threat detection with cryptographic verification,
          geolocation intelligence and header forensics. Determine whether
          institutional emails and circulars are genuine before you act.
        </p>

        <div className="hero-actions">
          <Link to="/analyze" className="primary-button hero-cta">
            Analyze an Email
            <ArrowRight size={19} />
          </Link>

          <Link to="/dashboard" className="secondary-button">
            View Security Dashboard
          </Link>
        </div>

        <div className="trust-points">
          <div>
            <LockKeyhole size={16} />
            Ed25519 Cryptographic Proof
          </div>
          <div>
            <Globe2 size={16} />
            GeoIP & Sending ASN Tracing
          </div>
          <div>
            <Cpu size={16} />
            Contextual AI Threat Engine
          </div>
          <div>
            <Fingerprint size={16} />
            SHA-256 Provenance Ledger
          </div>
        </div>
      </section>

      {/* QUICK DEMO PRESETS */}
      <section className="demo-presets-section">
        <div className="section-header">
          <div className="orange-label">
            <Radio size={14} className="animate-pulse" />
            INSTANT SCENARIO LAB
          </div>
          <h2>Experience Forensic Detection Scenarios</h2>
          <p className="section-subtitle">
            Explore how CLICKBAIT investigates different threat vectors across authentic, altered, and malicious emails.
          </p>
        </div>

        <div className="demo-cards-grid">
          {/* Preset 1: Verified */}
          <div
            className="demo-case-card demo-verified"
            onClick={() => handleLaunchDemo("verified")}
            role="button"
            tabIndex={0}
          >
            <div className="demo-card-top">
              <span className="demo-badge badge-green">
                <CheckCircle2 size={14} /> VERIFIED
              </span>
              <span className="demo-id">CB-2026-9104</span>
            </div>
            <h3>Legitimate Campus Placement Drive</h3>
            <p>
              Signed by KIIT Placement authority. Valid Ed25519 signature, matching content hash, clean NKN sending ASN.
            </p>
            <div className="demo-card-footer">
              <span className="demo-metric text-green">Risk signals: 8/100</span>
              <span className="demo-action">
                See Why <ChevronRight size={15} />
              </span>
            </div>
          </div>

          {/* Preset 2: Tampered / Modified */}
          <div
            className="demo-case-card demo-tampered"
            onClick={() => handleLaunchDemo("tampered")}
            role="button"
            tabIndex={0}
          >
            <div className="demo-card-top">
              <span className="demo-badge badge-yellow">
                <AlertTriangle size={14} /> UNVERIFIED
              </span>
              <span className="demo-id">CB-2026-7832</span>
            </div>
            <h3>Altered Supplementary Exam Circular</h3>
            <p>
              Authentic circular format but modified body hash. Embedded payment link redirects to an unverified external VPS.
            </p>
            <div className="demo-card-footer">
              <span className="demo-metric text-yellow">Risk signals: 58/100</span>
              <span className="demo-action">
                See Why <ChevronRight size={15} />
              </span>
            </div>
          </div>

          {/* Preset 3: High Risk Phishing */}
          <div
            className="demo-case-card demo-danger"
            onClick={() => handleLaunchDemo("high_risk")}
            role="button"
            tabIndex={0}
          >
            <div className="demo-card-top">
              <span className="demo-badge badge-red">
                <XCircle size={14} /> HIGH RISK
              </span>
              <span className="demo-id">CB-2026-1049</span>
            </div>
            <h3>Urgent Banking Suspension Phish</h3>
            <p>
              Spoofed SBI address from Amsterdam bulletproof host. SPF/DMARC fail, raw IP phishing link, executable attachment.
            </p>
            <div className="demo-card-footer">
              <span className="demo-metric text-red">Risk signals: 92/100</span>
              <span className="demo-action">
                See Why <ChevronRight size={15} />
              </span>
            </div>
          </div>

          {/* Preset 4: Revoked Notice */}
          <div
            className="demo-case-card demo-revoked"
            onClick={() => handleLaunchDemo("revoked")}
            role="button"
            tabIndex={0}
          >
            <div className="demo-card-top">
              <span className="demo-badge badge-purple">
                <AlertOctagon size={14} /> REVOKED
              </span>
              <span className="demo-id">CB-2026-4421</span>
            </div>
            <h3>Superseded Scholarship Guideline</h3>
            <p>
              Originally signed by Ministry of Education, but officially revoked in the registry due to updated eligibility rules.
            </p>
            <div className="demo-card-footer">
              <span className="demo-metric text-purple">Risk signals: 45/100</span>
              <span className="demo-action">
                See Why <ChevronRight size={15} />
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* CORE FOUR STATES - VERIFICATION DECISION SYSTEM */}
      <section className="states-explanation-section">
        <div className="section-header">
          <div className="orange-label">EVIDENTIARY TAXONOMY</div>
          <h2>
            One Verification.
            <br />
            Four Possible Outcomes.
          </h2>
          <p className="section-subtitle">
            CLICKBAIT does not ask students to guess. It combines authenticity, integrity, threat indicators and institutional evidence before giving a clear verdict.
          </p>
        </div>

        {/* DECISION FLOW VISUAL PIPELINE */}
        <div className="decision-flow-pipeline">
          <div className="flow-card flow-input-card">
            <div className="flow-step-tag">INPUT / EVIDENCE</div>
            <div className="flow-node-body">
              <div className="flow-node-icon input-accent">
                <FileText size={20} />
              </div>
              <div className="flow-node-details">
                <div className="flow-node-title">DIGITAL NOTICE</div>
                <div className="flow-node-subtitle">Email / Circular / SMS</div>
              </div>
            </div>
          </div>

          <div className="flow-arrow-separator">
            <div className="flow-arrow-line"></div>
            <ArrowRight className="flow-arrow-icon desktop-icon" size={18} />
            <ArrowDown className="flow-arrow-icon mobile-icon" size={18} />
          </div>

          {/* 4 COMPACT EVIDENCE CHECKPOINTS */}
          <div className="flow-checkpoints-card">
            <div className="checkpoints-meta">
              <span className="cp-pulse-dot"></span>
              <span>4 FORENSIC CHECKPOINTS</span>
            </div>
            <div className="checkpoints-grid">
              <div className="checkpoint-item">
                <div className="cp-icon">
                  <Fingerprint size={16} />
                </div>
                <div className="cp-content">
                  <span className="cp-label">AUTHENTICITY</span>
                  <span className="cp-question">"Who sent it?"</span>
                </div>
              </div>

              <div className="checkpoint-item">
                <div className="cp-icon">
                  <LockKeyhole size={16} />
                </div>
                <div className="cp-content">
                  <span className="cp-label">INTEGRITY</span>
                  <span className="cp-question">"Was it changed?"</span>
                </div>
              </div>

              <div className="checkpoint-item">
                <div className="cp-icon">
                  <Radio size={16} />
                </div>
                <div className="cp-content">
                  <span className="cp-label">THREAT SIGNALS</span>
                  <span className="cp-question">"Looks dangerous?"</span>
                </div>
              </div>

              <div className="checkpoint-item">
                <div className="cp-icon">
                  <RotateCcw size={16} />
                </div>
                <div className="cp-content">
                  <span className="cp-label">STATUS</span>
                  <span className="cp-question">"Is it still valid?"</span>
                </div>
              </div>
            </div>
          </div>

          <div className="flow-arrow-separator">
            <div className="flow-arrow-line"></div>
            <ArrowRight className="flow-arrow-icon desktop-icon" size={18} />
            <ArrowDown className="flow-arrow-icon mobile-icon" size={18} />
          </div>

          <div className="flow-card flow-verdict-card">
            <div className="flow-step-tag">DETERMINISTIC VERDICT</div>
            <div className="flow-node-body">
              <div className="flow-node-icon verdict-accent">
                <ShieldCheck size={20} />
              </div>
              <div className="flow-node-details">
                <div className="flow-node-title">FINAL STATUS</div>
                <div className="flow-node-subtitle">4 Definitive States</div>
              </div>
            </div>
          </div>
        </div>

        {/* FOUR DISTINCT OUTCOME PANELS */}
        <div className="decision-outcomes-list">
          {/* VERIFIED */}
          <div
            className="outcome-panel panel-verified"
            onClick={() => handleLaunchDemo("verified")}
            role="button"
            tabIndex={0}
          >
            <div className="outcome-header-col">
              <div className="outcome-icon-badge badge-verified">
                <ShieldCheck size={24} />
              </div>
              <div className="outcome-header-text">
                <div className="outcome-status-title text-green">
                  ✓ VERIFIED
                </div>
                <div className="outcome-tagline">Authenticity confirmed</div>
              </div>
            </div>

            <div className="outcome-desc-col">
              <div className="evidence-type-badge type-verified">
                Trustworthy Evidence
              </div>
              <p className="outcome-text">
                The notice matches a trusted institutional record and its contents have not been altered.
              </p>
            </div>

            <div className="outcome-chips-col">
              <div className="chips-wrapper">
                <span className="evidence-chip chip-green">
                  <span className="chip-dot">•</span> Trusted issuer
                </span>
                <span className="evidence-chip chip-green">
                  <span className="chip-dot">•</span> Content matches
                </span>
                <span className="evidence-chip chip-green">
                  <span className="chip-dot">•</span> Active notice
                </span>
              </div>
              <div className="outcome-inspect-action">
                <span>View evidence</span>
                <ChevronRight size={15} />
              </div>
            </div>
          </div>

          {/* UNVERIFIED */}
          <div
            className="outcome-panel panel-unverified"
            onClick={() => handleLaunchDemo("unverified")}
            role="button"
            tabIndex={0}
          >
            <div className="outcome-header-col">
              <div className="outcome-icon-badge badge-unverified">
                <AlertTriangle size={24} />
              </div>
              <div className="outcome-header-text">
                <div className="outcome-status-title text-yellow">
                  ⚠ UNVERIFIED
                </div>
                <div className="outcome-tagline">Authenticity could not be confirmed</div>
              </div>
            </div>

            <div className="outcome-desc-col">
              <div className="evidence-type-badge type-unverified">
                Insufficient Evidence (Not Malicious)
              </div>
              <p className="outcome-text">
                We could not establish that the notice came from a trusted source. This does not automatically mean it is malicious.
              </p>
            </div>

            <div className="outcome-chips-col">
              <div className="chips-wrapper">
                <span className="evidence-chip chip-yellow">
                  <span className="chip-dot">•</span> Source unclear
                </span>
                <span className="evidence-chip chip-yellow">
                  <span className="chip-dot">•</span> Verification incomplete
                </span>
                <span className="evidence-chip chip-yellow">
                  <span className="chip-dot">•</span> Proceed carefully
                </span>
              </div>
              <div className="outcome-inspect-action">
                <span>View evidence</span>
                <ChevronRight size={15} />
              </div>
            </div>
          </div>

          {/* HIGH RISK */}
          <div
            className="outcome-panel panel-high-risk"
            onClick={() => handleLaunchDemo("high_risk")}
            role="button"
            tabIndex={0}
          >
            <div className="outcome-header-col">
              <div className="outcome-icon-badge badge-high-risk">
                <ShieldAlert size={24} />
              </div>
              <div className="outcome-header-text">
                <div className="outcome-status-title text-red">
                  ! HIGH RISK
                </div>
                <div className="outcome-tagline">Strong warning signals detected</div>
              </div>
            </div>

            <div className="outcome-desc-col">
              <div className="evidence-type-badge type-high-risk">
                Evidence of Danger
              </div>
              <p className="outcome-text">
                Multiple independent warning signs suggest that interacting with this notice could be unsafe.
              </p>
            </div>

            <div className="outcome-chips-col">
              <div className="chips-wrapper">
                <span className="evidence-chip chip-red">
                  <span className="chip-dot">•</span> Suspicious sender
                </span>
                <span className="evidence-chip chip-red">
                  <span className="chip-dot">•</span> Dangerous link
                </span>
                <span className="evidence-chip chip-red">
                  <span className="chip-dot">•</span> Threat indicators
                </span>
              </div>
              <div className="outcome-inspect-action">
                <span>View evidence</span>
                <ChevronRight size={15} />
              </div>
            </div>
          </div>

          {/* REVOKED */}
          <div
            className="outcome-panel panel-revoked"
            onClick={() => handleLaunchDemo("revoked")}
            role="button"
            tabIndex={0}
          >
            <div className="outcome-header-col">
              <div className="outcome-icon-badge badge-revoked">
                <RotateCcw size={24} />
              </div>
              <div className="outcome-header-text">
                <div className="outcome-status-title text-purple">
                  ↻ REVOKED
                </div>
                <div className="outcome-tagline">Previously valid — no longer active</div>
              </div>
            </div>

            <div className="outcome-desc-col">
              <div className="evidence-type-badge type-revoked">
                Withdrawn / Superseded
              </div>
              <p className="outcome-text">
                The notice was once authentic, but the issuing authority has withdrawn or replaced it.
              </p>
            </div>

            <div className="outcome-chips-col">
              <div className="chips-wrapper">
                <span className="evidence-chip chip-purple">
                  <span className="chip-dot">•</span> Previously verified
                </span>
                <span className="evidence-chip chip-purple">
                  <span className="chip-dot">•</span> Authority changed status
                </span>
                <span className="evidence-chip chip-purple">
                  <span className="chip-dot">•</span> Do not rely on old notice
                </span>
              </div>
              <div className="outcome-inspect-action">
                <span>View evidence</span>
                <ChevronRight size={15} />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* FORENSIC ENGINE PILLARS */}
      <section className="features-section">
        <div className="section-header">
          <div className="orange-label">ARCHITECTURE</div>
          <h2>Multi-Layered Forensic Defense</h2>
        </div>

        <div className="feature-grid">
          <div className="feature-card">
            <div className="feature-icon">
              <MailCheck size={24} />
            </div>
            <h3>Email Header Forensics</h3>
            <p>
              Parses RFC822 Received chains, extracts intermediate MTA hops, verifies SPF/DKIM/DMARC, and isolates Reply-To discrepancies.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">
              <Globe2 size={24} />
            </div>
            <h3>GeoLocation & Infrastructure</h3>
            <p>
              Enriches sender IP with ASN, organization, and infrastructure classification (Cloud, ISP, Tor, Bulletproof) with epistemic disclaimers.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">
              <LockKeyhole size={24} />
            </div>
            <h3>Cryptographic Integrity</h3>
            <p>
              Deterministic Ed25519 signature validation against the trusted institutional registry. AI never overrides mathematical proof.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">
              <Cpu size={24} />
            </div>
            <h3>AI Threat Analysis</h3>
            <p>
              Detects psychological urgency manipulation, credential harvesting intent, and institutional impersonation tactics.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">
              <Fingerprint size={24} />
            </div>
            <h3>Tamper-Proof Provenance</h3>
            <p>
              Generates immutable SHA-256 evidence digests and verifiable audit receipts ready for blockchain anchoring.
            </p>
          </div>

          <div className="feature-card">
            <div className="feature-icon">
              <Sparkles size={24} />
            </div>
            <h3>Student-Friendly Clarity</h3>
            <p>
              Translates complex low-level SMTP and cryptographic telemetry into actionable, plain-English security guidance.
            </p>
          </div>
        </div>
      </section>

      {/* BOTTOM CTA STRIP */}
      <section className="bottom-cta-strip">
        <div>
          <h3>Ready to inspect an incoming email?</h3>
          <p>Drop a .eml file or paste raw email headers for deep forensic decomposition.</p>
        </div>
        <Link to="/analyze" className="primary-button">
          Launch Analysis Console
          <ArrowRight size={18} />
        </Link>
      </section>
    </div>
  );
}

export default Home;