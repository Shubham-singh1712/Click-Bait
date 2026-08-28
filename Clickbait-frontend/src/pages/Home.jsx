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
              <span className="demo-metric text-green">Risk: 8/100</span>
              <span className="demo-action">
                Inspect Report <ChevronRight size={15} />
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
              <span className="demo-metric text-yellow">Risk: 58/100</span>
              <span className="demo-action">
                Inspect Report <ChevronRight size={15} />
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
              <span className="demo-metric text-red">Risk: 92/100</span>
              <span className="demo-action">
                Inspect Report <ChevronRight size={15} />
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
              <span className="demo-metric text-purple">Risk: 45/100</span>
              <span className="demo-action">
                Inspect Report <ChevronRight size={15} />
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* CORE FOUR STATES */}
      <section className="states-explanation-section">
        <div className="section-header">
          <div className="orange-label">EVIDENTIARY TAXONOMY</div>
          <h2>Four Definitive Assessment States</h2>
          <p className="section-subtitle">
            CLICKBAIT refuses vague percentages. Every verdict is anchored in deterministic evidence and contextual intelligence.
          </p>
        </div>

        <div className="states-grid">
          <div className="state-expl-card border-green">
            <div className="state-icon green-bg">
              <ShieldCheck size={22} />
            </div>
            <h4>VERIFIED</h4>
            <p>
              Cryptographic verification succeeded. Document hash matches the institutional registry and notice is active.
            </p>
          </div>

          <div className="state-expl-card border-yellow">
            <div className="state-icon yellow-bg">
              <AlertTriangle size={22} />
            </div>
            <h4>UNVERIFIED</h4>
            <p>
              Authenticity could not be established or content hash has diverged. Does not inherently mean malicious, but caution required.
            </p>
          </div>

          <div className="state-expl-card border-red">
            <div className="state-icon red-bg">
              <ShieldAlert size={22} />
            </div>
            <h4>HIGH RISK</h4>
            <p>
              Multiple independent technical indicators (SPF/DMARC failure, rogue ASN, suspicious URLs, AI urgency) demand caution.
            </p>
          </div>

          <div className="state-expl-card border-purple">
            <div className="state-icon purple-bg">
              <AlertOctagon size={22} />
            </div>
            <h4>REVOKED</h4>
            <p>
              Notice was previously authentic, but the registered issuing authority has formally revoked or superseded it.
            </p>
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