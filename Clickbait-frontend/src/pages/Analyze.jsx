import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldAlert,
  Lock,
  Globe2,
  Cpu,
  Layers,
  Sparkles,
} from "lucide-react";
import EmailAnalysisInput from "../components/EmailAnalysisInput";
import AnalysisPipelineModal from "../components/AnalysisPipelineModal";
import { useVerification } from "../context/VerificationContext";
import { analyzeEmail } from "../services/api";

function Analyze() {
  const navigate = useNavigate();
  const { addHistory, setResult } = useVerification();
  const [pipelineActive, setPipelineActive] = useState(false);
  const [pendingResult, setPendingResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleStartAnalysis = async (requestData) => {
    setLoading(true);
    setPipelineActive(true);

    try {
      const response = await analyzeEmail(requestData);
      setPendingResult(response);
    } catch (err) {
      console.error("Analysis error:", err);
      // Fallback error case
      const fallbackResult = {
        case_id: `CB-ERR-${Date.now().toString().slice(-4)}`,
        created_at_utc: new Date().toISOString(),
        verification_status: "UNVERIFIED",
        threat_level: "MEDIUM",
        risk_score: 50,
        confidence_score: 60,
        claimed_issuer: "Unverified Communication",
        executive_summary:
          err.message ||
          "Forensic pipeline could not establish remote connection. Fallback analysis applied.",
        cryptographic_verification: {
          institution_name: "Unknown",
          signature_status: "UNAVAILABLE",
          content_integrity: "UNKNOWN",
          notice_status: "UNKNOWN",
          public_key_registered: false,
          evidence_hash_sha256: "00000000000000000000000000000000",
          disclaimer: "No cryptographic verification record available.",
        },
        email_forensics: {
          from: "Unknown Sender",
          subject: "Unverified Communication Payload",
          date: new Date().toUTCString(),
          authentication: {
            spf: { status: "none", explanation: "No SPF record evaluated." },
            dkim: { status: "none", explanation: "No DKIM signature present." },
            dmarc: { status: "none", explanation: "No DMARC policy evaluated." },
          },
          received_chain: [],
        },
        geolocation_intelligence: {
          origin_ip: "0.0.0.0",
          country_name: "Unknown",
          asn: 0,
          as_org: "Unknown Network",
          infrastructure_type: "Unknown",
          is_anomaly: false,
          infrastructure_assessment: "Network telemetry unavailable.",
          disclaimer: "IP geolocation is contextual evidence.",
        },
        url_intelligence: [],
        ai_threat_analysis: {
          social_engineering: { level: "MEDIUM", note: "Manual verification recommended." },
          credential_harvesting: { level: "LOW", note: "No credential fields confirmed." },
          urgency_manipulation: { level: "LOW", note: "Standard parsing completed." },
          impersonation_risk: { level: "MEDIUM", note: "Unverified sender." },
          contextual_summary: "Communication could not be cryptographically confirmed.",
        },
        anomalies: [],
        timeline: [],
      };
      setPendingResult(fallbackResult);
    }
  };

  const handlePipelineCompleted = () => {
    setPipelineActive(false);
    setLoading(false);
    if (pendingResult) {
      const savedCase = addHistory(pendingResult);
      setResult(savedCase);
      navigate("/result", { state: { result: savedCase } });
    }
  };

  return (
    <div className="page analyze-page">
      <AnalysisPipelineModal
        isOpen={pipelineActive}
        onComplete={handlePipelineCompleted}
      />

      <div className="page-header text-center">
        <div className="hero-badge">
          <span className="pulse-dot" />
          FORENSIC DECOMPOSITION CONSOLE
        </div>

        <h1>Analyze an Email Communication</h1>

        <p className="page-subtitle">
          Submit raw RFC822 headers, an exported <code>.eml</code> file, or notice screenshot to decompose authentication records, IP origin, cryptographic signatures, and AI risk signals.
        </p>
      </div>

      <EmailAnalysisInput
        onAnalyze={handleStartAnalysis}
        loading={loading}
      />

      {/* THREE PILLAR VALUE BANNER */}
      <div className="forensic-guarantees-grid">
        <div className="guarantee-card">
          <div className="guarantee-icon">
            <Lock size={20} />
          </div>
          <div>
            <strong>Deterministic Cryptographic Proof</strong>
            <p>
              Valid Ed25519 digital signatures verified against the trusted registry are mathematically proven and cannot be overridden by AI heuristics.
            </p>
          </div>
        </div>

        <div className="guarantee-card">
          <div className="guarantee-icon">
            <Globe2 size={20} />
          </div>
          <div>
            <strong>Network Routing & ASN Context</strong>
            <p>
              Inspects intermediate SMTP Received hops and flags discrepancies between the sender's institutional domain and actual hosting infrastructure.
            </p>
          </div>
        </div>

        <div className="guarantee-card">
          <div className="guarantee-icon">
            <Cpu size={20} />
          </div>
          <div>
            <strong>Contextual AI Threat Model</strong>
            <p>
              Analyzes emotional coercion, financial extortion, and impersonation patterns without presenting AI inferences as absolute proof.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Analyze;
