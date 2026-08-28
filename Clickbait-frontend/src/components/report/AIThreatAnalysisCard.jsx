import {
  Cpu,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Flame,
  KeyRound,
  UserX,
  MessageSquareWarning,
  Info,
} from "lucide-react";

export function AIThreatAnalysisCard({ aiData }) {
  if (!aiData) return null;

  const {
    social_engineering = { level: "LOW", note: "No deceptive manipulation detected." },
    credential_harvesting = { level: "LOW", note: "No credential fields requested." },
    urgency_manipulation = { level: "LOW", note: "Standard communication timeline." },
    impersonation_risk = { level: "LOW", note: "No spoofing indicators found." },
    contextual_summary = "",
  } = aiData;

  const categories = [
    {
      id: "social_eng",
      title: "Social Engineering & Coercion",
      icon: MessageSquareWarning,
      level: social_engineering.level || "LOW",
      note: social_engineering.note,
    },
    {
      id: "credential",
      title: "Credential Harvesting Intent",
      icon: KeyRound,
      level: credential_harvesting.level || "LOW",
      note: credential_harvesting.note,
    },
    {
      id: "urgency",
      title: "Urgency Manipulation",
      icon: Flame,
      level: urgency_manipulation.level || "LOW",
      note: urgency_manipulation.note,
    },
    {
      id: "impersonation",
      title: "Institutional Impersonation",
      icon: UserX,
      level: impersonation_risk.level || "LOW",
      note: impersonation_risk.note,
    },
  ];

  const getThreatPill = (level) => {
    const l = level?.toUpperCase();
    if (l === "HIGH" || l === "CRITICAL") {
      return (
        <span className="ai-level-pill high">
          <ShieldAlert size={12} /> HIGH RISK
        </span>
      );
    }
    if (l === "MEDIUM") {
      return (
        <span className="ai-level-pill medium">
          <AlertTriangle size={12} /> MEDIUM
        </span>
      );
    }
    return (
      <span className="ai-level-pill low">
        <ShieldCheck size={12} /> LOW
      </span>
    );
  };

  return (
    <div className="report-card ai-threat-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <Cpu size={20} className="text-orange" />
          <h3>AI Contextual Threat Analysis</h3>
        </div>
        <span className="ai-engine-tag">Heuristic Cognitive Model</span>
      </div>

      <p className="section-description">
        Evaluates linguistic tone, psychological panic triggers, credential phishing intent, and brand impersonation tactics.
      </p>

      {contextual_summary && (
        <div className="ai-summary-highlight">
          <strong>Model Assessment:</strong> {contextual_summary}
        </div>
      )}

      {/* THREAT CATEGORIES 2x2 GRID */}
      <div className="ai-categories-grid">
        {categories.map((cat) => {
          const Icon = cat.icon;
          const levelClass = cat.level?.toLowerCase() || "low";
          return (
            <div key={cat.id} className={`ai-category-box ${levelClass}`}>
              <div className="category-header">
                <div className="cat-title-group">
                  <Icon size={16} />
                  <strong>{cat.title}</strong>
                </div>
                {getThreatPill(cat.level)}
              </div>
              <p className="cat-note">{cat.note}</p>
            </div>
          );
        })}
      </div>

      {/* EPISTEMIC PRINCIPLE DISCLAIMER */}
      <div className="ai-epistemic-disclaimer">
        <Info size={15} />
        <span>
          <strong>Epistemic Principle:</strong> AI findings represent probabilistic contextual intelligence. AI identified the observed risk signals, but does <strong>NOT</strong> constitute deterministic proof.
        </span>
      </div>
    </div>
  );
}

export default AIThreatAnalysisCard;
