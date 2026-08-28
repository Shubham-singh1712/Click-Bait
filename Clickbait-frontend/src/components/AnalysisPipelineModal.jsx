import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Loader2,
  Cpu,
  Mail,
  ShieldCheck,
  Globe2,
  Fingerprint,
  FileSearch,
  Network,
  Link as LinkIcon,
  Search,
} from "lucide-react";

const PIPELINE_STEPS = [
  { id: 1, label: "Parsing RFC822 email structure", icon: Mail },
  { id: 2, label: "Inspecting authentication headers (SPF, DKIM, DMARC)", icon: ShieldCheck },
  { id: 3, label: "Analyzing Sender vs Reply-To domain alignment", icon: Search },
  { id: 4, label: "Extracting embedded URLs & target domains", icon: LinkIcon },
  { id: 5, label: "Tracing Received MTA hop chain & origin candidate", icon: Network },
  { id: 6, label: "Enriching IP infrastructure & ASN classification", icon: Globe2 },
  { id: 7, label: "Evaluating GeoLocation & network anomalies", icon: FileSearch },
  { id: 8, label: "Executing AI contextual threat model", icon: Cpu },
  { id: 9, label: "Validating Ed25519 cryptographic signature & registry", icon: ShieldCheck },
  { id: 10, label: "Generating SHA-256 tamper-evident provenance digest", icon: Fingerprint },
];

export function AnalysisPipelineModal({ isOpen, onComplete }) {
  const [currentStep, setCurrentStep] = useState(1);

  useEffect(() => {
    if (!isOpen) {
      setCurrentStep(1);
      return;
    }

    const interval = setInterval(() => {
      setCurrentStep((prev) => {
        if (prev < PIPELINE_STEPS.length) {
          return prev + 1;
        } else {
          clearInterval(interval);
          if (onComplete) {
            setTimeout(onComplete, 300);
          }
          return prev;
        }
      });
    }, 140);

    return () => clearInterval(interval);
  }, [isOpen, onComplete]);

  if (!isOpen) return null;

  const progressPercent = Math.min(
    100,
    Math.round((currentStep / PIPELINE_STEPS.length) * 100)
  );

  return (
    <div className="pipeline-overlay">
      <div className="pipeline-modal">
        <div className="pipeline-header">
          <div className="pipeline-title-row">
            <div className="pipeline-pulse-badge">
              <span className="pulse-dot" />
              FORENSIC PIPELINE ACTIVE
            </div>
            <span className="pipeline-progress-text">{progressPercent}%</span>
          </div>
          <h3>Decomposing Email Evidence...</h3>
          <p>
            Executing automated multi-layer forensics, network route verification, and cryptographic registry checks.
          </p>

          <div className="progress-bar-container">
            <div
              className="progress-bar-fill"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>

        <div className="pipeline-steps-list">
          {PIPELINE_STEPS.map((step) => {
            const isCompleted = currentStep > step.id;
            const isCurrent = currentStep === step.id;
            const Icon = step.icon;

            return (
              <div
                key={step.id}
                className={`pipeline-step-item ${
                  isCompleted ? "completed" : isCurrent ? "active" : "pending"
                }`}
              >
                <div className="step-icon-wrapper">
                  {isCompleted ? (
                    <CheckCircle2 size={16} className="text-green" />
                  ) : isCurrent ? (
                    <Loader2 size={16} className="animate-spin text-orange" />
                  ) : (
                    <span className="step-number">{step.id}</span>
                  )}
                </div>

                <div className="step-text">
                  <span className="step-label">{step.label}</span>
                </div>

                <div className="step-category-icon">
                  <Icon size={14} />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

export default AnalysisPipelineModal;
