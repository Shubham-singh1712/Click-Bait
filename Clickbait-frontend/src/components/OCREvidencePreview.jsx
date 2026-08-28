import { useState } from "react";
import {
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Link as LinkIcon,
  Mail,
  Globe2,
  Building2,
  Calendar,
  Phone,
  FileText,
  ArrowRight,
  RefreshCw,
  Eye,
  EyeOff,
  Percent,
  Sparkles,
  Info,
  ShieldCheck,
} from "lucide-react";

export function OCREvidencePreview({
  ocrState, // "idle" | "processing" | "success" | "error"
  progressStep, // "validating" | "preprocessing" | "extracting_text" | "parsing_evidence" | "ready"
  evidenceResult,
  errorMessage,
  onContinueAnalysis,
  onReset,
}) {
  const [showFullText, setShowFullText] = useState(false);

  // --- STATE 1: PROCESSING PIPELINE ---
  if (ocrState === "processing") {
    const steps = [
      { id: "validating", label: "Uploading & validating image" },
      { id: "preprocessing", label: "Preprocessing image (Grayscale & Contrast)" },
      { id: "extracting_text", label: "Extracting optical text & character blocks" },
      { id: "parsing_evidence", label: "Finding URLs, emails, and entities" },
      { id: "ready", label: "Preparing structured security analysis" },
    ];

    const stepOrder = ["validating", "preprocessing", "extracting_text", "parsing_evidence", "ready"];
    const currentIndex = stepOrder.indexOf(progressStep);

    return (
      <div className="ocr-progress-container">
        <div className="ocr-progress-header">
          <div className="pipeline-pulse-badge">
            <span className="pulse-dot" />
            OPTICAL CHARACTER RECOGNITION (OCR)
          </div>
          <h4>Extracting Visual Evidence from Screenshot...</h4>
        </div>

        <div className="ocr-steps-flow">
          {steps.map((s, idx) => {
            const isDone = currentIndex > idx;
            const isCurrent = currentIndex === idx;

            return (
              <div
                key={s.id}
                className={`ocr-step-row ${
                  isDone ? "completed" : isCurrent ? "active" : "pending"
                }`}
              >
                <div className="ocr-step-marker">
                  {isDone ? (
                    <CheckCircle2 size={16} className="text-green" />
                  ) : isCurrent ? (
                    <Loader2 size={16} className="animate-spin text-orange" />
                  ) : (
                    <span className="ocr-step-bullet" />
                  )}
                </div>
                <span className="ocr-step-text">{s.label}</span>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  // --- STATE 2: ERROR STATE ---
  if (ocrState === "error") {
    return (
      <div className="ocr-error-container">
        <div className="ocr-error-icon">
          <AlertTriangle size={36} />
        </div>
        <h3>Unable to read this screenshot</h3>
        <p className="ocr-error-desc">
          {errorMessage || "Try uploading a clearer image with readable text."}
        </p>

        <div className="ocr-error-actions">
          <button
            type="button"
            className="secondary-button"
            onClick={onReset}
          >
            <RefreshCw size={15} />
            Try Another Image
          </button>
        </div>
      </div>
    );
  }

  // --- STATE 3: SUCCESSFUL EXTRACTION PREVIEW ---
  if (ocrState === "success" && evidenceResult) {
    const {
      urls = [],
      emails = [],
      domains = [],
      phone_numbers = [],
      dates = [],
      possible_organization,
      possible_sender,
      title,
      call_to_action = [],
      confidence,
      raw_text = "",
    } = evidenceResult;

    const isLowConfidence = confidence !== null && confidence < 70;

    return (
      <div className="ocr-evidence-preview-card">
        <div className="preview-top-bar">
          <div className="preview-heading">
            <span className="ocr-complete-badge">
              <CheckCircle2 size={14} /> Reading Complete
            </span>
            <h4>Reading the Notice</h4>
          </div>

          {confidence !== null && (
            <div className="confidence-pill" title="Optical Character Recognition Clarity">
              <Percent size={13} />
              <span>Readability: <strong>{confidence.toFixed(1)}%</strong></span>
            </div>
          )}
        </div>

        <p className="ocr-intro-text">
          CLICKBAIT extracted the text, links and visible sender information from this screenshot.
        </p>

        {/* SCREENSHOT FORENSIC LIMITATION DISCLAIMER */}
        <div className="screenshot-limitation-callout">
          <Info size={18} />
          <div>
            <strong>Important note for screenshot verification:</strong>
            <p>
              Because this is a screenshot, we cannot inspect hidden email security information such as SPF, DKIM or mail-routing details. For deeper verification, upload the original email (.EML) or paste the raw email headers.
            </p>
          </div>
        </div>

        {/* LOW READABILITY NOTICE IF APPLICABLE */}
        {isLowConfidence && (
          <div className="low-confidence-banner">
            <AlertTriangle size={16} />
            <span>
              <strong>Notice:</strong> Some text was blurry or low-resolution. Safety analysis will continue on the clearly extracted words and links.
            </span>
          </div>
        )}

        {/* EXTRACTED IOC CHIPS SUMMARY */}
        <div className="evidence-summary-grid">
          {/* URLS */}
          <div className="ioc-metric-box">
            <div className="ioc-metric-header">
              <LinkIcon size={14} className="text-orange" />
              <span>Extracted Web Links ({urls.length})</span>
            </div>
            {urls.length === 0 ? (
              <span className="empty-ioc-val">No links detected</span>
            ) : (
              <div className="ioc-chips-list">
                {urls.map((u, i) => (
                  <span key={i} className="ioc-chip link-chip" title={u.normalized_url}>
                    {u.normalized_url.length > 38
                      ? `${u.normalized_url.slice(0, 35)}...`
                      : u.normalized_url}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* EMAILS */}
          <div className="ioc-metric-box">
            <div className="ioc-metric-header">
              <Mail size={14} className="text-orange" />
              <span>Email Addresses ({emails.length})</span>
            </div>
            {emails.length === 0 ? (
              <span className="empty-ioc-val">No emails detected</span>
            ) : (
              <div className="ioc-chips-list">
                {emails.map((e, i) => (
                  <span key={i} className="ioc-chip email-chip">
                    {e.normalized_email}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* DOMAINS */}
          <div className="ioc-metric-box">
            <div className="ioc-metric-header">
              <Globe2 size={14} className="text-orange" />
              <span>Target Website Domains ({domains.length})</span>
            </div>
            {domains.length === 0 ? (
              <span className="empty-ioc-val">No domains isolated</span>
            ) : (
              <div className="ioc-chips-list">
                {domains.map((d, i) => (
                  <span key={i} className="ioc-chip domain-chip">
                    {d}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* ORGANIZATION / SENDER */}
          <div className="ioc-metric-box">
            <div className="ioc-metric-header">
              <Building2 size={14} className="text-orange" />
              <span>Claimed Organization / Sender</span>
            </div>
            <span className="entity-val">
              {possible_organization || possible_sender || "Unknown / Unspecified"}
            </span>
          </div>
        </div>

        {/* RAW TEXT ACCORDION */}
        <div className="raw-text-drawer">
          <button
            type="button"
            className="raw-text-toggle-btn"
            onClick={() => setShowFullText(!showFullText)}
          >
            {showFullText ? <EyeOff size={14} /> : <Eye size={14} />}
            <span>{showFullText ? "Hide Extracted Text" : "View Full Extracted Text"}</span>
          </button>

          {showFullText && (
            <pre className="extracted-text-pre">{raw_text || "(Empty text)"}</pre>
          )}
        </div>

        {/* PROCEED ACTION */}
        <div className="ocr-continue-row">
          <button
            type="button"
            className="secondary-button"
            onClick={onReset}
          >
            <RefreshCw size={15} />
            Upload Different Image
          </button>

          <button
            type="button"
            className="primary-button continue-analysis-btn"
            onClick={() => onContinueAnalysis(evidenceResult)}
          >
            <ShieldCheck size={18} />
            <span>Check for Warning Signs</span>
            <ArrowRight size={16} />
          </button>
        </div>
      </div>
    );
  }

  return null;
}

export default OCREvidencePreview;
