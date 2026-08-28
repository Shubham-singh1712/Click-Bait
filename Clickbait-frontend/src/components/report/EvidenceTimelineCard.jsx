import {
  History,
  CheckCircle2,
  Clock,
  Download,
  Share2,
  FileJson,
  Check,
  Fingerprint,
} from "lucide-react";
import { useState } from "react";

export function EvidenceTimelineCard({ timeline = [], result, onExportJson }) {
  const [downloaded, setDownloaded] = useState(false);

  const defaultTimeline = [
    { step: "Email Ingestion", timestamp: "T+0.0s", details: "RFC822 structure parsed and normalized" },
    { step: "Header Inspection", timestamp: "T+0.2s", details: "SPF, DKIM, DMARC records evaluated" },
    { step: "Network Telemetry", timestamp: "T+0.4s", details: "Sending IP resolved to Autonomous System" },
    { step: "AI Cognitive Model", timestamp: "T+0.6s", details: "Social engineering and intent scored" },
    { step: "Cryptographic Anchor", timestamp: "T+0.8s", details: "Ed25519 signature & registry status verified" },
    { step: "Provenance Record", timestamp: "T+1.0s", details: "SHA-256 evidence digest locked" },
  ];

  const displayTimeline = timeline.length > 0 ? timeline : defaultTimeline;

  const handleDownload = () => {
    if (onExportJson) {
      onExportJson();
      setDownloaded(true);
      setTimeout(() => setDownloaded(false), 2000);
      return;
    }

    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(result, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `${result.case_id || "case"}-forensic-report.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();

    setDownloaded(true);
    setTimeout(() => setDownloaded(false), 2000);
  };

  return (
    <div className="report-card evidence-timeline-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <History size={20} className="text-orange" />
          <h3>Forensic Evidence Timeline & Provenance</h3>
        </div>
        <div className="timeline-actions">
          <button
            type="button"
            className="export-json-btn"
            onClick={handleDownload}
          >
            {downloaded ? <Check size={14} className="text-green" /> : <Download size={14} />}
            <span>{downloaded ? "Report Exported" : "Export Forensic Report (JSON)"}</span>
          </button>
        </div>
      </div>

      <p className="section-description">
        Immutable chronological sequence of forensic checkpoints and tamper-evident cryptographic anchors.
      </p>

      {/* TIMELINE LIST */}
      <div className="timeline-flow-list">
        {displayTimeline.map((item, idx) => (
          <div key={idx} className="timeline-node-item">
            <div className="timeline-marker">
              <div className="marker-dot">
                <CheckCircle2 size={14} />
              </div>
              {idx < displayTimeline.length - 1 && <div className="marker-line" />}
            </div>

            <div className="timeline-node-content">
              <div className="timeline-node-top">
                <strong className="timeline-node-title">{item.step}</strong>
                <span className="timeline-time mono-text">
                  <Clock size={12} />
                  {item.timestamp || "Verified"}
                </span>
              </div>
              <p className="timeline-node-details">{item.details}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export default EvidenceTimelineCard;
