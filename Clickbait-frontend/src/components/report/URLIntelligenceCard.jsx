import {
  Link as LinkIcon,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Unlock,
  ExternalLink,
  Info,
} from "lucide-react";

export function URLIntelligenceCard({ urls = [] }) {
  if (!urls || urls.length === 0) {
    return (
      <div className="report-card url-intelligence-card">
        <div className="card-top-header">
          <div className="card-title-group">
            <LinkIcon size={20} className="text-orange" />
            <h3>Extracted URLs & Domain Intelligence</h3>
          </div>
        </div>
        <div className="no-urls-note">
          <ShieldCheck size={18} className="text-green" />
          <span>No external hyperlinks or embedded URLs detected in the message body.</span>
        </div>
      </div>
    );
  }

  const getRiskPill = (risk) => {
    const r = risk?.toUpperCase();
    if (r === "MALICIOUS" || r === "HIGH") {
      return (
        <span className="url-risk-pill malicious">
          <ShieldAlert size={13} /> MALICIOUS
        </span>
      );
    }
    if (r === "SUSPICIOUS" || r === "MEDIUM") {
      return (
        <span className="url-risk-pill suspicious">
          <AlertTriangle size={13} /> SUSPICIOUS
        </span>
      );
    }
    return (
      <span className="url-risk-pill safe">
        <ShieldCheck size={13} /> SAFE
      </span>
    );
  };

  return (
    <div className="report-card url-intelligence-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <LinkIcon size={20} className="text-orange" />
          <h3>Extracted URLs & Domain Intelligence</h3>
        </div>
        <span className="card-hint">{urls.length} link{urls.length === 1 ? "" : "s"} isolated</span>
      </div>

      <div className="security-notice-strip">
        <AlertTriangle size={15} className="text-yellow" />
        <span>
          <strong>Defensive Isolation:</strong> Links are sanitized. Do <strong>NOT</strong> visit or click untrusted URLs directly.
        </span>
      </div>

      <div className="url-items-list">
        {urls.map((item, idx) => {
          const isHttps = item.scheme === "https" || item.url?.startsWith("https://");
          return (
            <div
              key={idx}
              className={`url-item-box ${item.risk_level?.toLowerCase() || "safe"}`}
            >
              <div className="url-item-top">
                <div className="url-address-row">
                  {isHttps ? (
                    <Lock size={15} className="text-green" title="HTTPS Encrypted" />
                  ) : (
                    <Unlock size={15} className="text-red" title="Unencrypted HTTP" />
                  )}
                  <code className="url-text">{item.url}</code>
                </div>
                {getRiskPill(item.risk_level)}
              </div>

              <div className="url-meta-row">
                <span className="domain-tag">
                  Domain: <strong>{item.domain || "Bare IP Host"}</strong>
                </span>
                {item.is_ip_host && (
                  <span className="ip-host-warning">⚠ Raw IP Address (No Domain)</span>
                )}
              </div>

              {item.indicators && item.indicators.length > 0 && (
                <div className="url-indicators-list">
                  {item.indicators.map((ind, iIdx) => (
                    <div key={iIdx} className="url-indicator-chip">
                      <span className="dot" />
                      <span>{ind}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default URLIntelligenceCard;
