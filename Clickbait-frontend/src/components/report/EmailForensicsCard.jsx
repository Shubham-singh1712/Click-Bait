import {
  Mail,
  ShieldCheck,
  ShieldAlert,
  ArrowDown,
  ChevronDown,
  ChevronUp,
  Server,
  Layers,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Code2,
  Copy,
  Check,
} from "lucide-react";
import { useState } from "react";

export function EmailForensicsCard({ forensics }) {
  const [showRaw, setShowRaw] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);

  if (!forensics) return null;

  const {
    from = "",
    from_domain = "",
    reply_to = "",
    reply_to_domain = "",
    return_path = "",
    subject = "",
    date = "",
    message_id = "",
    authentication = {},
    received_chain = [],
    raw_headers_sample = "",
  } = forensics;

  const spf = authentication.spf || { status: "none", explanation: "No SPF record" };
  const dkim = authentication.dkim || { status: "none", explanation: "No DKIM signature" };
  const dmarc = authentication.dmarc || { status: "none", explanation: "No DMARC policy" };

  const getAuthBadge = (status) => {
    const s = status?.toLowerCase();
    if (s === "pass") {
      return (
        <span className="auth-status-pill pass">
          <CheckCircle2 size={13} /> PASS
        </span>
      );
    }
    if (s === "fail") {
      return (
        <span className="auth-status-pill fail">
          <XCircle size={13} /> FAIL
        </span>
      );
    }
    return (
      <span className="auth-status-pill none">
        <AlertTriangle size={13} /> {status?.toUpperCase() || "NONE"}
      </span>
    );
  };

  const copyRawHeaders = () => {
    if (raw_headers_sample) {
      navigator.clipboard.writeText(raw_headers_sample);
      setCopiedRaw(true);
      setTimeout(() => setCopiedRaw(false), 2000);
    }
  };

  return (
    <div className="report-card email-forensics-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <Mail size={20} className="text-orange" />
          <h3>Email Header Forensics</h3>
        </div>
        <span className="card-hint">RFC822 Header Decomposition</span>
      </div>

      {/* CORE HEADERS SUMMARY */}
      <div className="headers-meta-grid">
        <div className="header-field">
          <span className="field-tag">From:</span>
          <strong className="field-val">{from || "Unknown"}</strong>
        </div>

        <div className="header-field">
          <span className="field-tag">Subject:</span>
          <span className="field-val">{subject || "(No subject provided)"}</span>
        </div>

        {reply_to && (
          <div className="header-field">
            <span className="field-tag">Reply-To:</span>
            <span className={`field-val ${reply_to_domain && from_domain && reply_to_domain !== from_domain ? "text-red" : ""}`}>
              {reply_to}
              {reply_to_domain && from_domain && reply_to_domain !== from_domain && (
                <span className="mismatch-warning"> (Domain mismatch with From header)</span>
              )}
            </span>
          </div>
        )}

        {return_path && (
          <div className="header-field">
            <span className="field-tag">Return-Path:</span>
            <span className="field-val mono-text">{return_path}</span>
          </div>
        )}

        {message_id && (
          <div className="header-field">
            <span className="field-tag">Message-ID:</span>
            <span className="field-val mono-text">{message_id}</span>
          </div>
        )}

        {date && (
          <div className="header-field">
            <span className="field-tag">Date:</span>
            <span className="field-val">{date}</span>
          </div>
        )}
      </div>

      {/* AUTHENTICATION PROTOCOLS (SPF / DKIM / DMARC) */}
      <div className="auth-protocols-section">
        <div className="section-subheading">
          <ShieldCheck size={16} />
          <span>Domain Authentication Status</span>
        </div>

        <div className="auth-cards-grid">
          {/* SPF */}
          <div className="auth-card">
            <div className="auth-card-top">
              <strong>SPF (Sender Policy Framework)</strong>
              {getAuthBadge(spf.status)}
            </div>
            <p className="student-friendly-explanation">
              {spf.status === "pass"
                ? `SPF passed — sending server IP is explicitly authorized by ${from_domain || "the domain"}.`
                : spf.status === "fail"
                ? `SPF failed — sending server IP is NOT permitted by ${from_domain || "the claimed sender domain"}.`
                : "SPF record is missing or evaluated as neutral."}
            </p>
            {spf.sender_ip && <span className="auth-meta-chip">IP: {spf.sender_ip}</span>}
          </div>

          {/* DKIM */}
          <div className="auth-card">
            <div className="auth-card-top">
              <strong>DKIM (DomainKeys Identified Mail)</strong>
              {getAuthBadge(dkim.status)}
            </div>
            <p className="student-friendly-explanation">
              {dkim.status === "pass"
                ? "DKIM passed — cryptographic signature on header matches the public DNS key."
                : dkim.status === "fail"
                ? "DKIM failed — header signature is invalid, spoofed, or modified in transit."
                : "No cryptographic DKIM signature was attached by the sending server."}
            </p>
            {dkim.selector && <span className="auth-meta-chip">Selector: {dkim.selector}</span>}
          </div>

          {/* DMARC */}
          <div className="auth-card">
            <div className="auth-card-top">
              <strong>DMARC (Domain Alignment Policy)</strong>
              {getAuthBadge(dmarc.status)}
            </div>
            <p className="student-friendly-explanation">
              {dmarc.status === "pass"
                ? "DMARC passed — the email satisfies domain alignment and anti-spoofing policy."
                : dmarc.status === "fail"
                ? `DMARC failed — the email could not be authenticated using ${from_domain || "the domain"}'s configured policy.`
                : "No DMARC policy is published for this domain."}
            </p>
            {dmarc.policy && <span className="auth-meta-chip">Policy: p={dmarc.policy}</span>}
          </div>
        </div>
      </div>

      {/* RECEIVED HEADER HOP CHAIN */}
      {received_chain.length > 0 && (
        <div className="received-chain-section">
          <div className="section-subheading">
            <Server size={16} />
            <span>Received Relay Hop Chain (MTA Route)</span>
          </div>

          <div className="chain-hops-list">
            {received_chain.map((hop, idx) => (
              <div key={idx} className="hop-item-container">
                <div className={`hop-card ${hop.is_origin_candidate ? "origin-hop" : ""}`}>
                  <div className="hop-badge">Hop {hop.hop || idx + 1}</div>
                  <div className="hop-content">
                    <div className="hop-main-line">
                      <strong>{hop.from_host || hop.from_ip || "Internal MTA"}</strong>
                      {hop.is_origin_candidate && (
                        <span className="origin-pill">Apparent Origin Candidate</span>
                      )}
                    </div>
                    <div className="hop-details-line">
                      {hop.by_host && <span>Relayed by: <code>{hop.by_host}</code></span>}
                      {hop.timestamp && <span> • {hop.timestamp}</span>}
                    </div>
                  </div>
                </div>
                {idx < received_chain.length - 1 && (
                  <div className="hop-arrow">
                    <ArrowDown size={16} />
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* RAW HEADERS DRAWER */}
      {raw_headers_sample && (
        <div className="raw-headers-drawer-wrapper">
          <button
            type="button"
            className="raw-headers-toggle-btn"
            onClick={() => setShowRaw(!showRaw)}
          >
            <Code2 size={16} />
            <span>{showRaw ? "Hide raw headers" : "View raw RFC822 headers"}</span>
            {showRaw ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
          </button>

          {showRaw && (
            <div className="raw-headers-content">
              <div className="raw-headers-bar">
                <span>RFC822 Header Transcript</span>
                <button
                  type="button"
                  className="copy-raw-btn"
                  onClick={copyRawHeaders}
                >
                  {copiedRaw ? <Check size={13} className="text-green" /> : <Copy size={13} />}
                  <span>{copiedRaw ? "Copied" : "Copy Raw"}</span>
                </button>
              </div>
              <pre className="raw-headers-pre">{raw_headers_sample}</pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default EmailForensicsCard;
