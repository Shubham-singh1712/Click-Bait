import { useState } from "react";
import { Link } from "react-router-dom";
import {
  FolderSearch2,
  Search,
  Filter,
  RefreshCw,
  Plus,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  AlertOctagon,
} from "lucide-react";
import { useVerification } from "../context/VerificationContext";
import CaseCard from "../components/CaseCard";

function Investigations() {
  const { history, resetToDemoSeeds } = useVerification();
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");

  const filteredCases = history.filter((c) => {
    // Status Filter
    if (statusFilter !== "ALL") {
      if (c.verification_status !== statusFilter) return false;
    }

    // Search Query
    if (!searchQuery.trim()) return true;

    const q = searchQuery.toLowerCase();
    const caseId = (c.case_id || "").toLowerCase();
    const sender = (
      c.email_forensics?.from ||
      c.email_forensics?.from_address ||
      c.claimed_issuer ||
      ""
    ).toLowerCase();
    const subject = (c.email_forensics?.subject || "").toLowerCase();
    const originIp = (
      c.geolocation_intelligence?.origin_ip ||
      c.email_forensics?.origin_ip ||
      ""
    ).toLowerCase();

    return (
      caseId.includes(q) ||
      sender.includes(q) ||
      subject.includes(q) ||
      originIp.includes(q)
    );
  });

  return (
    <div className="page investigations-page">
      <div className="page-header-row">
        <div>
          <div className="orange-label">
            <FolderSearch2 size={14} />
            FORENSIC CASE LEDGER
          </div>
          <h1>Forensic Investigations</h1>
          <p className="page-subtitle">
            Inspect all analyzed email evidence records, cryptographic integrity receipts, and network trace histories.
          </p>
        </div>

        <div className="header-action-group">
          <Link to="/analyze" className="primary-button small">
            <Plus size={16} />
            New Email Analysis
          </Link>
        </div>
      </div>

      {/* FILTER & SEARCH BAR */}
      <div className="investigations-filter-bar">
        <div className="search-box-wrapper">
          <Search size={17} className="search-icon" />
          <input
            type="text"
            placeholder="Search by Case ID, sender, subject, or origin IP..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>

        <div className="status-filter-pills">
          <button
            type="button"
            className={`filter-pill ${statusFilter === "ALL" ? "active" : ""}`}
            onClick={() => setStatusFilter("ALL")}
          >
            All ({history.length})
          </button>
          <button
            type="button"
            className={`filter-pill green ${statusFilter === "VERIFIED" ? "active" : ""}`}
            onClick={() => setStatusFilter("VERIFIED")}
          >
            Verified
          </button>
          <button
            type="button"
            className={`filter-pill yellow ${statusFilter === "UNVERIFIED" ? "active" : ""}`}
            onClick={() => setStatusFilter("UNVERIFIED")}
          >
            Unverified
          </button>
          <button
            type="button"
            className={`filter-pill red ${statusFilter === "HIGH_RISK" ? "active" : ""}`}
            onClick={() => setStatusFilter("HIGH_RISK")}
          >
            High Risk
          </button>
          <button
            type="button"
            className={`filter-pill purple ${statusFilter === "REVOKED" ? "active" : ""}`}
            onClick={() => setStatusFilter("REVOKED")}
          >
            Revoked
          </button>
        </div>
      </div>

      {/* CASES LIST */}
      {filteredCases.length === 0 ? (
        <div className="empty-state-box">
          <FolderSearch2 size={40} className="text-muted" />
          <h3>No matching investigations found</h3>
          <p>Try adjusting your search criteria or load sample forensic scenarios.</p>
          <button
            type="button"
            className="secondary-button"
            onClick={resetToDemoSeeds}
          >
            <RefreshCw size={15} />
            Load Sample Forensic Cases
          </button>
        </div>
      ) : (
        <div className="cases-list-container">
          {filteredCases.map((item, idx) => (
            <CaseCard key={item.case_id || item.id || idx} item={item} />
          ))}
        </div>
      )}
    </div>
  );
}

export default Investigations;
