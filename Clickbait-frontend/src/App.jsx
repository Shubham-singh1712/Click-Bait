import { Routes, Route, Navigate, Link } from "react-router-dom";

import Navbar from "./components/Navbar";

import Home from "./pages/Home";
import Analyze from "./pages/Analyze";
import Verify from "./pages/Verify";
import Result from "./pages/Result";
import History from "./pages/History";
import Dashboard from "./pages/Dashboard";
import Investigations from "./pages/Investigations";

function App() {
  return (
    <div className="app">
      <Navbar />

      <main className="main-content">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/analyze" element={<Analyze />} />
          <Route path="/verify" element={<Verify />} />
          <Route path="/result" element={<Result />} />
          <Route path="/investigations" element={<Investigations />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/history" element={<History />} />

          <Route
            path="*"
            element={<Navigate to="/" replace />}
          />
        </Routes>
      </main>

      <footer className="footer">
        <div className="footer-container">
          <div className="footer-top-row">
            <div className="footer-brand-section">
              <div className="footer-brand-header">
                <span className="footer-logo-text">CLICKBAIT</span>
                <span className="footer-tagline-badge">Don't Guess. Verify.</span>
              </div>
              <p className="footer-description">
                AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence Platform
              </p>
            </div>

            <div className="footer-links-section">
              <Link to="/analyze" className="footer-link">Analyze Notice</Link>
              <Link to="/dashboard" className="footer-link">Dashboard</Link>
              <Link to="/investigations" className="footer-link">Investigations</Link>
              <Link to="/history" className="footer-link">Audit History</Link>
            </div>
          </div>

          <div className="footer-divider" />

          <div className="footer-bottom-row">
            <div className="footer-telemetry-tags">
              <span className="telemetry-pill">
                <span className="telemetry-dot green-dot" /> Deterministic Cryptographic Proof
              </span>
              <span className="telemetry-pill">
                <span className="telemetry-dot orange-dot" /> RFC822 Header & Hop Forensics
              </span>
              <span className="telemetry-pill">
                <span className="telemetry-dot blue-dot" /> GeoIP & ASN Telemetry
              </span>
              <span className="telemetry-pill">
                <span className="telemetry-dot purple-dot" /> Tamper-Evident Provenance
              </span>
            </div>

            <div className="footer-status-meta">
              <span className="status-live-dot" />
              <span>SIH 2026 Security Architecture</span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}

export default App;