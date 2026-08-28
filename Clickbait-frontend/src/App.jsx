import { Routes, Route, Navigate } from "react-router-dom";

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
        <div className="footer-brand-line">
          <strong>CLICKBAIT</strong>
          <span className="footer-tagline"> — Don't Guess. Verify.</span>
        </div>

        <p className="footer-sub">
          AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence Platform
        </p>

        <div className="footer-meta-notes">
          <span>Deterministic Cryptographic Proof</span>
          <span>•</span>
          <span>RFC822 Header & Hop Forensics</span>
          <span>•</span>
          <span>GeoIP & ASN Telemetry</span>
          <span>•</span>
          <span>Tamper-Evident Provenance</span>
        </div>
      </footer>
    </div>
  );
}

export default App;