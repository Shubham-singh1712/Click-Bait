import { useRef, useState } from "react";
import {
  FileText,
  UploadCloud,
  FileImage,
  Code2,
  X,
  ShieldCheck,
  Sparkles,
  Info,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  ScanText,
  RefreshCw,
} from "lucide-react";
import { OCREngine, OCR_DEMO_PRESETS } from "../services/ocr/ocrEngine";
import OCREvidencePreview from "./OCREvidencePreview";

const SAMPLE_RAW_EMAILS = {
  phishing: `Return-Path: <attacker@evil-phish.com>
Received: from mail.evil-phish.com (185.220.101.5)
        by mx.google.com with ESMTP id abc123;
        Wed, 27 Aug 2026 14:15:00 +0000
Authentication-Results: mx.google.com;
       spf=fail (sender IP is 185.220.101.5) smtp.mailfrom=sbi.co.in;
       dkim=fail header.d=sbi.co.in;
       dmarc=fail (p=REJECT) header.from=sbi.co.in
From: SBI Alert <noreply@sbi.co.in>
Reply-To: verify-sbi@sbi-alerts-verify.com
To: student@university.edu
Subject: URGENT: Your SBI Account Will Be Suspended Within 24 Hours
Date: Wed, 27 Aug 2026 14:15:00 -0700
Message-ID: <fake-msg-id-1234@evil-phish.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY123"

--BOUNDARY123
Content-Type: text/plain; charset="utf-8"

Dear Customer,

Your State Bank of India account has been flagged for suspicious transactions.
Click below to re-verify your KYC identity immediately:

http://185.220.101.5/sbi-verify/login
http://sbi-update-security.xyz/verify

Failure to verify within 24 hours will result in permanent account suspension.

SBI Security Operations
--BOUNDARY123--`,

  legitimate: `Return-Path: <bounce@mailrelay.kiit.ac.in>
Received: from mailrelay.kiit.ac.in (14.140.120.10)
        by mx.google.com with ESMTPS id ab123;
        Wed, 27 Aug 2026 13:45:04 +0000
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of placement@kiit.ac.in designates 14.140.120.10 as permitted sender);
       dkim=pass header.i=@kiit.ac.in header.s=s2026k;
       dmarc=pass (p=REJECT) header.from=kiit.ac.in
From: KIIT Training & Placement <placement@kiit.ac.in>
Reply-To: placement@kiit.ac.in
To: graduating2026@kiit.ac.in
Subject: Campus Placement Drive 2026: Schedule & Registration
Date: Wed, 27 Aug 2026 19:15:00 +0530
Message-ID: <20260827-kiit-placement-notice-4891@mailrelay.kiit.ac.in>
Content-Type: text/plain; charset=UTF-8

Dear Students of 2026 Batch,

Registration for upcoming Campus Recruitment drives is now open on the institutional portal:
https://kiit.ac.in/placements/drives-2026

Please verify your eligibility criteria before submitting your application.

Regards,
Training & Placement Cell, KIIT`,
};

export function EmailAnalysisInput({ onAnalyze, loading }) {
  const [mode, setMode] = useState("eml"); // "eml" | "raw" | "ocr"
  const [file, setFile] = useState(null);
  const [rawEmail, setRawEmail] = useState("");
  const [ocrImage, setOcrImage] = useState(null);
  const [isDragging, setIsDragging] = useState(false);

  // OCR Pipeline States
  const [ocrState, setOcrState] = useState("idle"); // "idle" | "processing" | "success" | "error"
  const [ocrProgressStep, setOcrProgressStep] = useState("validating");
  const [ocrEvidenceResult, setOcrEvidenceResult] = useState(null);
  const [ocrError, setOcrError] = useState(null);

  const emlInputRef = useRef(null);
  const ocrInputRef = useRef(null);

  const handleSubmit = (e) => {
    e.preventDefault();

    if (mode === "eml") {
      if (!file) return;
      onAnalyze({
        type: "eml",
        file,
        payload: { filename: file.name },
      });
      return;
    }

    if (mode === "raw") {
      if (!rawEmail.trim()) return;
      onAnalyze({
        type: "raw_email",
        payload: { rawEmail, text: rawEmail },
      });
      return;
    }

    if (mode === "ocr") {
      if (!ocrImage) return;
      // Trigger interactive OCR extraction if not already extracted
      if (ocrState !== "success") {
        handleRunOCR(ocrImage);
      }
    }
  };

  const handleRunOCR = async (imageFile, presetKey = null) => {
    setOcrState("processing");
    setOcrError(null);

    try {
      const result = await OCREngine.processImage(
        imageFile,
        (stepId, stepLabel) => {
          setOcrProgressStep(stepId);
        },
        { presetKey }
      );

      setOcrEvidenceResult(result);
      setOcrState("success");
    } catch (err) {
      console.error("OCR extraction failed:", err);
      setOcrError(err.message || "Failed to extract text from image.");
      setOcrState("error");
    }
  };

  const handleOcrFileSelect = (selectedFile) => {
    if (!selectedFile) return;
    setOcrImage(selectedFile);
    handleRunOCR(selectedFile);
  };

  const handleLoadOcrPreset = (presetKey) => {
    const preset = OCR_DEMO_PRESETS[presetKey];
    if (preset) {
      const mockFile = new File(["dummy content"], preset.name, {
        type: "image/png",
      });
      setOcrImage(mockFile);
      handleRunOCR(mockFile, presetKey);
    }
  };

  const handleResetOCR = () => {
    setOcrImage(null);
    setOcrState("idle");
    setOcrEvidenceResult(null);
    setOcrError(null);
    if (ocrInputRef.current) ocrInputRef.current.value = "";
  };

  const handleContinueOcrToAnalysis = (evidence) => {
    onAnalyze({
      type: "screenshot_ocr",
      file: ocrImage,
      payload: {
        ocrEvidence: evidence,
        text: evidence.raw_text,
        urls: evidence.urls,
        domains: evidence.domains,
        sender: evidence.possible_sender,
      },
    });
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    const droppedFiles = e.dataTransfer.files;
    if (droppedFiles && droppedFiles[0]) {
      const f = droppedFiles[0];
      if (mode === "ocr") {
        handleOcrFileSelect(f);
      } else {
        setFile(f);
      }
    }
  };

  const loadSample = (sampleType) => {
    if (sampleType === "phishing") {
      setMode("raw");
      setRawEmail(SAMPLE_RAW_EMAILS.phishing);
    } else if (sampleType === "legitimate") {
      setMode("raw");
      setRawEmail(SAMPLE_RAW_EMAILS.legitimate);
    }
  };

  return (
    <div className="analysis-input-card">
      {/* MODE SELECTOR */}
      <div className="input-mode-tabs">
        <button
          type="button"
          className={`mode-tab ${mode === "eml" ? "active" : ""}`}
          onClick={() => setMode("eml")}
        >
          <UploadCloud size={17} />
          <span>Upload .EML Email</span>
          <span className="mode-tag primary">Recommended</span>
        </button>

        <button
          type="button"
          className={`mode-tab ${mode === "raw" ? "active" : ""}`}
          onClick={() => setMode("raw")}
        >
          <Code2 size={17} />
          <span>Paste Raw Email / Headers</span>
          <span className="mode-tag">RFC822</span>
        </button>

        <button
          type="button"
          className={`mode-tab ${mode === "ocr" ? "active" : ""}`}
          onClick={() => setMode("ocr")}
        >
          <FileImage size={17} />
          <span>Notice Screenshot (OCR)</span>
          <span className="mode-tag">Secondary</span>
        </button>
      </div>

      <form onSubmit={handleSubmit} className="analysis-form">
        {/* MODE 1: .EML UPLOAD */}
        {mode === "eml" && (
          <div className="input-tab-content">
            <div className="tab-guidance">
              <Info size={16} />
              <span>
                Upload an exported <code>.eml</code> or <code>.msg</code> file to decompose headers, SPF/DKIM authentication, Received MTA hops, and cryptographic signatures.
              </span>
            </div>

            {!file ? (
              <div
                className={`dropzone-box ${isDragging ? "dragging" : ""}`}
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                onClick={() => emlInputRef.current?.click()}
              >
                <div className="dropzone-icon">
                  <UploadCloud size={36} />
                </div>
                <h4>Drag and drop your .EML file here</h4>
                <p>or click to browse from your device</p>
                <span className="file-format-badge">Supported formats: .eml, .msg, .txt</span>
              </div>
            ) : (
              <div className="selected-file-card">
                <div className="file-meta">
                  <div className="file-icon-box">
                    <FileText size={24} />
                  </div>
                  <div>
                    <strong>{file.name}</strong>
                    <span>{(file.size / 1024).toFixed(1)} KB • Ready for deep forensic parsing</span>
                  </div>
                </div>
                <button
                  type="button"
                  className="icon-remove-btn"
                  onClick={() => {
                    setFile(null);
                    if (emlInputRef.current) emlInputRef.current.value = "";
                  }}
                >
                  <X size={18} />
                </button>
              </div>
            )}

            <input
              ref={emlInputRef}
              type="file"
              accept=".eml,.msg,.txt,message/rfc822"
              hidden
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </div>
        )}

        {/* MODE 2: RAW EMAIL HEADERS */}
        {mode === "raw" && (
          <div className="input-tab-content">
            <div className="tab-guidance">
              <Info size={16} />
              <span>
                Paste complete raw email headers and body (including <code>Received:</code>, <code>Authentication-Results:</code>, and <code>From:</code>).
              </span>
            </div>

            <textarea
              className="raw-email-textarea"
              value={rawEmail}
              onChange={(e) => setRawEmail(e.target.value)}
              placeholder="Paste raw email text here...&#10;&#10;Example:&#10;Received: from mail.server.com (1.2.3.4)...&#10;Authentication-Results: mx.google.com; spf=pass...&#10;From: placement@university.edu&#10;Subject: Campus Drive..."
              rows={10}
            />

            <div className="textarea-footer">
              <span>{rawEmail.length} characters</span>
              <div className="sample-quick-buttons">
                <span>Quick Fill Sample:</span>
                <button
                  type="button"
                  className="chip-btn"
                  onClick={() => loadSample("legitimate")}
                >
                  Authentic University Notice
                </button>
                <button
                  type="button"
                  className="chip-btn danger"
                  onClick={() => loadSample("phishing")}
                >
                  Urgent Phishing Email
                </button>
              </div>
            </div>
          </div>
        )}

        {/* MODE 3: SCREENSHOT OCR */}
        {mode === "ocr" && (
          <div className="input-tab-content">
            <div className="ocr-notice-banner">
              <AlertTriangle size={17} />
              <div>
                <strong>OCR Screenshot Analysis</strong>
                <p>
                  Screenshot allows text and URL extraction, but cannot inspect SPF/DKIM or intermediate SMTP routing. For deeper forensic certainty, analyze the raw email or .eml file.
                </p>
              </div>
            </div>

            {/* If idle or no image uploaded yet */}
            {ocrState === "idle" && (
              <>
                <div
                  className={`dropzone-box ${isDragging ? "dragging" : ""}`}
                  onDragOver={handleDragOver}
                  onDragLeave={handleDragLeave}
                  onDrop={handleDrop}
                  onClick={() => ocrInputRef.current?.click()}
                >
                  <div className="dropzone-icon">
                    <FileImage size={36} />
                  </div>
                  <h4>Upload Notice Screenshot</h4>
                  <p>PNG, JPG or WebP images of circulars, fee notices, or emails</p>
                  <span className="file-format-badge">Automatic Grayscale & Contrast Preprocessing</span>
                </div>

                <div className="ocr-preset-selector-row">
                  <span>Quick Test Scenarios:</span>
                  <button
                    type="button"
                    className="chip-btn"
                    onClick={() => handleLoadOcrPreset("legitimate_notice")}
                  >
                    Placement Circular (PNG)
                  </button>
                  <button
                    type="button"
                    className="chip-btn danger"
                    onClick={() => handleLoadOcrPreset("suspicious_internship")}
                  >
                    Suspicious Offer (JPG)
                  </button>
                  <button
                    type="button"
                    className="chip-btn"
                    onClick={() => handleLoadOcrPreset("low_quality_notice")}
                  >
                    Blurry Snap (Low Confidence)
                  </button>
                </div>
              </>
            )}

            {/* Interactive OCR Pipeline / Preview / Error */}
            {ocrState !== "idle" && (
              <OCREvidencePreview
                ocrState={ocrState}
                progressStep={ocrProgressStep}
                evidenceResult={ocrEvidenceResult}
                errorMessage={ocrError}
                onContinueAnalysis={handleContinueOcrToAnalysis}
                onReset={handleResetOCR}
              />
            )}

            <input
              ref={ocrInputRef}
              type="file"
              accept="image/png,image/jpeg,image/jpg,image/webp"
              hidden
              onChange={(e) => handleOcrFileSelect(e.target.files?.[0] || null)}
            />
          </div>
        )}

        {/* SUBMIT BUTTON (For EML & Raw modes) */}
        {mode !== "ocr" && (
          <div className="analysis-submit-row">
            <button
              type="submit"
              className="primary-button submit-analysis-btn"
              disabled={
                loading ||
                (mode === "eml" && !file) ||
                (mode === "raw" && !rawEmail.trim())
              }
            >
              <ShieldCheck size={20} />
              {loading ? "Decomposing & Analyzing..." : "Run Forensic Analysis"}
              <ArrowRight size={18} />
            </button>
          </div>
        )}
      </form>
    </div>
  );
}

export default EmailAnalysisInput;
