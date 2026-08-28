import test from "node:test";
import assert from "node:assert/strict";

import { RiskEngine } from "../src/analyzers/riskEngine.js";

// =========================================================================
// SCENARIO 1: Genuine College Internship Notice
// Expected: LOW (Because urgency/deadline alone should not trigger high risk)
// =========================================================================
test("Scenario 1: Genuine College Internship Notice -> LOW Risk", () => {
  const genuinePayload = {
    source: "email",
    sender: "placement@kiit.ac.in",
    subject: "Campus Placement Drive 2026: Schedule & Registration",
    body: `Dear Students of 2026 Batch,
The registration for the upcoming campus recruitment drives is now active.
Please complete your profile verification on the official placement portal before the deadline:
https://kiit.ac.in/placements/drives-2026

For queries, contact the Training & Placement Cell.`,
    urls: ["https://kiit.ac.in/placements/drives-2026"],
    domains: ["kiit.ac.in"],
  };

  const result = RiskEngine.evaluate(genuinePayload);

  assert.equal(result.status, "success");
  assert.equal(result.risk_assessment.risk_level, "LOW");
  assert.ok(result.risk_assessment.risk_score < 35, `Expected score < 35, got ${result.risk_assessment.risk_score}`);
  assert.equal(result.categories.credential_harvesting.level, "LOW");
  assert.ok(result.risk_assessment.summary.includes("few or no suspicious indicators"));
});

// =========================================================================
// SCENARIO 2: Suspicious Phishing Email
// Expected: HIGH (Credential request, fake domain, urgency, bare IP link)
// =========================================================================
test("Scenario 2: Suspicious Phishing Email -> HIGH Risk", () => {
  const phishingPayload = {
    source: "email",
    sender: "noreply@sbi.co.in",
    subject: "URGENT: Your SBI Account Will Be Suspended Within 24 Hours",
    body: `Dear Customer,
Your State Bank of India account has been flagged for suspicious activity.
You must verify your KYC password and login credentials immediately:
http://185.220.101.5/sbi-verify/login
http://sbi-update-security.xyz/verify

Failure to verify within 24 hours will result in permanent suspension.`,
    urls: [
      "http://185.220.101.5/sbi-verify/login",
      "http://sbi-update-security.xyz/verify",
    ],
    domains: ["185.220.101.5", "sbi-update-security.xyz"],
  };

  const result = RiskEngine.evaluate(phishingPayload);

  assert.equal(result.status, "success");
  assert.equal(result.risk_assessment.risk_level, "HIGH");
  assert.ok(result.risk_assessment.risk_score >= 65, `Expected score >= 65, got ${result.risk_assessment.risk_score}`);
  assert.equal(result.categories.credential_harvesting.level, "HIGH");
  assert.equal(result.categories.urgency_manipulation.level, "HIGH");

  // Verify explainable evidence structure
  assert.ok(result.evidence_indicators.length >= 3);
  for (const ind of result.evidence_indicators) {
    assert.ok(ind.type, "Indicator must have a type");
    assert.ok(ind.severity, "Indicator must have a severity");
    assert.ok(ind.reason, "Indicator must have an explainable reason");
  }

  // Verify student-friendly recommendation
  assert.ok(result.risk_assessment.recommended_action.includes("Do NOT click any links"));
  assert.ok(!result.risk_assessment.summary.includes("Definitely phishing"));
});

// =========================================================================
// SCENARIO 3: Scholarship Notice Screenshot (OCR text already supplied)
// Expected: LOW or MEDIUM depending on evidence
// =========================================================================
test("Scenario 3: Scholarship Notice Screenshot -> LOW/MEDIUM Risk", () => {
  const ocrPayload = {
    source: "screenshot",
    sender: "National Scholarship Portal",
    subject: "Post-Matric Scholarship Scheme 2026-27 Guidelines",
    ocrText: `GOVERNMENT OF INDIA - MINISTRY OF EDUCATION
NATIONAL SCHOLARSHIP PORTAL (NSP)
Official Guidelines for 2026-27 Academic Year
Eligible candidates can apply at https://scholarships.gov.in/portal before 31st October 2026.
Contact: helpdesk-nsp@gov.in`,
    urls: ["https://scholarships.gov.in/portal"],
    domains: ["scholarships.gov.in", "gov.in"],
  };

  const result = RiskEngine.evaluate(ocrPayload);

  assert.equal(result.status, "success");
  assert.ok(
    result.risk_assessment.risk_level === "LOW" || result.risk_assessment.risk_level === "MEDIUM",
    `Expected LOW or MEDIUM, got ${result.risk_assessment.risk_level}`
  );
  assert.equal(result.categories.credential_harvesting.level, "LOW");
});

// =========================================================================
// SCENARIO 4: Tampered-Looking Communication
// Expected: Explains identified inconsistencies while noting that cryptographic
// verification belongs to the cryptographic module
// =========================================================================
test("Scenario 4: Tampered-Looking Communication -> Inconsistencies & Cryptographic Boundary", () => {
  const tamperedPayload = {
    source: "email",
    sender: "circulars@university-exams.org",
    subject: "Supplementary Examination Fee Circular",
    body: `All students must pay supplementary exam fees immediately to the external payment link:
http://exam-fee-remit-aec.xyz/pay
Failure to pay within 48 hours will disqualify you from sitting for exams.`,
    urls: ["http://exam-fee-remit-aec.xyz/pay"],
    domains: ["exam-fee-remit-aec.xyz"],
  };

  const result = RiskEngine.evaluate(tamperedPayload);

  assert.equal(result.status, "success");
  // Check that inconsistencies (unencrypted endpoint, payment pressure, suspicious TLD) were isolated
  assert.ok(result.risk_assessment.risk_score >= 35, `Expected score >= 35, got ${result.risk_assessment.risk_score}`);
  
  // Verify that cryptographic boundary is explicitly explained
  assert.ok(
    result.cryptographic_boundary_note.includes("Cryptographic verification"),
    "Must explain that cryptographic proof belongs to another module"
  );
  assert.ok(
    result.epistemic_disclaimer.includes("Valid cryptographic signatures take precedence"),
    "Must state that cryptographic signatures take precedence over heuristic AI models"
  );
});
