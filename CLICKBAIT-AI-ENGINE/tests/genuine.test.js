import test from "node:test";
import assert from "node:assert/strict";

import { RiskEngine } from "../src/analyzers/riskEngine.js";
import { MessageAnalyzer } from "../src/analyzers/messageAnalyzer.js";
import { URLAnalyzer } from "../src/analyzers/urlAnalyzer.js";
import { DomainAnalyzer } from "../src/analyzers/domainAnalyzer.js";

test("Genuine Institutional Notice Evaluation", () => {
  const payload = {
    source: "email",
    sender: "placement@kiit.ac.in",
    subject: "Campus Placement Notice 2026 Batch",
    body: "Dear Students of 2026 Batch, Campus placement drives have been scheduled on the official portal.",
    urls: ["https://kiit.ac.in/placements/2026"],
    domains: ["kiit.ac.in"],
  };

  const result = RiskEngine.evaluate(payload);

  assert.equal(result.risk_assessment.risk_level, "LOW");
  assert.ok(result.risk_assessment.risk_score < 35, `Expected low risk score, got ${result.risk_assessment.risk_score}`);
  assert.equal(result.categories.social_engineering.level, "LOW");
  assert.equal(result.categories.credential_harvesting.level, "LOW");
});

test("High-Risk Urgency & Phishing Evaluation", () => {
  const payload = {
    source: "email",
    sender: "noreply@sbi.co.in",
    subject: "URGENT: Your SBI Account Will Be Suspended",
    body: "URGENT: Your SBI account will be suspended within 24 hours. Enter your password and KYC details immediately to verify your identity.",
    urls: ["http://185.220.101.5/sbi-verify/login", "http://sbi-update-security.xyz/verify"],
    domains: ["185.220.101.5", "sbi-update-security.xyz"],
  };

  const result = RiskEngine.evaluate(payload);

  assert.equal(result.risk_assessment.risk_level, "HIGH");
  assert.ok(result.risk_assessment.risk_score >= 65, `Expected risk score >= 65, got ${result.risk_assessment.risk_score}`);
  assert.equal(result.categories.urgency_manipulation.level, "HIGH");
  assert.equal(result.categories.credential_harvesting.level, "HIGH");
});

test("URL Threat Analyzer detects bare IP and sensitive path", () => {
  const urls = ["http://185.220.101.5/sbi-verify/login", "https://kiit.ac.in/placements"];
  const res = URLAnalyzer.analyze(urls);

  assert.equal(res.analyzedUrls.length, 2);
  const ipUrl = res.analyzedUrls.find((u) => u.is_ip_host);
  assert.ok(ipUrl);
  assert.equal(ipUrl.risk_level, "HIGH");
});

test("Domain Threat Analyzer detects brand spoofing and divergence", () => {
  const domains = ["sbi-update-security.xyz", "kiit.ac.in"];
  const res = DomainAnalyzer.analyze(domains, "sbi.co.in");

  const spoofed = res.analyzedDomains.find((d) => d.domain === "sbi-update-security.xyz");
  assert.ok(spoofed);
  assert.equal(spoofed.risk_level, "HIGH");
});

test("Empty Payload Handling", () => {
  const result = RiskEngine.evaluate({});
  assert.equal(result.risk_assessment.risk_level, "LOW");
  assert.equal(result.risk_assessment.risk_score, 0);
  assert.ok(result.epistemic_disclaimer.includes("contextual evidence"));
});
