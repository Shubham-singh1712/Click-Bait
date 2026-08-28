/**
 * Risk Scoring & Threat Level Aggregation for CLICKBAIT AI Engine.
 */

export function calculateRiskScore(indicators = [], baseRisk = 0) {
  let totalScore = baseRisk;

  // Add indicator weights with dampening to prevent overflow
  for (const ind of indicators) {
    totalScore += ind.weight || 10;
  }

  // Cap between 0 and 100
  const normalizedScore = Math.min(100, Math.max(0, Math.round(totalScore)));

  let threatLevel = "INFORMATIONAL";
  if (normalizedScore >= 80) {
    threatLevel = "CRITICAL";
  } else if (normalizedScore >= 60) {
    threatLevel = "HIGH";
  } else if (normalizedScore >= 35) {
    threatLevel = "MEDIUM";
  } else if (normalizedScore >= 15) {
    threatLevel = "LOW";
  }

  // Calculate confidence score based on sample evidence volume
  const confidenceScore = Math.min(
    99,
    Math.max(65, 80 + Math.min(18, indicators.length * 4))
  );

  return {
    riskScore: normalizedScore,
    threatLevel,
    confidenceScore,
  };
}

export function formatCategoryScores(indicators = []) {
  const categories = {
    social_engineering: { level: "LOW", count: 0, note: "No deceptive manipulation detected." },
    credential_harvesting: { level: "LOW", count: 0, note: "No credential fields requested." },
    urgency_manipulation: { level: "LOW", count: 0, note: "Standard communication timeline." },
    impersonation_risk: { level: "LOW", count: 0, note: "No spoofing indicators found." },
  };

  for (const ind of indicators) {
    if (ind.category === "urgency") {
      categories.urgency_manipulation.count++;
      categories.urgency_manipulation.level = ind.severity === "HIGH" ? "HIGH" : "MEDIUM";
      categories.urgency_manipulation.note = "Coercive urgency language and deadline pressure identified.";
    }
    if (ind.category === "credential_harvesting") {
      categories.credential_harvesting.count++;
      categories.credential_harvesting.level = "HIGH";
      categories.credential_harvesting.note = "Direct solicitation of security credentials or authentication secrets.";
    }
    if (ind.category === "impersonation") {
      categories.impersonation_risk.count++;
      categories.impersonation_risk.level = ind.severity === "HIGH" ? "HIGH" : "MEDIUM";
      categories.impersonation_risk.note = "Claimed institutional authority requires verification against authentic domain.";
    }
    if (ind.category === "financial_solicitation" || ind.category === "social_eng") {
      categories.social_engineering.count++;
      categories.social_engineering.level = "HIGH";
      categories.social_engineering.note = "Psychological bait or financial payment demands detected.";
    }
  }

  return categories;
}
