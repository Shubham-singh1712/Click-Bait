/**
 * Indicator Extraction Utilities for CLICKBAIT AI Engine.
 * Extracts heuristic and linguistic threat indicators from communication text.
 */

// Heuristic keyword patterns
const URGENCY_PATTERNS = [
  { regex: /\b(?:urgent|immediately|within 24 hours|within 48 hours|act now|immediate action required|time sensitive)\b/i, weight: 25, title: "Urgent Deadline Pressure" },
  { regex: /\b(?:suspended|suspension|deactivat(?:ed|ion)|blocked|account closure|terminated|restricted)\b/i, weight: 30, title: "Coercive Suspension Threat" },
  { regex: /\b(?:last chance|final notice|critical alert|mandatory update)\b/i, weight: 20, title: "Artificial Panic Trigger" },
];

const CREDENTIAL_PATTERNS = [
  { regex: /\b(?:password|passcode|pin|otp|one-time password|login credentials|security code|cvv)\b/i, weight: 35, title: "Credential Request Pattern" },
  { regex: /\b(?:verify (?:your )?(?:kyc|identity|account|login|details)|re-verify|confirm your credentials)\b/i, weight: 30, title: "Identity/KYC Verification Solicitation" },
  { regex: /\b(?:login (?:to continue|here|immediately)|enter (?:password|credentials))\b/i, weight: 30, title: "Authentication Form Prompt" },
];

const FINANCIAL_PATTERNS = [
  { regex: /\b(?:processing fee|refundable fee|registration fee|deposit amount|remit|pay immediately)\b/i, weight: 35, title: "Unverified Financial Remittance Demand" },
  { regex: /\b(?:crypto|bitcoin|gift card|wire transfer|western union|usdt)\b/i, weight: 40, title: "High-Risk Payment Channel" },
  { regex: /\b(?:stipend rs\.? \d+|earn rs\.? \d+|lottery|prize money)\b/i, weight: 25, title: "High Financial Bait / Stipend Solicitation" },
];

const IMPERSONATION_PATTERNS = [
  { regex: /\b(?:official (?:bank|portal|circular|notice)|state bank of india|sbi|ministry of education|university authority)\b/i, weight: 20, title: "High-Profile Institutional Claim" },
  { regex: /\b(?:security team|it support|helpdesk operations|fraud department)\b/i, weight: 15, title: "Generic Security Authority Impersonation" },
];

export function extractLinguisticIndicators(text = "") {
  const indicators = [];
  const normalized = text.toLowerCase();

  // 1. Urgency Indicators
  for (const { regex, weight, title } of URGENCY_PATTERNS) {
    if (regex.test(normalized)) {
      indicators.push({
        category: "urgency",
        title,
        weight,
        severity: weight >= 30 ? "HIGH" : "MEDIUM",
        matched: normalized.match(regex)[0],
      });
    }
  }

  // 2. Credential Harvesting Indicators
  for (const { regex, weight, title } of CREDENTIAL_PATTERNS) {
    if (regex.test(normalized)) {
      indicators.push({
        category: "credential_harvesting",
        title,
        weight,
        severity: "HIGH",
        matched: normalized.match(regex)[0],
      });
    }
  }

  // 3. Financial Indicators
  for (const { regex, weight, title } of FINANCIAL_PATTERNS) {
    if (regex.test(normalized)) {
      indicators.push({
        category: "financial_solicitation",
        title,
        weight,
        severity: weight >= 35 ? "HIGH" : "MEDIUM",
        matched: normalized.match(regex)[0],
      });
    }
  }

  // 4. Impersonation Indicators
  for (const { regex, weight, title } of IMPERSONATION_PATTERNS) {
    if (regex.test(normalized)) {
      indicators.push({
        category: "impersonation",
        title,
        weight,
        severity: "MEDIUM",
        matched: normalized.match(regex)[0],
      });
    }
  }

  return indicators;
}
