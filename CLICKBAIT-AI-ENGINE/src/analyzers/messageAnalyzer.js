/**
 * Message Content Analyzer for CLICKBAIT AI Engine.
 * Evaluates semantic tone, urgency coercion, credential intent, payment pressure,
 * threatening language, scam bait, and deceptive social engineering.
 */

const PATTERNS = [
  // 1. High Panic & Coercive Urgency
  {
    type: "COERCIVE_URGENCY",
    severity: "HIGH",
    weight: 25,
    regex: /\b(?:urgent|immediately|immediate action required|act now|within 24 hours|within 48 hours|final notice|expires today|before account is (?:suspended|closed))\b/i,
    reason: "The communication enforces strict deadline pressure, which is commonly used in social engineering to bypass critical evaluation.",
  },
  {
    type: "THREATENING_LANGUAGE",
    severity: "HIGH",
    weight: 30,
    regex: /\b(?:suspended|suspension|deactivat(?:ed|ion)|blocked|account closure|terminated|restricted|legal action|police complaint|permanently closed)\b/i,
    reason: "The message employs punitive threats (such as account suspension or penalty) to coerce immediate compliance.",
  },

  // 2. Direct Credential Harvesting
  {
    type: "CREDENTIAL_REQUEST",
    severity: "HIGH",
    weight: 35,
    regex: /\b(?:password|passcode|pin|otp|one-time password|security code|cvv|secret key|enter your password)\b/i,
    reason: "The communication solicits confidential security credentials, which official institutions never request via plain text messages.",
  },
  {
    type: "SENSITIVE_KYC_VERIFICATION_PROMPT",
    severity: "HIGH",
    weight: 25,
    regex: /\b(?:re-verify (?:your )?(?:kyc|identity|account|login)|confirm your credentials|sign in to verify your identity|login to re-verify)\b/i,
    reason: "The communication prompts the recipient to verify security or banking credentials through an external link.",
  },

  // 3. Payment Pressure & Financial Demands
  {
    type: "PAYMENT_PRESSURE",
    severity: "HIGH",
    weight: 30,
    regex: /\b(?:processing fee|refundable fee|deposit amount|remit money|pay immediately|pay fee to external)\b/i,
    reason: "The message demands an upfront financial payment or registration fee, which is uncharacteristic of legitimate institutional notices.",
  },
  {
    type: "HIGH_RISK_PAYMENT_CHANNEL",
    severity: "HIGH",
    weight: 35,
    regex: /\b(?:crypto|bitcoin|usdt|gift card|wire transfer|western union)\b/i,
    reason: "The message requests non-standard or irreversible payment channels.",
  },

  // 4. Reward / Scam Bait Language
  {
    type: "SCAM_BAIT_REWARD",
    severity: "MEDIUM",
    weight: 25,
    regex: /\b(?:stipend rs\.?\s*[4-9]\d{4}|earn rs\.?\s*\d+|lottery prize|cash prize|guaranteed selection bonus)\b/i,
    reason: "The message advertises unusually high compensation or guaranteed selection as bait to entice engagement.",
  },

  // 5. Generic Security Authority Claims in Suspicious Context
  {
    type: "SECURITY_OPERATIONS_CLAIM",
    severity: "LOW",
    weight: 10,
    regex: /\b(?:security operations team|fraud prevention department|helpdesk division)\b/i,
    reason: "The message references generic security department phrasing often observed in phishing templates.",
  },
];

export class MessageAnalyzer {
  /**
   * Analyzes message text for semantic and linguistic risk indicators.
   *
   * @param {string} text - Combined body, subject, or OCR text
   * @returns {Array<Object>} Structured indicators
   */
  static analyze(text = "") {
    if (!text || typeof text !== "string") {
      return [];
    }

    const normalized = text.toLowerCase();
    const detectedIndicators = [];
    const matchedTypes = new Set();

    for (const pattern of PATTERNS) {
      if (pattern.regex.test(normalized) && !matchedTypes.has(pattern.type)) {
        matchedTypes.add(pattern.type);
        detectedIndicators.push({
          type: pattern.type,
          severity: pattern.severity,
          weight: pattern.weight,
          reason: pattern.reason,
        });
      }
    }

    return detectedIndicators;
  }
}
