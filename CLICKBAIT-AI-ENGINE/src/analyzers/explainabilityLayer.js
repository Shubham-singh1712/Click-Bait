/**
 * Explainability Layer for CLICKBAIT AI Engine.
 * Translates low-level heuristics and indicators into student-friendly,
 * evidence-based explanations with clear actionable recommendations.
 */

export class ExplainabilityLayer {
  /**
   * Generates student-friendly explanation, category breakdowns, and recommended actions.
   *
   * @param {Object} params
   * @param {string} params.riskLevel - "LOW" | "MEDIUM" | "HIGH"
   * @param {number} params.score - 0 to 100
   * @param {Array<Object>} params.indicators - Normalized indicators
   * @param {string} params.source - "email" | "eml" | "screenshot"
   * @returns {Object} { summary, recommended_action, category_breakdown, indicators }
   */
  static explain({ riskLevel, score, indicators = [], source = "email" }) {
    const formattedIndicators = indicators.map((ind) => ({
      type: ind.type,
      severity: ind.severity || "MEDIUM",
      reason: ind.reason,
    }));

    // Category Level Breakdown
    const categoryBreakdown = {
      social_engineering: { level: "LOW", note: "No deceptive manipulation detected." },
      credential_harvesting: { level: "LOW", note: "No credential requests detected." },
      urgency_manipulation: { level: "LOW", note: "Standard communication timeline." },
      impersonation_risk: { level: "LOW", note: "No institutional impersonation indicators found." },
      url_domain_risk: { level: "LOW", note: "Hyperlinks match authentic domain patterns." },
    };

    const hasUrgency = indicators.some((i) => i.type.includes("URGENCY") || i.type.includes("THREAT"));
    const hasCredential = indicators.some((i) => i.type.includes("CREDENTIAL") || i.type.includes("AUTH"));
    const hasUrlRisk = indicators.some((i) => i.type.includes("URL") || i.type.includes("IP_BASED") || i.type.includes("SHORTENED"));
    const hasDomainRisk = indicators.some((i) => i.type.includes("DOMAIN") || i.type.includes("TYPOSQUATTING") || i.type.includes("TLD"));
    const hasPayment = indicators.some((i) => i.type.includes("PAYMENT") || i.type.includes("SCAM_BAIT"));

    if (hasUrgency) {
      categoryBreakdown.urgency_manipulation = {
        level: riskLevel === "HIGH" ? "HIGH" : "MEDIUM",
        note: "The communication enforces strict deadline pressure or mentions account restrictions.",
      };
    }

    if (hasCredential) {
      categoryBreakdown.credential_harvesting = {
        level: "HIGH",
        note: "Direct requests for login passwords, KYC re-verification, or sensitive authentication details.",
      };
    }

    if (hasUrlRisk || hasDomainRisk) {
      categoryBreakdown.url_domain_risk = {
        level: (hasUrlRisk && hasDomainRisk) || indicators.some((i) => i.type === "IP_BASED_URL") ? "HIGH" : "MEDIUM",
        note: "Unusual link destination (e.g., bare IP address, URL shortener, or domain divergence).",
      };
    }

    if (hasPayment || indicators.some((i) => i.type.includes("IMPERSONATION"))) {
      categoryBreakdown.social_engineering = {
        level: hasPayment ? "HIGH" : "MEDIUM",
        note: "Psychological bait, unverified fees, or unauthorized institutional authority claims.",
      };
    }

    // Generate Student-Friendly Summary
    let summary = "";
    let recommendedAction = "";

    if (riskLevel === "HIGH") {
      summary = "Multiple independent risk indicators suggest caution. The communication exhibits patterns commonly associated with social engineering, credential harvesting, or deceptive links.";
      recommendedAction = "Do NOT click any links, download attachments, or provide passwords or financial information. Confirm this notice directly through your institution's official portal.";
    } else if (riskLevel === "MEDIUM") {
      if (hasUrgency && !hasCredential && !hasUrlRisk) {
        summary = "Although the message contains deadline urgency, urgency alone does not prove it is fraudulent. Some inconsistencies were observed that warrant direct verification.";
      } else {
        summary = "Some contextual inconsistencies or caution indicators were detected in the message or embedded links.";
      }
      recommendedAction = "Verify the communication with your department, placement office, or official circular portal before taking action.";
    } else {
      summary = "The communication passed available AI risk heuristics with few or no suspicious indicators detected.";
      recommendedAction = "The message appears consistent with standard communications. As a best practice, always ensure links point to official institutional websites.";
    }

    // Notice regarding cryptographic scope
    const cryptographicNote = "AI threat analysis provides contextual evaluation. Cryptographic verification (Ed25519 signatures & blockchain registry) is evaluated independently by the cryptographic module.";

    return {
      summary,
      recommended_action: recommendedAction,
      cryptographic_boundary_note: cryptographicNote,
      category_breakdown: categoryBreakdown,
      indicators: formattedIndicators,
    };
  }
}
