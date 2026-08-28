import { MessageAnalyzer } from "./messageAnalyzer.js";
import { URLAnalyzer } from "./urlAnalyzer.js";
import { DomainAnalyzer } from "./domainAnalyzer.js";
import { ExplainabilityLayer } from "./explainabilityLayer.js";

/**
 * Master AI Risk Engine for CLICKBAIT.
 * Deterministically aggregates message, URL, and domain heuristics into an
 * evidence-based risk assessment with student-friendly explanations.
 */
export class RiskEngine {
  /**
   * Evaluates structured communication input.
   *
   * @param {Object} input
   * @param {string} [input.source="email"] - "email" | "eml" | "screenshot"
   * @param {string} [input.sender=""] - Sender address / claimed authority
   * @param {string} [input.subject=""] - Message subject line
   * @param {string} [input.body=""] - Message body content
   * @param {Array<string|Object>} [input.urls=[]] - List of URLs
   * @param {Array<string>} [input.domains=[]] - List of domains
   * @param {string} [input.ocrText=""] - Extracted OCR text if from screenshot
   * @returns {Object} Full Risk Assessment
   */
  static evaluate(input = {}) {
    const {
      source = "email",
      sender = "",
      subject = "",
      body = "",
      urls = [],
      domains = [],
      ocrText = "",
    } = input;

    // 1. Combine all available textual tokens
    const combinedText = [subject, body, ocrText].filter(Boolean).join("\n\n");

    // 2. Extract sender domain if available
    let senderDomain = "";
    if (sender && sender.includes("@")) {
      senderDomain = sender.split("@")[1].toLowerCase().trim();
    } else if (sender) {
      senderDomain = sender.toLowerCase().trim();
    }

    // 3. Collect domain candidates (from explicit array + extracted from URLs)
    const combinedDomains = new Set(domains.map((d) => (d || "").toLowerCase().trim()).filter(Boolean));
    for (const rawUrl of urls) {
      const urlStr = typeof rawUrl === "string" ? rawUrl : rawUrl.raw_url || rawUrl.url || "";
      try {
        const parsed = new URL(urlStr.startsWith("http") ? urlStr : `http://${urlStr}`);
        if (parsed.hostname && !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(parsed.hostname)) {
          combinedDomains.add(parsed.hostname.toLowerCase());
        }
      } catch {
        // Ignore malformed URL strings
      }
    }

    // 4. Execute Analyzers
    const messageIndicators = MessageAnalyzer.analyze(combinedText);
    const urlAnalysis = URLAnalyzer.analyze(urls, senderDomain);
    const domainAnalysis = DomainAnalyzer.analyze(Array.from(combinedDomains), sender);

    // 5. Aggregate All Indicators
    const allIndicators = [
      ...messageIndicators,
      ...urlAnalysis.indicators,
      ...domainAnalysis.indicators,
    ];

    // 6. Compute Deterministic Risk Score (0–100)
    let totalScore = 0;
    for (const ind of allIndicators) {
      totalScore += ind.weight || 15;
    }

    // Cap between 0 and 100
    const riskScore = Math.min(100, Math.max(0, Math.round(totalScore)));

    // 7. Determine Risk Level: LOW / MEDIUM / HIGH
    let riskLevel = "LOW";
    if (riskScore >= 65) {
      riskLevel = "HIGH";
    } else if (riskScore >= 35) {
      riskLevel = "MEDIUM";
    } else {
      riskLevel = "LOW";
    }

    // 8. Calculate Confidence Rating (70% - 98%)
    const confidence = Math.min(
      98,
      Math.max(70, 80 + Math.min(16, allIndicators.length * 3.5))
    );

    // 9. Generate Student-Friendly Explanation & Categories
    const explanation = ExplainabilityLayer.explain({
      riskLevel,
      score: riskScore,
      indicators: allIndicators,
      source,
    });

    return {
      status: "success",
      source,
      risk_assessment: {
        risk_score: riskScore,
        risk_level: riskLevel, // LOW | MEDIUM | HIGH
        confidence_percent: Math.round(confidence),
        summary: explanation.summary,
        recommended_action: explanation.recommended_action,
      },
      categories: explanation.category_breakdown,
      evidence_indicators: explanation.indicators,
      extracted_artifacts: {
        analyzed_urls: urlAnalysis.analyzedUrls,
        analyzed_domains: domainAnalysis.analyzedDomains,
      },
      epistemic_disclaimer:
        "Risk level is contextual evidence and does NOT constitute mathematical authenticity proof. Valid cryptographic signatures take precedence over heuristic AI risk models.",
      cryptographic_boundary_note: explanation.cryptographic_boundary_note,
      timestamp_utc: new Date().toISOString(),
    };
  }
}
