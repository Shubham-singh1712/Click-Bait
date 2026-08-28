/**
 * Domain Threat & Inconsistency Analyzer for CLICKBAIT AI Engine.
 * Compares sender domains, body link domains, and claimed institutional identities.
 *
 * Core Principle: Domain divergence is contextual evidence, NOT absolute proof.
 */

const HIGH_RISK_TLDS = new Set([
  ".xyz",
  ".top",
  ".tk",
  ".ml",
  ".ga",
  ".cf",
  ".gq",
  ".click",
  ".buzz",
  ".work",
  ".club",
  ".link",
  ".rest",
  ".cam",
]);

export class DomainAnalyzer {
  /**
   * Evaluates domain consistency and identifies typosquatting or brand mimicry.
   *
   * @param {Array<string>} domains - Extracted domains from message/URLs
   * @param {string} sender - Full sender email or sender domain
   * @param {string} [claimedOrg] - Name of claimed organization (e.g. "SBI", "KIIT")
   * @returns {Object} { analyzedDomains: Array, indicators: Array }
   */
  static analyze(domains = [], sender = "", claimedOrg = "") {
    const analyzedDomains = [];
    const indicators = [];
    const normalizedSender = (sender || "").toLowerCase().trim();

    // Extract sender domain
    let senderDomain = "";
    if (normalizedSender.includes("@")) {
      senderDomain = normalizedSender.split("@")[1];
    } else {
      senderDomain = normalizedSender;
    }

    const uniqueDomains = [...new Set(domains.map((d) => (d || "").toLowerCase().trim()).filter(Boolean))];

    for (const domain of uniqueDomains) {
      const flags = [];
      let weight = 0;

      // 1. High-Risk / Disposable TLD Check
      const matchingTld = [...HIGH_RISK_TLDS].find((tld) => domain.endsWith(tld));
      if (matchingTld) {
        flags.push(`Registered on low-reputation generic TLD (${matchingTld})`);
        indicators.push({
          type: "SUSPICIOUS_TLD",
          severity: "MEDIUM",
          weight: 20,
          reason: `The domain (${domain}) utilizes a low-reputation or disposable top-level domain (${matchingTld}), which is frequently observed in temporary malicious infrastructure.`,
        });
        weight += 20;
      }

      // 2. Typosquatting / Brand Mimicry Check
      const isOfficialSbi = domain === "sbi.co.in" || domain.endsWith(".sbi.co.in");
      const isOfficialKiit = domain === "kiit.ac.in" || domain.endsWith(".kiit.ac.in");
      const isOfficialGov = domain === "gov.in" || domain.endsWith(".gov.in");
      const isOfficialEdu = domain.endsWith(".ac.in") || domain.endsWith(".edu.in") || domain.endsWith(".edu");

      if (
        (domain.includes("sbi") && !isOfficialSbi) ||
        (domain.includes("kiit") && !isOfficialKiit) ||
        (domain.includes("scholarship") && !isOfficialGov) ||
        (domain.includes("university") && !isOfficialEdu && !isOfficialGov && domain !== "university.edu")
      ) {
        flags.push("Contains institutional keyword outside official domain root");
        indicators.push({
          type: "BRAND_TYPOSQUATTING_PATTERN",
          severity: "HIGH",
          weight: 35,
          reason: `The domain (${domain}) incorporates official institutional names ('sbi', 'kiit', 'scholarship') within an unverified domain name, suggesting potential brand mimicry.`,
        });
        weight += 35;
      }

      // 3. Sender Domain vs Body Domain Divergence
      if (senderDomain && !domain.includes(senderDomain) && !senderDomain.includes(domain)) {
        // Exclude common benign asset CDNs
        const isCommonCdn = ["google.com", "gstatic.com", "microsoft.com", "fonts.googleapis.com", "gov.in"].includes(domain);
        if (!isCommonCdn) {
          flags.push(`Diverges from sender domain (${senderDomain})`);
          indicators.push({
            type: "SENDER_BODY_DOMAIN_DIVERGENCE",
            severity: "MEDIUM",
            weight: 20,
            reason: `The link domain (${domain}) differs from the sending mailbox domain (${senderDomain}). While sometimes legitimate (e.g., third-party forms), this divergence represents notable contextual evidence.`,
          });
          weight += 20;
        }
      }

      let riskLevel = "SAFE";
      if (weight >= 35) riskLevel = "HIGH";
      else if (weight >= 20) riskLevel = "MEDIUM";

      analyzedDomains.push({
        domain,
        risk_level: riskLevel,
        flags,
      });
    }

    return {
      analyzedDomains,
      indicators,
    };
  }
}
