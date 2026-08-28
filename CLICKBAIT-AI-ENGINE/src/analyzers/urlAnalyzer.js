/**
 * URL Threat Analyzer for CLICKBAIT AI Engine.
 * Statically analyzes hyperlinks without making network requests.
 */

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "ow.ly",
  "buff.ly",
  "cutt.ly",
  "rb.gy",
  "v.gd",
  "shorturl.at",
]);

const SENSITIVE_PATHS = [
  "/login",
  "/signin",
  "/auth",
  "/verify",
  "/kyc",
  "/pay",
  "/payment",
  "/update-security",
  "/banking",
  "/account-review",
];

export class URLAnalyzer {
  /**
   * Statically evaluates an array of URLs for suspicious structural characteristics.
   *
   * @param {Array<string|Object>} urls - List of raw URLs or URL objects
   * @param {string} [claimedDomain] - Expected institutional or sender domain
   * @returns {Object} { analyzedUrls: Array, indicators: Array }
   */
  static analyze(urls = [], claimedDomain = "") {
    const analyzedUrls = [];
    const indicators = [];
    const normalizedClaimedDomain = (claimedDomain || "").toLowerCase().trim();

    for (const rawItem of urls) {
      const urlStr = typeof rawItem === "string" ? rawItem : rawItem.raw_url || rawItem.url || "";
      if (!urlStr || typeof urlStr !== "string") continue;

      const urlLower = urlStr.toLowerCase().trim();
      const itemFlags = [];
      let isHttps = false;
      let domain = "";
      let isIpHost = false;
      let isShortened = false;
      let hasExcessiveSubdomains = false;
      let hasSensitivePath = false;
      let weight = 0;

      // Extract protocol
      isHttps = urlLower.startsWith("https://");

      // Check bare IP host
      const ipMatch = urlLower.match(/^https?:\/\/((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?/);
      if (ipMatch) {
        isIpHost = true;
        domain = ipMatch[1];
        itemFlags.push("Numerical IP host");
        indicators.push({
          type: "IP_BASED_URL",
          severity: "HIGH",
          weight: 40,
          reason: `The link (${urlStr.slice(0, 45)}) points directly to a raw numerical IP address (${domain}) instead of a registered institutional domain, bypassing domain reputation controls.`,
        });
        weight += 40;
      } else {
        // Extract domain from URL
        try {
          const parsed = new URL(urlLower.startsWith("http") ? urlLower : `http://${urlLower}`);
          domain = parsed.hostname;
        } catch {
          domain = urlLower.replace(/^https?:\/\//, "").split(/[\/?#]/)[0];
        }
      }

      // Check URL Shortener
      if (SHORTENER_DOMAINS.has(domain)) {
        isShortened = true;
        itemFlags.push("Shortened URL");
        indicators.push({
          type: "SHORTENED_URL",
          severity: "MEDIUM",
          weight: 20,
          reason: `The link uses a URL shortener service (${domain}), which obscures the true destination server from the recipient.`,
        });
        weight += 20;
      }

      // Check Excessive Subdomains (e.g., sbi.verify.secure.portal.xyz -> 4 parts)
      const domainParts = domain.split(".").filter(Boolean);
      if (domainParts.length >= 4 && !isIpHost) {
        hasExcessiveSubdomains = true;
        itemFlags.push("Excessive subdomains");
        indicators.push({
          type: "EXCESSIVE_SUBDOMAINS",
          severity: "MEDIUM",
          weight: 20,
          reason: `The domain (${domain}) contains multiple subdomain levels, which is commonly used to deceive recipients with brand keywords.`,
        });
        weight += 20;
      }

      // Check Sensitive Path Patterns
      hasSensitivePath = SENSITIVE_PATHS.some((path) => urlLower.includes(path));
      if (hasSensitivePath) {
        itemFlags.push("Sensitive login/payment path");
        indicators.push({
          type: "SENSITIVE_PATH_PATTERN",
          severity: "MEDIUM",
          weight: 20,
          reason: `The URL path references a sensitive authentication or payment endpoint without verified cryptographic identity.`,
        });
        weight += 20;
      }

      // Check Unencrypted HTTP on Sensitive Endpoint
      if (!isHttps && (hasSensitivePath || isIpHost)) {
        itemFlags.push("Unencrypted HTTP on sensitive path");
        indicators.push({
          type: "UNENCRYPTED_SENSITIVE_ENDPOINT",
          severity: "HIGH",
          weight: 25,
          reason: `The communication directs the recipient to an unencrypted (HTTP) endpoint for sensitive actions, exposing data to interception.`,
        });
        weight += 25;
      }

      // Check Domain Mismatch if claimedDomain is available
      if (normalizedClaimedDomain && domain && !isIpHost && !isShortened) {
        if (!domain.endsWith(normalizedClaimedDomain) && !normalizedClaimedDomain.endsWith(domain)) {
          itemFlags.push("Domain mismatch with claimed authority");
          indicators.push({
            type: "URL_DOMAIN_MISMATCH",
            severity: "MEDIUM",
            weight: 25,
            reason: `The link domain (${domain}) differs from the claimed institutional authority domain (${normalizedClaimedDomain}). This inconsistency is observable evidence of divergence.`,
          });
          weight += 25;
        }
      }

      let riskClassification = "SAFE";
      if (weight >= 40) riskClassification = "HIGH";
      else if (weight >= 20) riskClassification = "MEDIUM";

      analyzedUrls.push({
        url: urlStr,
        domain,
        is_https: isHttps,
        is_ip_host: isIpHost,
        is_shortened: isShortened,
        risk_level: riskClassification,
        flags: itemFlags,
      });
    }

    return {
      analyzedUrls,
      indicators,
    };
  }
}
