/**
 * Structured Evidence Extractor for OCR text.
 * Strictly extracts observable technical artifacts without making threat or phishing verdicts.
 * Preserves raw values alongside normalized values to avoid concealing malicious typos.
 */

export class EvidenceExtractor {
  /**
   * Main entry point to extract structured evidence from OCR raw text.
   */
  static extract(rawText = "", metadata = {}) {
    if (!rawText || typeof rawText !== "string") {
      return this.emptyResult(metadata);
    }

    const text = rawText.trim();
    const normalizedText = this.normalizeWhitespace(text);

    // 1. Extract URLs with careful punctuation boundary sanitization
    const urls = this.extractURLs(text);

    // 2. Extract Email Addresses
    const emails = this.extractEmails(text);

    // 3. Extract Domains (derived strictly from extracted URLs and emails)
    const domains = this.extractDomains(urls, emails);

    // 4. Extract Phone Numbers
    const phoneNumbers = this.extractPhoneNumbers(text);

    // 5. Extract Dates
    const dates = this.extractDates(text);

    // 6. Extract Subject / Title Candidate
    const title = this.extractTitle(text);

    // 7. Extract Possible Organization / Sender
    const { possibleSender, possibleOrganization } = this.extractEntities(text, emails);

    // 8. Extract Calls to Action
    const callToAction = this.extractCallToAction(text);

    // 9. Warnings
    const extractionWarnings = [];
    if (text.length < 25) {
      extractionWarnings.push("Extracted text is very short; screenshot may have low resolution or incomplete text.");
    }
    if (urls.length === 0 && emails.length === 0) {
      extractionWarnings.push("No explicit hyperlinks or email addresses were identified in the image.");
    }

    return {
      source: "screenshot",
      raw_text: text,
      normalized_text: normalizedText,
      confidence: metadata.confidence ?? null,
      urls,
      emails,
      domains,
      phone_numbers: phoneNumbers,
      dates,
      possible_sender: possibleSender,
      possible_organization: possibleOrganization,
      title,
      call_to_action: callToAction,
      extraction_warnings: extractionWarnings,
      metadata: {
        filename: metadata.filename || "screenshot.png",
        file_size_bytes: metadata.fileSizeBytes || 0,
        dimensions: metadata.dimensions || null,
        preprocessing_steps: metadata.preprocessingSteps || [],
      },
    };
  }

  static emptyResult(metadata = {}) {
    return {
      source: "screenshot",
      raw_text: "",
      normalized_text: "",
      confidence: metadata.confidence ?? null,
      urls: [],
      emails: [],
      domains: [],
      phone_numbers: [],
      dates: [],
      possible_sender: null,
      possible_organization: null,
      title: null,
      call_to_action: [],
      extraction_warnings: ["No text could be extracted from the uploaded screenshot."],
      metadata: {
        filename: metadata.filename || "screenshot.png",
        file_size_bytes: metadata.fileSizeBytes || 0,
        dimensions: metadata.dimensions || null,
        preprocessing_steps: metadata.preprocessingSteps || [],
      },
    };
  }

  static normalizeWhitespace(str) {
    return str.replace(/\r\n/g, "\n").replace(/[ \t]+/g, " ").trim();
  }

  /**
   * Extracts URLs handling schemes, www., IP hosts, and stripping trailing sentence punctuation.
   */
  static extractURLs(text) {
    const rawPattern = /(?:https?:\/\/|www\.)[^\s<>"'{}|\\^`\[\]]+/gi;
    const ipUrlPattern = /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s<>"'{}|\\^`\[\]]*)?/gi;

    const matches = new Set([
      ...(text.match(rawPattern) || []),
      ...(text.match(ipUrlPattern) || []),
    ]);

    const results = [];
    const seenUrls = new Set();

    for (const rawMatch of matches) {
      // Clean trailing punctuation attached from surrounding sentence syntax (.,:;)
      let cleanUrl = rawMatch.replace(/[.,:;!?]+$/, "");
      
      // Balance trailing closing parenthesis or brackets if not opened in the URL
      if (cleanUrl.endsWith(")") && !cleanUrl.includes("(")) {
        cleanUrl = cleanUrl.slice(0, -1);
      }
      if (cleanUrl.endsWith("]") && !cleanUrl.includes("[")) {
        cleanUrl = cleanUrl.slice(0, -1);
      }

      if (!cleanUrl || seenUrls.has(cleanUrl.toLowerCase())) continue;
      seenUrls.add(cleanUrl.toLowerCase());

      let normalizedUrl = cleanUrl;
      let scheme = "http";

      if (cleanUrl.startsWith("https://")) {
        scheme = "https";
      } else if (cleanUrl.startsWith("http://")) {
        scheme = "http";
      } else if (cleanUrl.startsWith("www.")) {
        normalizedUrl = `http://${cleanUrl}`;
        scheme = "http";
      }

      let domain = "";
      let isIpHost = false;

      try {
        const parsed = new URL(normalizedUrl);
        domain = parsed.hostname.toLowerCase();
        isIpHost = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain);
      } catch {
        // Fallback domain extraction
        const domainMatch = normalizedUrl.replace(/^https?:\/\//i, "").split(/[\/?#]/)[0];
        domain = (domainMatch || "").toLowerCase();
        isIpHost = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(domain);
      }

      results.push({
        raw_url: rawMatch,
        normalized_url: cleanUrl,
        domain,
        scheme,
        is_ip_host: isIpHost,
      });
    }

    return results;
  }

  /**
   * Extracts email addresses from text with regex and lowercase normalization.
   */
  static extractEmails(text) {
    const emailPattern = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gi;
    const matches = text.match(emailPattern) || [];

    const results = [];
    const seen = new Set();

    for (const rawEmail of matches) {
      const normalizedEmail = rawEmail.toLowerCase().trim();
      if (seen.has(normalizedEmail)) continue;
      seen.add(normalizedEmail);

      const domain = normalizedEmail.split("@")[1] || "";

      results.push({
        raw_email: rawEmail,
        normalized_email: normalizedEmail,
        domain,
      });
    }

    return results;
  }

  /**
   * Derives domains strictly from verified extracted URLs and emails.
   */
  static extractDomains(urls, emails) {
    const domainSet = new Set();

    urls.forEach((u) => {
      if (u.domain && !u.is_ip_host) {
        domainSet.add(u.domain.toLowerCase());
      }
    });

    emails.forEach((e) => {
      if (e.domain) {
        domainSet.add(e.domain.toLowerCase());
      }
    });

    return Array.from(domainSet);
  }

  /**
   * Extracts phone numbers matching Indian & international formats.
   */
  static extractPhoneNumbers(text) {
    const phonePattern = /(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,5}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b/g;
    const matches = text.match(phonePattern) || [];
    const results = new Set();

    for (const match of matches) {
      const clean = match.trim();
      const digitsOnly = clean.replace(/\D/g, "");
      // Filter out isolated years, small numbers, or long IDs
      if (digitsOnly.length >= 7 && digitsOnly.length <= 15) {
        // Exclude common year matches like 2026
        if (!/^(?:19|20)\d{2}$/.test(digitsOnly)) {
          results.add(clean);
        }
      }
    }

    return Array.from(results);
  }

  /**
   * Extracts dates in DD/MM/YYYY, Month DD YYYY, or ISO formats.
   */
  static extractDates(text) {
    const datePatterns = [
      /\b\d{1,2}[-\/.]\d{1,2}[-\/.](?:20\d{2}|\d{2})\b/g,
      /\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+(?:20\d{2})\b/gi,
      /\b\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:20\d{2})\b/gi,
      /\b20\d{2}-\d{2}-\d{2}\b/g,
    ];

    const results = new Set();

    for (const pattern of datePatterns) {
      const matches = text.match(pattern) || [];
      matches.forEach((m) => results.add(m.trim()));
    }

    return Array.from(results);
  }

  /**
   * Extracts possible document title / subject line from the first prominent lines.
   */
  static extractTitle(text) {
    const lines = text
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.length > 3 && !/^(from|to|date|subject):/i.test(l));

    if (lines.length > 0) {
      // Return first concise prominent line as candidate title
      const candidate = lines[0];
      return candidate.length <= 100 ? candidate : candidate.slice(0, 97) + "...";
    }

    return null;
  }

  /**
   * Identifies candidate sender / organization names from known header phrases or institutional keywords.
   */
  static extractEntities(text, emails) {
    let possibleSender = null;
    let possibleOrganization = null;

    // Check for "From:" line
    const fromMatch = text.match(/(?:From|Issued by|Authority|Office of):\s*([^\n\r,;]+)/i);
    if (fromMatch && fromMatch[1]) {
      possibleSender = fromMatch[1].trim();
    }

    // Check for common institution keywords
    const orgPatterns = [
      /(?:Kalinga Institute of Industrial Technology|KIIT|State Bank of India|SBI|Ministry of Education|National Scholarship Portal|NSP|Autonomous Engineering College|[A-Za-z\s]+ University|[A-Za-z\s]+ Institute of Technology)/i,
    ];

    for (const pat of orgPatterns) {
      const match = text.match(pat);
      if (match) {
        possibleOrganization = match[0].trim();
        break;
      }
    }

    if (!possibleSender && emails.length > 0) {
      possibleSender = emails[0].normalized_email;
    }

    return { possibleSender, possibleOrganization };
  }

  /**
   * Extracts actionable call-to-action phrases.
   */
  static extractCallToAction(text) {
    const ctaPatterns = [
      /(?:click (?:here|below|the link)[^\n.]*)/gi,
      /(?:register (?:before|at|on|now)[^\n.]*)/gi,
      /(?:verify (?:your identity|your kyc|immediately)[^\n.]*)/gi,
      /(?:submit (?:the form|documents|application)[^\n.]*)/gi,
      /(?:pay (?:fee|charges|amount)[^\n.]*)/gi,
    ];

    const results = new Set();

    for (const pattern of ctaPatterns) {
      const matches = text.match(pattern) || [];
      matches.forEach((m) => results.add(m.trim()));
    }

    return Array.from(results);
  }
}
