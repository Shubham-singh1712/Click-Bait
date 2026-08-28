"""Safe, defensive URL and domain extraction with zero network requests."""

import re
import urllib.parse
from typing import List, Set, Optional, Any
import tldextract

from clickbait_forensics.models.email_evidence import ExtractedURL


# Defensive regex to detect URLs in plain text & HTML bodies
URL_PATTERN = re.compile(
    r'(?i)\b((?:https?://|ftp://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]|\((?:[^\s()<>]|(?:\([^\s()<>]+\)))*\))+(?:\((?:[^\s()<>]|(?:\([^\s()<>]+\)))*\)|[^\s`!()\[\]{};:\'".,<>?«»“”‘’]))'
)

# Known suspicious / abuse-heavy top-level domains frequently seen in phishing campaigns
HIGH_RISK_TLDS = {
    "zip", "mov", "top", "xyz", "buzz", "click", "rest", "cam", "fit",
    "cfd", "sbs", "icu", "surf", "gq", "ml", "cf", "ga", "tk", "work"
}

# Regex to check if host is an IPv4 address
IPV4_HOST_PATTERN = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')


def _get_registered_domain(tld_info: Any) -> str:
    """Helper to extract top domain under public suffix safely across tldextract versions."""
    top_domain = getattr(tld_info, "top_domain_under_public_suffix", None)
    if top_domain:
        return top_domain
    if getattr(tld_info, "domain", None) and getattr(tld_info, "suffix", None):
        return f"{tld_info.domain}.{tld_info.suffix}"
    return getattr(tld_info, "domain", "") or ""


class SafeURLExtractor:
    """Extracts, normalizes, and inspects URLs and domains defensively with ZERO network queries."""

    def __init__(self, max_urls: int = 500):
        self.max_urls = max_urls
        # Initialize tldextract with offline suffix fallback
        self._tld_extract = tldextract.TLDExtract(suffix_list_urls=())

    def extract_urls(self, text_content: str) -> List[ExtractedURL]:
        """Extracts and statically inspects URLs from text content."""
        if not text_content:
            return []

        raw_matches = URL_PATTERN.findall(text_content)
        seen_urls: Set[str] = set()
        extracted: List[ExtractedURL] = []

        for raw in raw_matches:
            cleaned = raw.strip().rstrip(".,;:)'\"")
            if not cleaned or cleaned in seen_urls:
                continue

            seen_urls.add(cleaned)
            extracted_obj = self.inspect_url(cleaned)
            extracted.append(extracted_obj)

            if len(extracted) >= self.max_urls:
                break

        return extracted

    def inspect_url(self, raw_url: str) -> ExtractedURL:
        """Inspects a single URL string for structural/lexical anomalies without contacting the host."""
        # Normalize missing scheme
        url_to_parse = raw_url
        if not (raw_url.startswith("http://") or raw_url.startswith("https://") or raw_url.startswith("ftp://")):
            url_to_parse = "http://" + raw_url

        try:
            parsed = urllib.parse.urlparse(url_to_parse)
            host = (parsed.hostname or "").lower()
            scheme = parsed.scheme.lower() if parsed.scheme else None
            path = parsed.path
        except Exception:
            return ExtractedURL(
                raw_url=raw_url,
                risk_notes=["Failed to parse URL structure"],
            )

        # Domain breakdown via tldextract
        tld_info = self._tld_extract(host)
        reg_domain = _get_registered_domain(tld_info)
        suffix = (tld_info.suffix or "").lower()

        is_ip = bool(IPV4_HOST_PATTERN.match(host))
        has_creds = bool(parsed.username or parsed.password)
        has_hex = bool("%" in host or "@" in host)

        risk_notes = []
        if is_ip:
            risk_notes.append("Host is a direct raw IP address rather than a domain name.")
        if has_creds:
            risk_notes.append("URL contains embedded username/password credentials.")
        if suffix in HIGH_RISK_TLDS:
            risk_notes.append(f"URL uses high-risk / commonly abused TLD: .{suffix}")
        if "@" in parsed.netloc:
            risk_notes.append("URL contains '@' symbol in authority component (potential spoofing).")

        return ExtractedURL(
            raw_url=raw_url,
            scheme=scheme,
            host=host if host else None,
            registered_domain=reg_domain if reg_domain else None,
            tld=suffix if suffix else None,
            path=path if path else None,
            is_ip_host=is_ip,
            has_credentials=has_creds,
            has_hex_obfuscation=has_hex,
            risk_notes=risk_notes,
        )

    def extract_domains(self, urls: List[ExtractedURL], additional_texts: Optional[List[str]] = None) -> List[str]:
        """Extracts unique registered domain names from a list of URLs and text snippets."""
        domains: Set[str] = set()
        for u in urls:
            if u.registered_domain:
                domains.add(u.registered_domain)
            elif u.host:
                domains.add(u.host)

        if additional_texts:
            for text in additional_texts:
                if text:
                    for email_domain_match in re.findall(r'@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})', text):
                        extracted = self._tld_extract(email_domain_match.lower())
                        reg_dom = _get_registered_domain(extracted)
                        if reg_dom:
                            domains.add(reg_dom)
                        else:
                            domains.add(email_domain_match.lower())

        return sorted(list(domains))
