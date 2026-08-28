"""Structured Evidence Extractor for OCR text in the CLICKBAIT Forensics Engine.

Extracts observable technical artifacts (URLs, emails, domains, phone numbers,
dates, possible sender/organization, and action phrases) from raw OCR text
without making threat or phishing verdicts.
"""

import re
from typing import Dict, Any, List, Optional, Set
from urllib.parse import urlparse

from clickbait_forensics.parser.url_extractor import SafeURLExtractor


class OCREvidenceExtractor:
    """Extracts structured IOCs and entity candidates from OCR text."""

    @classmethod
    def extract(
        cls,
        raw_text: str,
        confidence: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        metadata = metadata or {}
        if not raw_text or not raw_text.strip():
            return cls._empty_result(confidence, metadata)

        text = raw_text.strip()
        normalized_text = cls._normalize_whitespace(text)

        # 1. Extract URLs with punctuation cleanup
        urls = cls.extract_urls(text)

        # 2. Extract Emails
        emails = cls.extract_emails(text)

        # 3. Derive Domains (from URLs + emails)
        domains = cls.extract_domains(urls, emails)

        # 4. Extract Phone Numbers
        phone_numbers = cls.extract_phone_numbers(text)

        # 5. Extract Dates
        dates = cls.extract_dates(text)

        # 6. Extract Subject / Title Candidate
        title = cls.extract_title(text)

        # 7. Extract Entities
        possible_sender, possible_organization = cls.extract_entities(text, emails)

        # 8. Extract Calls to Action
        call_to_action = cls.extract_call_to_action(text)

        # 9. Warnings
        extraction_warnings = []
        if len(text) < 25:
            extraction_warnings.append("Extracted text is very short; OCR quality may be poor.")
        if not urls and not emails:
            extraction_warnings.append("No explicit hyperlinks or email addresses were identified in the image.")
        if confidence is not None and confidence < 70.0:
            extraction_warnings.append("Some text may be difficult to read due to low OCR confidence.")

        return {
            "source": "screenshot",
            "raw_text": text,
            "normalized_text": normalized_text,
            "confidence": confidence,
            "urls": urls,
            "emails": emails,
            "domains": domains,
            "phone_numbers": phone_numbers,
            "dates": dates,
            "possible_sender": possible_sender,
            "possible_organization": possible_organization,
            "title": title,
            "call_to_action": call_to_action,
            "extraction_warnings": extraction_warnings,
            "metadata": {
                "filename": metadata.get("filename", "screenshot.png"),
                "file_size_bytes": metadata.get("file_size_bytes", 0),
                "preprocessing_steps": metadata.get("preprocessing_steps", []),
            },
        }

    @classmethod
    def _empty_result(cls, confidence: Optional[float], metadata: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "source": "screenshot",
            "raw_text": "",
            "normalized_text": "",
            "confidence": confidence,
            "urls": [],
            "emails": [],
            "domains": [],
            "phone_numbers": [],
            "dates": [],
            "possible_sender": None,
            "possible_organization": None,
            "title": None,
            "call_to_action": [],
            "extraction_warnings": ["No text could be extracted from the uploaded screenshot."],
            "metadata": {
                "filename": metadata.get("filename", "screenshot.png"),
                "file_size_bytes": metadata.get("file_size_bytes", 0),
                "preprocessing_steps": metadata.get("preprocessing_steps", []),
            },
        }

    @staticmethod
    def _normalize_whitespace(text: str) -> str:
        return " ".join(text.replace("\r\n", "\n").split())

    @classmethod
    def extract_urls(cls, text: str) -> List[Dict[str, Any]]:
        raw_pattern = r'(?:https?://|www\.)[^\s<>"\'{}|\\^`\[\]]+'
        ip_url_pattern = r'https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s<>"\'{}|\\^`\[\]]*)?'

        combined = re.findall(raw_pattern, text, re.IGNORECASE) + re.findall(ip_url_pattern, text, re.IGNORECASE)
        matches = list(dict.fromkeys(combined))
        results = []
        seen = set()


        for raw_match in matches:
            clean_url = re.sub(r'[.,:;!?]+$', '', raw_match)
            if clean_url.endswith(")") and "(" not in clean_url:
                clean_url = clean_url[:-1]
            if clean_url.endswith("]") and "[" not in clean_url:
                clean_url = clean_url[:-1]

            if not clean_url or clean_url.lower() in seen:
                continue
            seen.add(clean_url.lower())

            normalized_url = clean_url
            scheme = "http"
            if clean_url.lower().startswith("https://"):
                scheme = "https"
            elif clean_url.lower().startswith("http://"):
                scheme = "http"
            elif clean_url.lower().startswith("www."):
                normalized_url = f"http://{clean_url}"
                scheme = "http"

            domain = ""
            is_ip_host = False
            try:
                parsed = urlparse(normalized_url)
                domain = (parsed.hostname or "").lower()
                is_ip_host = bool(re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', domain))
            except Exception:
                pass

            results.append({
                "raw_url": raw_match,
                "normalized_url": clean_url,
                "domain": domain,
                "scheme": scheme,
                "is_ip_host": is_ip_host,
            })

        return results

    @classmethod
    def extract_emails(cls, text: str) -> List[Dict[str, Any]]:
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
        matches = re.findall(email_pattern, text)
        results = []
        seen = set()

        for raw_email in matches:
            normalized = raw_email.lower().strip()
            if normalized in seen:
                continue
            seen.add(normalized)
            domain = normalized.split("@")[1] if "@" in normalized else ""

            results.append({
                "raw_email": raw_email,
                "normalized_email": normalized,
                "domain": domain,
            })

        return results

    @classmethod
    def extract_domains(cls, urls: List[Dict[str, Any]], emails: List[Dict[str, Any]]) -> List[str]:
        domain_set = set()
        for u in urls:
            if u.get("domain") and not u.get("is_ip_host"):
                domain_set.add(u["domain"].lower())
        for e in emails:
            if e.get("domain"):
                domain_set.add(e["domain"].lower())
        return sorted(list(domain_set))

    @classmethod
    def extract_phone_numbers(cls, text: str) -> List[str]:
        phone_pattern = r'(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,5}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b'
        matches = re.findall(phone_pattern, text)
        results = set()

        for m in matches:
            clean = m.strip()
            digits = re.sub(r'\D', '', clean)
            if 7 <= len(digits) <= 15:
                if not re.match(r'^(?:19|20)\d{2}$', digits):
                    results.add(clean)

        return sorted(list(results))

    @classmethod
    def extract_dates(cls, text: str) -> List[str]:
        date_patterns = [
            r'\b\d{1,2}[-/.][01]?\d[-/.](?:20\d{2}|\d{2})\b',
            r'\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+(?:20\d{2})\b',
            r'\b\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:20\d{2})\b',
            r'\b20\d{2}-\d{2}-\d{2}\b',
        ]
        results = set()
        for pat in date_patterns:
            matches = re.findall(pat, text, re.IGNORECASE)
            for m in matches:
                results.add(m.strip())

        return sorted(list(results))

    @classmethod
    def extract_title(cls, text: str) -> Optional[str]:
        lines = [l.strip() for l in text.splitlines() if len(l.strip()) > 3 and not re.match(r'^(from|to|date|subject):', l.strip(), re.I)]
        if lines:
            first_line = lines[0]
            return first_line if len(first_line) <= 100 else first_line[:97] + "..."
        return None

    @classmethod
    def extract_entities(cls, text: str, emails: List[Dict[str, Any]]) -> (Optional[str], Optional[str]):
        possible_sender = None
        possible_organization = None

        from_match = re.search(r'(?:From|Issued by|Authority|Office of):\s*([^\n\r,;]+)', text, re.I)
        if from_match:
            possible_sender = from_match.group(1).strip()

        org_patterns = [
            r'(?:Kalinga Institute of Industrial Technology|KIIT|State Bank of India|SBI|Ministry of Education|National Scholarship Portal|NSP|Autonomous Engineering College|[A-Za-z\s]+ University|[A-Za-z\s]+ Institute of Technology)',
        ]
        for pat in org_patterns:
            m = re.search(pat, text, re.I)
            if m:
                possible_organization = m.group(0).strip()
                break

        if not possible_sender and emails:
            possible_sender = emails[0]["normalized_email"]

        return possible_sender, possible_organization

    @classmethod
    def extract_call_to_action(cls, text: str) -> List[str]:
        cta_patterns = [
            r'(?:click (?:here|below|the link)[^\n.]*)',
            r'(?:register (?:before|at|on|now)[^\n.]*)',
            r'(?:verify (?:your identity|your kyc|immediately)[^\n.]*)',
            r'(?:submit (?:the form|documents|application)[^\n.]*)',
            r'(?:pay (?:fee|charges|amount)[^\n.]*)',
        ]
        results = set()
        for pat in cta_patterns:
            matches = re.findall(pat, text, re.I)
            for m in matches:
                results.add(m.strip())

        return sorted(list(results))
