"""Defensive email forensics parser for .eml and raw RFC 822 MIME data."""

import email
import email.policy
import email.utils
from datetime import timezone
import hashlib
from typing import Union, List, Optional

from clickbait_forensics.config import ForensicsConfig, DEFAULT_CONFIG
from clickbait_forensics.models.email_evidence import (
    ParsedEmailEvidence,
    AttachmentMetadata,
)
from clickbait_forensics.parser.header_analyzer import HeaderAnalyzer
from clickbait_forensics.parser.url_extractor import SafeURLExtractor
from clickbait_forensics.parser.received_chain import ReceivedChainParser
from clickbait_forensics.parser.ip_extractor import IPExtractor


SUSPICIOUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "ps1", "pif", "cpl", "jar", "iso", "img", "docm", "xlsm", "pptm",
    "lnk", "dll", "com", "bin"
}

ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz", "bz2", "xz"}


class EMLParser:
    """Hardened, defensive email forensic parser for raw email files and headers."""

    def __init__(self, config: Optional[ForensicsConfig] = None):
        self.config = config or DEFAULT_CONFIG
        self.url_extractor = SafeURLExtractor(max_urls=self.config.max_urls_to_extract)

    def parse(self, raw_input: Union[bytes, str]) -> ParsedEmailEvidence:
        """Parses raw email bytes or string into structured ParsedEmailEvidence."""
        warnings: List[str] = []

        # 1. Size boundary check
        if isinstance(raw_input, str):
            raw_bytes = raw_input.encode("utf-8", errors="replace")
        else:
            raw_bytes = raw_input

        if len(raw_bytes) > self.config.max_email_size_bytes:
            raise ValueError(
                f"Email size ({len(raw_bytes)} bytes) exceeds maximum security limit of {self.config.max_email_size_bytes} bytes."
            )

        # 2. Parse MIME structure using default Python standard library policy
        try:
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
        except Exception as e:
            # Fallback with error recovery
            warnings.append(f"MIME parser encountered structural error: {str(e)}")
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)

        # 3. Extract core headers
        from_header = str(msg.get("From", "")).strip()
        from_email, from_domain = HeaderAnalyzer.extract_clean_email_and_domain(from_header)

        reply_to_header = msg.get("Reply-To")
        reply_to_email, reply_to_domain = HeaderAnalyzer.extract_clean_email_and_domain(reply_to_header)

        return_path_header = msg.get("Return-Path")
        return_path_email, return_path_domain = HeaderAnalyzer.extract_clean_email_and_domain(return_path_header)

        to_headers = [str(to_val).strip() for to_val in msg.get_all("To", [])]
        subject = str(msg.get("Subject", "")).strip()
        message_id = str(msg.get("Message-ID", "")).strip() or None

        # Parse Date header to ISO format
        date_raw = msg.get("Date")
        date_iso = None
        if date_raw:
            try:
                parsed_tuple = email.utils.parsedate_to_datetime(date_raw)
                if parsed_tuple:
                    date_iso = parsed_tuple.astimezone(timezone.utc).isoformat()
            except Exception:
                warnings.append(f"Unable to parse Date header to ISO format: {date_raw}")

        # Record all header names for anomaly inspection
        raw_header_names = [k for k, _ in msg.items()]

        # 4. Extract Authentication-Results
        authentication = HeaderAnalyzer.parse_authentication_results(msg)

        # 5. Extract Received chain and IP candidates
        received_chain = ReceivedChainParser.parse_chain(msg)
        if len(received_chain) > self.config.max_received_hops:
            warnings.append(
                f"Received headers count ({len(received_chain)}) exceeded max threshold ({self.config.max_received_hops})."
            )
            received_chain = received_chain[:self.config.max_received_hops]

        ip_candidates, origin_ip, origin_confidence = IPExtractor.extract_candidates(
            hops=received_chain,
            auth_results=authentication,
            message=msg,
        )

        # 6. Extract body text, HTML, and attachment metadata
        body_text_parts: List[str] = []
        attachments: List[AttachmentMetadata] = []
        part_count = 0
        has_html = False

        if msg.is_multipart():
            for part in msg.walk():
                part_count += 1
                if part_count > self.config.max_mime_parts:
                    warnings.append(
                        f"Exceeded max MIME parts limit ({self.config.max_mime_parts}). Truncated parsing."
                    )
                    break

                content_disposition = part.get_content_disposition()
                content_type = part.get_content_type()
                filename = part.get_filename()

                # Check if it's an attachment
                if content_disposition == "attachment" or filename:
                    att_meta = self._process_attachment(part, filename, content_type)
                    if att_meta:
                        attachments.append(att_meta)
                else:
                    # Body part
                    if content_type == "text/plain":
                        try:
                            payload = part.get_content()
                            if isinstance(payload, str):
                                body_text_parts.append(payload)
                        except Exception:
                            body_bytes = part.get_payload(decode=True) or b""
                            body_text_parts.append(body_bytes.decode("utf-8", errors="replace"))
                    elif content_type == "text/html":
                        has_html = True
                        try:
                            html_payload = part.get_content()
                            if isinstance(html_payload, str):
                                body_text_parts.append(html_payload)
                        except Exception:
                            body_bytes = part.get_payload(decode=True) or b""
                            body_text_parts.append(body_bytes.decode("utf-8", errors="replace"))
        else:
            # Single-part email
            content_type = msg.get_content_type()
            if content_type == "text/html":
                has_html = True
            try:
                content = msg.get_content()
                if isinstance(content, str):
                    body_text_parts.append(content)
            except Exception:
                payload_bytes = msg.get_payload(decode=True) or b""
                body_text_parts.append(payload_bytes.decode("utf-8", errors="replace"))

        full_body_text = "\n".join(body_text_parts)

        # 7. Extract URLs and Domains defensively
        extracted_urls = self.url_extractor.extract_urls(full_body_text)
        extracted_domains = self.url_extractor.extract_domains(
            extracted_urls,
            additional_texts=[from_header, str(reply_to_header or ""), str(return_path_header or "")],
        )

        # Generate a safe 500-char preview of the body
        preview_text = full_body_text[:500].strip() if full_body_text else None

        return ParsedEmailEvidence(
            message_id=message_id,
            date_raw=str(date_raw) if date_raw else None,
            date_iso=date_iso,
            from_header=from_header,
            from_address=from_email,
            from_domain=from_domain,
            to_headers=to_headers,
            reply_to=reply_to_email,
            reply_to_domain=reply_to_domain,
            return_path=return_path_email,
            return_path_domain=return_path_domain,
            subject=subject,
            authentication=authentication,
            received_chain=received_chain,
            ip_candidates=ip_candidates,
            origin_ip=origin_ip,
            origin_ip_confidence=origin_confidence,
            domains=extracted_domains,
            urls=extracted_urls,
            attachments=attachments,
            body_text_preview=preview_text,
            has_html=has_html,
            raw_header_names=raw_header_names,
            parsing_warnings=warnings,
        )

    def _process_attachment(
        self, part: email.message.EmailMessage, filename: Optional[str], content_type: str
    ) -> Optional[AttachmentMetadata]:
        """Safely inspects attachment metadata without executing or writing to disk."""
        try:
            payload_bytes = part.get_payload(decode=True) or b""
        except Exception:
            payload_bytes = b""

        size = len(payload_bytes)
        sha256 = hashlib.sha256(payload_bytes).hexdigest().lower()
        clean_filename = filename.strip() if filename else "unnamed_attachment"
        ext = clean_filename.split(".")[-1].lower() if "." in clean_filename else ""

        is_suspicious_ext = ext in SUSPICIOUS_EXTENSIONS
        is_archive = ext in ARCHIVE_EXTENSIONS
        is_exec = ext in {"exe", "bat", "cmd", "scr", "vbs", "ps1", "dll"}

        risk_notes = []
        if is_suspicious_ext:
            risk_notes.append(f"Dangerous or executable file extension: .{ext}")
        if is_archive:
            risk_notes.append(f"Archive file attached (.{ext}): nested contents require offline inspection.")
        if ext == "" and size > 0:
            risk_notes.append("Attachment has no file extension.")

        return AttachmentMetadata(
            filename=clean_filename,
            content_type=content_type,
            size_bytes=size,
            sha256_hash=sha256,
            is_executable=is_exec,
            is_archive=is_archive,
            is_suspicious_extension=is_suspicious_ext,
            risk_notes=risk_notes,
        )
