"""OCR text extraction engine using Tesseract."""

import re
import logging
from typing import Optional, List, Dict, Any
from pathlib import Path

from clickbait_forensics.parser.url_extractor import SafeURLExtractor

logger = logging.getLogger(__name__)


class OCREngine:
    """Tesseract-based OCR engine for extracting text from email screenshots.

    This is a SUPPORTING input mechanism, NOT the primary email ingestion path.
    Requires pytesseract and Pillow (install via: pip install clickbait-forensics[ocr]).
    """

    def __init__(self):
        self._pytesseract = None
        self._pil = None
        self._available = False
        try:
            import pytesseract
            from PIL import Image
            self._pytesseract = pytesseract
            self._pil = Image
            self._available = True
        except ImportError:
            logger.warning("OCR requires 'pytesseract' and 'Pillow'. Install via: pip install clickbait-forensics[ocr]")

    @property
    def is_available(self) -> bool:
        return self._available

    def extract_text(self, image_path: str) -> Optional[str]:
        """Extracts raw text from an image file via Tesseract OCR."""
        if not self._available:
            logger.error("Tesseract/Pillow not available.")
            return None

        path = Path(image_path)
        if not path.exists():
            logger.error(f"Image not found: {image_path}")
            return None

        try:
            img = self._pil.open(str(path))
            text = self._pytesseract.image_to_string(img)
            return text.strip() if text else None
        except Exception as e:
            logger.error(f"OCR extraction failed: {e}")
            return None

    def extract_structured_content(self, image_path: str) -> Dict[str, Any]:
        """Extracts text from image and parses URLs, emails, and domains."""
        result: Dict[str, Any] = {
            "raw_text": None,
            "urls": [],
            "email_addresses": [],
            "domains": [],
            "extraction_success": False,
            "warnings": [],
        }

        text = self.extract_text(image_path)
        if not text:
            result["warnings"].append("OCR extraction returned no text.")
            return result

        result["raw_text"] = text
        result["extraction_success"] = True

        # Extract URLs
        extractor = SafeURLExtractor(max_urls=100)
        extracted_urls = extractor.extract_urls(text)
        result["urls"] = [u.model_dump() for u in extracted_urls]

        # Extract email addresses
        emails = re.findall(r'[\w\.\-+]+@[\w\.\-]+\.\w+', text)
        result["email_addresses"] = list(set(e.lower() for e in emails))

        # Extract domains
        result["domains"] = extractor.extract_domains(extracted_urls, additional_texts=[text])

        if len(text) < 20:
            result["warnings"].append("Extracted text is very short; OCR quality may be poor.")

        return result
