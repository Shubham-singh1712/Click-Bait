"""Image preprocessing for OCR pipeline."""

import logging
from typing import Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class OCRPreprocessor:
    """Image preprocessing pipeline for improving OCR accuracy.

    Applies grayscale conversion, thresholding, and noise removal.
    Requires opencv-python-headless (install via: pip install clickbait-forensics[ocr]).
    """

    def __init__(self):
        self._cv2 = None
        self._np = None
        try:
            import cv2
            import numpy as np
            self._cv2 = cv2
            self._np = np
        except ImportError:
            logger.warning("OCR preprocessing requires 'opencv-python-headless'. Install via: pip install clickbait-forensics[ocr]")

    @property
    def is_available(self) -> bool:
        return self._cv2 is not None

    def preprocess(self, image_path: str) -> Optional[bytes]:
        """Preprocesses an image for OCR. Returns processed image bytes (PNG), or None on failure."""
        if not self.is_available:
            logger.error("OpenCV not available for preprocessing.")
            return None

        cv2 = self._cv2
        np = self._np
        path = Path(image_path)

        if not path.exists():
            logger.error(f"Image file not found: {image_path}")
            return None

        try:
            img = cv2.imread(str(path))
            if img is None:
                logger.error(f"Failed to read image: {image_path}")
                return None

            # Grayscale conversion
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

            # Adaptive thresholding for varying lighting
            thresh = cv2.adaptiveThreshold(
                gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2
            )

            # Noise removal with median blur
            denoised = cv2.medianBlur(thresh, 3)

            # Encode as PNG bytes
            success, buffer = cv2.imencode(".png", denoised)
            if success:
                return buffer.tobytes()
            return None

        except Exception as e:
            logger.error(f"Image preprocessing failed: {e}")
            return None
