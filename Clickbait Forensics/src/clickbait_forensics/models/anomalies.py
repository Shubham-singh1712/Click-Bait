"""Data models for deterministic Geolocation & Infrastructure Anomaly indicators."""

from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class AnomalySeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnomalyConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AnomalyIndicator(BaseModel):
    """Deterministic evidence item distinguishing FACT, INFERENCE, and LIMITATION."""

    code: str = Field(description="Unique rule/indicator code, e.g. 'GEO_LOCATION_ANOMALY', 'REPLY_TO_MISMATCH'")
    title: str = Field(description="Human-readable title of the anomaly")
    severity: AnomalySeverity = AnomalySeverity.LOW
    confidence: AnomalyConfidence = AnomalyConfidence.LOW

    # Clear epistemic separation
    fact: str = Field(description="Objective, directly observable technical fact from headers or network data.")
    inference: str = Field(description="Deterministic deduction or risk implication derived from the fact.")
    limitations: List[str] = Field(
        default_factory=list,
        description="Known edge cases, legitimate business justifications, or technical reasons why this inference could be a false positive.",
    )

    context_data: dict = Field(
        default_factory=dict,
        description="Structured key-value context supporting the finding.",
    )


class AnomalyReport(BaseModel):
    total_anomalies: int = 0
    max_severity: AnomalySeverity = AnomalySeverity.INFO
    indicators: List[AnomalyIndicator] = Field(default_factory=list)
