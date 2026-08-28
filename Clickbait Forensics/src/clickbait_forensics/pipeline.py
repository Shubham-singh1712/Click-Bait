"""Master pipeline entry point for CLICKBAIT-FORENSICS module."""

from typing import Optional

from clickbait_forensics.config import ForensicsConfig, DEFAULT_CONFIG
from clickbait_forensics.parser.eml_parser import EMLParser
from clickbait_forensics.geoip.base import GeoIPProvider
from clickbait_forensics.geoip.mock_provider import MockGeoIPProvider
from clickbait_forensics.forensic.aggregator import ForensicAggregator
from clickbait_forensics.forensic.report_generator import ReportGenerator
from clickbait_forensics.interfaces.ai_payload import AIPayloadBuilder
from clickbait_forensics.interfaces.backend_api import BackendDTOBuilder
from clickbait_forensics.interfaces.blockchain_payload import BlockchainPayloadBuilder
from clickbait_forensics.models.forensic_case import ForensicCase


class ClickbaitForensicsPipeline:
    """Single entry point to run the full CLICKBAIT-FORENSICS pipeline.

    Usage:
        pipeline = ClickbaitForensicsPipeline()
        case = pipeline.analyze(raw_eml_bytes)
        report = pipeline.generate_report(case)
    """

    def __init__(
        self,
        geoip_provider: Optional[GeoIPProvider] = None,
        config: Optional[ForensicsConfig] = None,
    ):
        self.config = config or DEFAULT_CONFIG
        self.parser = EMLParser(config=self.config)
        self.geoip_provider = geoip_provider or MockGeoIPProvider()
        self.aggregator = ForensicAggregator(geoip_provider=self.geoip_provider)

    def analyze(self, raw_email: bytes, case_id: Optional[str] = None) -> ForensicCase:
        """Runs the complete forensic analysis pipeline on raw email bytes.

        Returns a fully populated ForensicCase with:
        - Parsed email evidence (headers, auth, received chain, IPs, URLs, attachments)
        - GeoIP enrichment (geolocation, ASN, infrastructure classification)
        - Anomaly analysis (deterministic rules with FACT/INFERENCE/LIMITATION)
        - Evidence hashing (SHA-256 provenance)
        - Executive summary and timeline
        """
        parsed = self.parser.parse(raw_email)
        case = self.aggregator.build_case(
            raw_email=raw_email,
            parsed_evidence=parsed,
            case_id=case_id,
        )
        return case

    def generate_report(self, case: ForensicCase) -> str:
        """Generates a human-readable forensic report."""
        return ReportGenerator.to_text_report(case)

    def generate_json(self, case: ForensicCase) -> str:
        """Generates a JSON forensic report."""
        return ReportGenerator.to_json(case)

    def get_ai_payload(self, case: ForensicCase) -> dict:
        """Generates the structured payload for the AI risk engine."""
        return AIPayloadBuilder.build(case)

    def get_backend_dtos(self, case: ForensicCase) -> dict:
        """Generates database-ready DTOs for the backend."""
        case_dto = BackendDTOBuilder.build_case_dto(case)
        ioc_dtos = BackendDTOBuilder.build_ioc_dtos(case)
        return {"case": case_dto.model_dump(), "iocs": [i.model_dump() for i in ioc_dtos]}

    def get_blockchain_payload(self, case: ForensicCase) -> dict:
        """Generates the anchoring payload for the blockchain module."""
        return BlockchainPayloadBuilder.build(case)
