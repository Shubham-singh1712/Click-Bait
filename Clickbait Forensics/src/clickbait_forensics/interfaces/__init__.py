"""Integration interfaces package."""
from clickbait_forensics.interfaces.ai_payload import AIPayloadBuilder
from clickbait_forensics.interfaces.backend_api import BackendDTOBuilder, CaseDTO, CaseIOCDTO
from clickbait_forensics.interfaces.blockchain_payload import BlockchainPayloadBuilder

__all__ = [
    "AIPayloadBuilder",
    "BackendDTOBuilder",
    "CaseDTO",
    "CaseIOCDTO",
    "BlockchainPayloadBuilder",
]
