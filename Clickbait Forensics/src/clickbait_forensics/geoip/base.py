"""Abstract base class for pluggable GeoIP and ASN enrichment providers."""

from abc import ABC, abstractmethod
from typing import Optional

from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord, EnrichedIPRecord, InfrastructureContext


class GeoIPProvider(ABC):
    """Abstract interface for GeoIP/ASN enrichment.

    Implementations MUST NOT make assumptions about sender physical location.
    IP geolocation identifies routing infrastructure, not human presence.

    Concrete implementations:
        - MockGeoIPProvider: Deterministic offline provider for tests and development.
        - MaxMindProvider: Local GeoLite2 MMDB offline lookup (zero network latency).
        - IPInfoProvider: REST API-based provider (optional, requires API key).

    Swapping providers MUST NOT require changes to any consuming module.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Unique identifier for this provider (e.g. 'mock', 'maxmind', 'ipinfo')."""
        ...

    @abstractmethod
    def lookup_ip(self, ip: str) -> EnrichedIPRecord:
        """Performs full GeoIP + ASN + Infrastructure enrichment for a single IP.

        Must return an EnrichedIPRecord even on failure (with lookup_success=False).
        Must NEVER raise exceptions to the caller; failures are captured in the record.
        """
        ...

    @abstractmethod
    def lookup_geo(self, ip: str) -> Optional[GeoIPRecord]:
        """Returns geographic information only, or None on failure."""
        ...

    @abstractmethod
    def lookup_asn(self, ip: str) -> Optional[ASNRecord]:
        """Returns ASN/organization information only, or None on failure."""
        ...

    def enrich_with_infrastructure(self, ip: str, geo: Optional[GeoIPRecord], asn: Optional[ASNRecord]) -> InfrastructureContext:
        """Derives infrastructure context (cloud, mail relay, VPN/proxy) from geo+ASN data.

        Default implementation delegates to CloudAndRelayDetector.
        Subclasses may override for provider-specific enrichment.
        """
        from clickbait_forensics.geoip.cloud_detection import CloudAndRelayDetector
        return CloudAndRelayDetector.classify(ip, geo, asn)
