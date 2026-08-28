"""Deterministic offline mock GeoIP/ASN provider for testing and development."""

import ipaddress
from typing import Optional, Dict

from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord, EnrichedIPRecord, InfrastructureContext
from clickbait_forensics.geoip.base import GeoIPProvider
from clickbait_forensics.parser.received_chain import is_internal_private_ip


# Curated mock intelligence database for known test IPs
_MOCK_GEO_DB: Dict[str, GeoIPRecord] = {
    # Google DNS
    "8.8.8.8": GeoIPRecord(ip="8.8.8.8", country_code="US", country_name="United States", region_name="California", city="Mountain View", latitude=37.386, longitude=-122.0838, timezone="America/Los_Angeles"),
    # Cloudflare DNS
    "1.1.1.1": GeoIPRecord(ip="1.1.1.1", country_code="AU", country_name="Australia", region_name="New South Wales", city="Sydney", latitude=-33.8688, longitude=151.2093, timezone="Australia/Sydney"),
    # Russian hosting (common in phishing test fixtures)
    "185.220.101.5": GeoIPRecord(ip="185.220.101.5", country_code="RU", country_name="Russian Federation", region_name="Moscow", city="Moscow", latitude=55.7558, longitude=37.6173, timezone="Europe/Moscow"),
    # Indian SBI banking infrastructure (test fixture)
    "14.140.120.10": GeoIPRecord(ip="14.140.120.10", country_code="IN", country_name="India", region_name="Maharashtra", city="Mumbai", latitude=19.076, longitude=72.8777, timezone="Asia/Kolkata"),
    # AWS US-East
    "54.239.28.85": GeoIPRecord(ip="54.239.28.85", country_code="US", country_name="United States", region_name="Virginia", city="Ashburn", latitude=39.0438, longitude=-77.4874, timezone="America/New_York"),
    # Google Workspace relay
    "209.85.220.41": GeoIPRecord(ip="209.85.220.41", country_code="US", country_name="United States", region_name="California", city="Mountain View", latitude=37.386, longitude=-122.0838, timezone="America/Los_Angeles"),
    # SendGrid relay
    "167.89.115.15": GeoIPRecord(ip="167.89.115.15", country_code="US", country_name="United States", region_name="Colorado", city="Denver", latitude=39.7392, longitude=-104.9903, timezone="America/Denver"),
    # Test documentation IP (RFC 5737)
    "198.51.100.77": GeoIPRecord(ip="198.51.100.77", country_code="US", country_name="United States", region_name="Virginia", city="Ashburn", latitude=39.0438, longitude=-77.4874, timezone="America/New_York"),
    "203.0.113.195": GeoIPRecord(ip="203.0.113.195", country_code="US", country_name="United States", region_name="Virginia", city="Ashburn", latitude=39.0438, longitude=-77.4874, timezone="America/New_York"),
}

_MOCK_ASN_DB: Dict[str, ASNRecord] = {
    "8.8.8.8": ASNRecord(asn=15169, as_org="Google LLC", network_cidr="8.8.8.0/24", isp="Google LLC"),
    "1.1.1.1": ASNRecord(asn=13335, as_org="Cloudflare Inc.", network_cidr="1.1.1.0/24", isp="Cloudflare Inc."),
    "185.220.101.5": ASNRecord(asn=44152, as_org="HostingProvider LLC", network_cidr="185.220.100.0/22", isp="HostingProvider LLC"),
    "14.140.120.10": ASNRecord(asn=9829, as_org="National Internet Backbone (BSNL)", network_cidr="14.140.0.0/16", isp="Bharat Sanchar Nigam Ltd"),
    "54.239.28.85": ASNRecord(asn=16509, as_org="Amazon.com Inc. (AWS)", network_cidr="54.239.0.0/17", isp="Amazon Web Services"),
    "209.85.220.41": ASNRecord(asn=15169, as_org="Google LLC", network_cidr="209.85.128.0/17", isp="Google LLC"),
    "167.89.115.15": ASNRecord(asn=11377, as_org="SendGrid Inc. (Twilio)", network_cidr="167.89.0.0/17", isp="Twilio SendGrid"),
    "198.51.100.77": ASNRecord(asn=64496, as_org="Example Transit ISP", network_cidr="198.51.100.0/24", isp="Example Transit ISP"),
    "203.0.113.195": ASNRecord(asn=64497, as_org="Example Hosting Corp", network_cidr="203.0.113.0/24", isp="Example Hosting Corp"),
}


class MockGeoIPProvider(GeoIPProvider):
    """Deterministic offline mock GeoIP provider for testing and local development.

    Returns curated responses for known IPs, and graceful not-found for unknown IPs.
    Never makes network calls. Fully reproducible.
    """

    @property
    def provider_name(self) -> str:
        return "mock"

    def lookup_ip(self, ip: str) -> EnrichedIPRecord:
        """Full enrichment lookup for a single IP."""
        ip_version = 6 if ":" in ip else 4

        # Private/internal IPs produce empty records
        try:
            ip_obj = ipaddress.ip_address(ip)
            if is_internal_private_ip(ip_obj):
                return EnrichedIPRecord(
                    ip=ip,
                    ip_version=ip_version,
                    geo=None,
                    asn=None,
                    infrastructure=InfrastructureContext(
                        notes=["IP is private/internal; no external geolocation available."],
                        limitations=["Private IP addresses have no meaningful geolocation data."],
                    ),
                    provider_source=self.provider_name,
                    lookup_success=True,
                )
        except ValueError:
            return EnrichedIPRecord(
                ip=ip,
                ip_version=ip_version,
                provider_source=self.provider_name,
                lookup_success=False,
                error_message=f"Invalid IP address format: {ip}",
            )

        geo = self.lookup_geo(ip)
        asn = self.lookup_asn(ip)
        infra = self.enrich_with_infrastructure(ip, geo, asn)

        lookup_ok = geo is not None or asn is not None

        return EnrichedIPRecord(
            ip=ip,
            ip_version=ip_version,
            geo=geo,
            asn=asn,
            infrastructure=infra,
            provider_source=self.provider_name,
            lookup_success=lookup_ok,
            error_message=None if lookup_ok else f"IP {ip} not found in mock database.",
        )

    def lookup_geo(self, ip: str) -> Optional[GeoIPRecord]:
        return _MOCK_GEO_DB.get(ip)

    def lookup_asn(self, ip: str) -> Optional[ASNRecord]:
        return _MOCK_ASN_DB.get(ip)
