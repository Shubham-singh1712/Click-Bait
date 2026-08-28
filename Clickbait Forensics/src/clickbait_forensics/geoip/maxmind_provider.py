"""MaxMind GeoLite2 local MMDB provider for offline GeoIP/ASN lookup."""

import ipaddress
import logging
from pathlib import Path
from typing import Optional

from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord, EnrichedIPRecord, InfrastructureContext
from clickbait_forensics.geoip.base import GeoIPProvider
from clickbait_forensics.parser.received_chain import is_internal_private_ip

logger = logging.getLogger(__name__)


class MaxMindProvider(GeoIPProvider):
    """Local MaxMind GeoLite2 MMDB-based provider.

    Requires 'geoip2' and 'maxminddb' packages (install via: pip install clickbait-forensics[geoip]).
    Requires GeoLite2-City.mmdb and GeoLite2-ASN.mmdb database files.

    ZERO network latency. All lookups are local file reads.
    """

    def __init__(
        self,
        city_db_path: Optional[str] = None,
        asn_db_path: Optional[str] = None,
    ):
        self._city_reader = None
        self._asn_reader = None
        self._available = False

        try:
            import geoip2.database  # type: ignore

            if city_db_path and Path(city_db_path).exists():
                self._city_reader = geoip2.database.Reader(city_db_path)
            if asn_db_path and Path(asn_db_path).exists():
                self._asn_reader = geoip2.database.Reader(asn_db_path)

            self._available = self._city_reader is not None or self._asn_reader is not None
            if not self._available:
                logger.warning(
                    "MaxMindProvider initialized but no MMDB database files found. "
                    "Provide valid paths to GeoLite2-City.mmdb and/or GeoLite2-ASN.mmdb."
                )
        except ImportError:
            logger.warning(
                "MaxMindProvider requires 'geoip2' package. "
                "Install via: pip install clickbait-forensics[geoip]"
            )

    @property
    def provider_name(self) -> str:
        return "maxmind"

    @property
    def is_available(self) -> bool:
        return self._available

    def lookup_ip(self, ip: str) -> EnrichedIPRecord:
        """Full enrichment lookup for a single IP."""
        ip_version = 6 if ":" in ip else 4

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
                ip=ip, ip_version=ip_version,
                provider_source=self.provider_name,
                lookup_success=False,
                error_message=f"Invalid IP address format: {ip}",
            )

        if not self._available:
            return EnrichedIPRecord(
                ip=ip, ip_version=ip_version,
                provider_source=self.provider_name,
                lookup_success=False,
                error_message="MaxMind MMDB databases not loaded.",
            )

        geo = self.lookup_geo(ip)
        asn = self.lookup_asn(ip)
        infra = self.enrich_with_infrastructure(ip, geo, asn)

        return EnrichedIPRecord(
            ip=ip, ip_version=ip_version,
            geo=geo, asn=asn, infrastructure=infra,
            provider_source=self.provider_name,
            lookup_success=geo is not None or asn is not None,
        )

    def lookup_geo(self, ip: str) -> Optional[GeoIPRecord]:
        if not self._city_reader:
            return None
        try:
            resp = self._city_reader.city(ip)
            return GeoIPRecord(
                ip=ip,
                country_code=resp.country.iso_code,
                country_name=resp.country.name,
                region_name=resp.subdivisions.most_specific.name if resp.subdivisions else None,
                city=resp.city.name,
                latitude=resp.location.latitude,
                longitude=resp.location.longitude,
                postal_code=resp.postal.code if resp.postal else None,
                timezone=resp.location.time_zone,
            )
        except Exception as e:
            logger.debug(f"MaxMind city lookup failed for {ip}: {e}")
            return None

    def lookup_asn(self, ip: str) -> Optional[ASNRecord]:
        if not self._asn_reader:
            return None
        try:
            resp = self._asn_reader.asn(ip)
            return ASNRecord(
                asn=resp.autonomous_system_number,
                as_org=resp.autonomous_system_organization,
                network_cidr=str(resp.network) if resp.network else None,
            )
        except Exception as e:
            logger.debug(f"MaxMind ASN lookup failed for {ip}: {e}")
            return None

    def close(self):
        """Releases MMDB file handles."""
        if self._city_reader:
            self._city_reader.close()
        if self._asn_reader:
            self._asn_reader.close()

    def __del__(self):
        self.close()
