"""Data models for IP Geolocation, ASN, and Network Infrastructure intelligence."""

from typing import Optional, List
from pydantic import BaseModel, Field


class GeoIPRecord(BaseModel):
    ip: str
    country_code: Optional[str] = None  # e.g. "IN", "US", "RU"
    country_name: Optional[str] = None
    region_name: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    postal_code: Optional[str] = None
    timezone: Optional[str] = None


class ASNRecord(BaseModel):
    asn: Optional[int] = None  # e.g. 15169
    as_org: Optional[str] = None  # e.g. "Google LLC"
    network_cidr: Optional[str] = None  # e.g. "172.217.0.0/16"
    isp: Optional[str] = None


class InfrastructureContext(BaseModel):
    is_cloud_provider: bool = False
    cloud_provider_name: Optional[str] = None  # AWS, GCP, Azure, DigitalOcean, Hetzner, etc.
    is_known_mail_relay: bool = False
    mail_relay_brand: Optional[str] = None  # SendGrid, Mailgun, Google Workspace, Microsoft 365
    is_vpn_or_proxy: bool = False
    is_tor_node: bool = False
    is_datacenter: bool = False
    notes: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(
        default_factory=lambda: [
            "IP geolocation identifies routing infrastructure, not sender physical presence.",
            "Cloud providers and mail relays mask the end-user origin.",
        ]
    )


class EnrichedIPRecord(BaseModel):
    ip: str
    ip_version: int = 4
    geo: Optional[GeoIPRecord] = None
    asn: Optional[ASNRecord] = None
    infrastructure: InfrastructureContext = Field(default_factory=InfrastructureContext)
    provider_source: str = "mock"
    lookup_success: bool = True
    error_message: Optional[str] = None
