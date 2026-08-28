"""Module configuration and security bounds."""

from pydantic import BaseModel, Field


class ForensicsConfig(BaseModel):
    """Forensics engine configuration with defensive security defaults."""

    # Size limits to prevent DoS/memory exhaustion
    max_email_size_bytes: int = Field(
        default=25 * 1024 * 1024,
        description="Maximum raw email size (default 25 MB)",
    )
    max_mime_parts: int = Field(
        default=100,
        description="Maximum MIME sub-parts to traverse to prevent recursion bombs",
    )
    max_urls_to_extract: int = Field(
        default=500,
        description="Maximum URLs to extract and parse per message",
    )
    max_received_hops: int = Field(
        default=50,
        description="Maximum Received header hops to parse",
    )

    # Behavior controls
    allow_network_lookups: bool = Field(
        default=False,
        description="Strictly forbid network requests during forensic parsing (SSRF protection)",
    )
    default_geoip_provider: str = Field(
        default="mock",
        description="Default GeoIP provider ('mock', 'maxmind', 'ipinfo')",
    )


# Global default configuration instance
DEFAULT_CONFIG = ForensicsConfig()
