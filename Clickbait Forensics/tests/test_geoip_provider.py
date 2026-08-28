"""Unit tests for GeoIP providers and infrastructure detection."""

from clickbait_forensics.geoip import MockGeoIPProvider, MaxMindProvider, CloudAndRelayDetector
from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord


class TestMockGeoIPProvider:

    def setup_method(self):
        self.provider = MockGeoIPProvider()

    def test_provider_name(self):
        assert self.provider.provider_name == "mock"

    def test_known_ip_full_enrichment(self):
        record = self.provider.lookup_ip("185.220.101.5")
        assert record.lookup_success is True
        assert record.geo is not None
        assert record.geo.country_code == "RU"
        assert record.geo.city == "Moscow"
        assert record.asn is not None
        assert record.asn.asn == 44152
        assert record.provider_source == "mock"

    def test_aws_ip_detected_as_cloud(self):
        record = self.provider.lookup_ip("54.239.28.85")
        assert record.lookup_success is True
        assert record.infrastructure.is_cloud_provider is True
        assert record.infrastructure.cloud_provider_name is not None
        assert "aws" in record.infrastructure.cloud_provider_name.lower() or "amazon" in record.infrastructure.cloud_provider_name.lower()
        assert record.infrastructure.is_datacenter is True

    def test_sendgrid_ip_detected_as_mail_relay(self):
        record = self.provider.lookup_ip("167.89.115.15")
        assert record.lookup_success is True
        assert record.infrastructure.is_known_mail_relay is True
        assert record.infrastructure.mail_relay_brand is not None
        assert "sendgrid" in record.infrastructure.mail_relay_brand.lower()

    def test_google_workspace_relay_ip(self):
        record = self.provider.lookup_ip("209.85.220.41")
        assert record.lookup_success is True
        assert record.geo.country_code == "US"
        assert record.asn.asn == 15169

    def test_unknown_ip_graceful_not_found(self):
        record = self.provider.lookup_ip("203.0.113.99")
        assert record.lookup_success is False
        assert record.geo is None
        assert record.asn is None
        assert record.error_message is not None

    def test_private_ip_returns_no_geo(self):
        record = self.provider.lookup_ip("192.168.1.1")
        assert record.lookup_success is True
        assert record.geo is None
        assert record.asn is None
        assert len(record.infrastructure.notes) > 0

    def test_loopback_ip_returns_no_geo(self):
        record = self.provider.lookup_ip("127.0.0.1")
        assert record.lookup_success is True
        assert record.geo is None

    def test_invalid_ip_format(self):
        record = self.provider.lookup_ip("not-an-ip")
        assert record.lookup_success is False
        assert "Invalid" in (record.error_message or "")


class TestCloudAndRelayDetector:

    def test_aws_asn_detection(self):
        asn = ASNRecord(asn=16509, as_org="Amazon.com Inc.")
        ctx = CloudAndRelayDetector.classify("54.239.28.85", None, asn)
        assert ctx.is_cloud_provider is True
        assert ctx.is_datacenter is True
        assert "AWS" in (ctx.cloud_provider_name or "")

    def test_sendgrid_asn_detection(self):
        asn = ASNRecord(asn=11377, as_org="SendGrid Inc.")
        ctx = CloudAndRelayDetector.classify("167.89.115.15", None, asn)
        assert ctx.is_known_mail_relay is True
        assert "SendGrid" in (ctx.mail_relay_brand or "")
        assert any("relay" in lim.lower() for lim in ctx.limitations)

    def test_vpn_org_keyword_detection(self):
        asn = ASNRecord(asn=99999, as_org="Mullvad VPN AB")
        ctx = CloudAndRelayDetector.classify("1.2.3.4", None, asn)
        assert ctx.is_vpn_or_proxy is True
        assert any("vpn" in note.lower() for note in ctx.notes)

    def test_no_asn_data_benign(self):
        ctx = CloudAndRelayDetector.classify("1.2.3.4", None, None)
        assert ctx.is_cloud_provider is False
        assert ctx.is_known_mail_relay is False
        assert ctx.is_vpn_or_proxy is False
        assert ctx.is_tor_node is False

    def test_limitations_always_present(self):
        """Every classification MUST include at least one limitation."""
        asn = ASNRecord(asn=16509, as_org="Amazon.com Inc.")
        ctx = CloudAndRelayDetector.classify("54.239.28.85", None, asn)
        assert len(ctx.limitations) >= 1

    def test_hosting_provider_datacenter_detection(self):
        asn = ASNRecord(asn=99999, as_org="SuperFast Hosting Solutions Inc.")
        ctx = CloudAndRelayDetector.classify("1.2.3.4", None, asn)
        assert ctx.is_datacenter is True


class TestMaxMindProviderWithoutDB:
    """Tests MaxMind provider behavior when MMDB databases are not available."""

    def test_maxmind_without_databases_returns_failure(self):
        provider = MaxMindProvider(city_db_path=None, asn_db_path=None)
        assert provider.provider_name == "maxmind"
        assert provider.is_available is False

        record = provider.lookup_ip("8.8.8.8")
        assert record.lookup_success is False
        assert "not loaded" in (record.error_message or "").lower()

    def test_maxmind_private_ip_still_works_without_db(self):
        provider = MaxMindProvider(city_db_path=None, asn_db_path=None)
        record = provider.lookup_ip("10.0.0.1")
        assert record.lookup_success is True
        assert record.geo is None
