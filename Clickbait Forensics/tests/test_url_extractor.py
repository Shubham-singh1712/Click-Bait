"""Unit tests for SafeURLExtractor."""

from clickbait_forensics.parser.url_extractor import SafeURLExtractor


def test_url_extraction_plain_and_schemes():
    extractor = SafeURLExtractor()
    sample_text = """
    Please visit https://portal.sbi.co.in/login for verification.
    Also check our mirror at http://192.168.50.12/update/now.
    Alternative: https://secure-account-verification.xyz/auth?id=99281
    """
    urls = extractor.extract_urls(sample_text)
    assert len(urls) == 3

    # Check first URL
    assert urls[0].raw_url == "https://portal.sbi.co.in/login"
    assert urls[0].registered_domain == "sbi.co.in"
    assert urls[0].is_ip_host is False

    # Check IP host URL
    assert urls[1].is_ip_host is True
    assert any("raw IP address" in note for note in urls[1].risk_notes)

    # Check high-risk TLD
    assert urls[2].tld == "xyz"
    assert any("high-risk" in note for note in urls[2].risk_notes)


def test_url_with_credentials_and_obfuscation():
    extractor = SafeURLExtractor()
    sample_text = "Click here: https://admin:password123@suspicious-bank.top/dashboard"
    urls = extractor.extract_urls(sample_text)

    assert len(urls) == 1
    assert urls[0].has_credentials is True
    assert any("credentials" in note for note in urls[0].risk_notes)


def test_extract_domains_aggregation():
    extractor = SafeURLExtractor()
    urls = extractor.extract_urls("https://sub.bank.com/a https://other.org/b")
    domains = extractor.extract_domains(urls, additional_texts=["Contact us at alert@security-desk.net"])

    assert "bank.com" in domains
    assert "other.org" in domains
    assert "security-desk.net" in domains
