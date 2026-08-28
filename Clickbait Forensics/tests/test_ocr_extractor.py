"""Unit tests for the OCR Evidence Extraction Module."""

from clickbait_forensics.ocr.evidence_extractor import OCREvidenceExtractor



SAMPLE_KIIT_OCR = """\
KALINGA INSTITUTE OF INDUSTRIAL TECHNOLOGY (KIIT)
OFFICE OF TRAINING & PLACEMENT CELL

NOTICE: Campus Placement Drive 2026 Batch
Date: 27 August 2026

Dear Students,
The registration for upcoming campus recruitment drives is now active.
Please complete your profile verification on the official placement portal:
https://kiit.ac.in/placements/drives-2026.

For queries, contact:
Email: placement@kiit.ac.in
Phone: +91 674 2725113

Issued by: Dr. S. Patnaik, Director (T&P)
"""

SAMPLE_PHISHING_OCR = """\
URGENT INTERNSHIP RECRUITMENT DRIVE - STIPEND RS 45,000/MONTH
Congratulations! Click below to verify your identity immediately:
http://185.220.101.5/sbi-verify/login.
http://internship-stipend-portal.xyz/apply?ref=student123
Contact: helpdesk-stipend@external-recruitment.net
"""


def test_1_valid_ocr_text_extraction():
    res = OCREvidenceExtractor.extract(SAMPLE_KIIT_OCR, confidence=95.5, metadata={"filename": "notice.png"})
    assert res["source"] == "screenshot"
    assert res["confidence"] == 95.5
    assert len(res["urls"]) == 1
    assert res["urls"][0]["normalized_url"] == "https://kiit.ac.in/placements/drives-2026"
    assert len(res["emails"]) == 1
    assert res["emails"][0]["normalized_email"] == "placement@kiit.ac.in"


def test_2_jpg_metadata_preservation():
    res = OCREvidenceExtractor.extract("Some document notice text", confidence=88.0, metadata={"filename": "circular.jpg", "file_size_bytes": 2048})
    assert res["metadata"]["filename"] == "circular.jpg"
    assert res["metadata"]["file_size_bytes"] == 2048


def test_3_empty_upload_handling():
    res = OCREvidenceExtractor.extract("", confidence=None)
    assert res["raw_text"] == ""
    assert res["urls"] == []
    assert res["emails"] == []
    assert len(res["extraction_warnings"]) > 0


def test_4_none_or_whitespace_handling():
    res = OCREvidenceExtractor.extract("   \n\t  ")
    assert res["urls"] == []
    assert res["emails"] == []


def test_5_url_extraction_standard():
    text = "Visit https://kiit.ac.in and http://example.edu/notice for details."
    urls = OCREvidenceExtractor.extract_urls(text)
    assert len(urls) == 2
    assert urls[0]["normalized_url"] == "https://kiit.ac.in"
    assert urls[1]["normalized_url"] == "http://example.edu/notice"


def test_6_url_punctuation_and_parentheses_cleanup():
    text = "Check (https://example.com/apply). Also visit https://test.org/login, and https://link.com/path; now!"
    urls = OCREvidenceExtractor.extract_urls(text)
    extracted_urls = [u["normalized_url"] for u in urls]
    assert "https://example.com/apply" in extracted_urls
    assert "https://test.org/login" in extracted_urls
    assert "https://link.com/path" in extracted_urls


def test_7_multiple_urls_and_ip_host_detection():
    urls = OCREvidenceExtractor.extract_urls(SAMPLE_PHISHING_OCR)
    assert len(urls) == 2
    ip_url = next((u for u in urls if u["is_ip_host"]), None)
    assert ip_url is not None
    assert ip_url["domain"] == "185.220.101.5"


def test_8_email_extraction_and_normalization():
    text = "Contact Us at Placement@KIIT.ac.in or SUPPORT@University.EDU"
    emails = OCREvidenceExtractor.extract_emails(text)
    assert len(emails) == 2
    norm_emails = [e["normalized_email"] for e in emails]
    assert "placement@kiit.ac.in" in norm_emails
    assert "support@university.edu" in norm_emails


def test_9_domain_derivation_from_urls_and_emails():
    urls = [{"domain": "kiit.ac.in", "is_ip_host": False}]
    emails = [{"domain": "kiit.ac.in"}, {"domain": "external-domain.com"}]
    domains = OCREvidenceExtractor.extract_domains(urls, emails)
    assert "kiit.ac.in" in domains
    assert "external-domain.com" in domains
    assert len(domains) == 2


def test_10_screenshot_with_no_urls():
    text = "This is a simple plain text announcement without any hyperlinks. Contact office."
    res = OCREvidenceExtractor.extract(text)
    assert res["urls"] == []


def test_11_screenshot_with_no_emails():
    text = "Only visit https://portal.edu for registration. No email given."
    res = OCREvidenceExtractor.extract(text)
    assert res["emails"] == []
    assert len(res["urls"]) == 1


def test_12_low_confidence_ocr_warning():
    res = OCREvidenceExtractor.extract("Some blurry notice text", confidence=58.0)
    assert any("low OCR confidence" in w for w in res["extraction_warnings"])


def test_13_preservation_of_raw_ocr_text_without_altering_typos():
    raw_typo_text = "V1sit http://examp1e-login.xyz/pay for immed1ate ver1ficat1on"
    res = OCREvidenceExtractor.extract(raw_typo_text)
    # The extractor must NOT silently correct examp1e into example
    assert res["raw_text"] == raw_typo_text
    assert res["urls"][0]["normalized_url"] == "http://examp1e-login.xyz/pay"


def test_14_phone_and_date_extraction():
    text = "Dated: 27 August 2026. For inquiries call +91 674 2725113 or 0674-2725114."
    dates = OCREvidenceExtractor.extract_dates(text)
    phones = OCREvidenceExtractor.extract_phone_numbers(text)
    assert len(dates) >= 1
    assert "27 August 2026" in dates
    assert len(phones) >= 1
