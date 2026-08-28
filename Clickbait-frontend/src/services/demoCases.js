/**
 * High-fidelity realistic demo forensic cases for CLICKBAIT.
 * Epistemically distinguishes deterministic cryptographic verification,
 * header/network forensics, and contextual AI threat indicators.
 */

export const DEMO_CASES = {
  // =========================================================================
  // CASE 1: VERIFIED (Authentic Institutional Communication)
  // =========================================================================
  verified: {
    case_id: "CB-2026-9104",
    created_at_utc: new Date(Date.now() - 1000 * 60 * 35).toISOString(),
    verification_status: "VERIFIED",
    threat_level: "INFORMATIONAL",
    risk_score: 8,
    confidence_score: 98,
    claimed_issuer: "KIIT University Placement Cell",
    executive_summary:
      "The email originates from an authenticated institutional sending server with valid SPF/DKIM records. The cryptographic Ed25519 signature is registered in the institutional registry, and the document content hash matches the published notice anchor without tampering.",

    cryptographic_verification: {
      institution_name: "Kalinga Institute of Industrial Technology (KIIT)",
      institution_id: "INST-KIIT-EDU-01",
      signature_status: "VALID",
      content_integrity: "MATCH",
      notice_status: "ACTIVE",
      public_key_registered: true,
      public_key_fingerprint: "ed25519:9f8a:4b21:c3e0:7712:aa04:88ff:31b9",
      evidence_hash_sha256:
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      blockchain_tx_id: "0x4a9f81bc92e10a778c13f64d08129ebfc789912001928374ba12",
      verified_at: new Date(Date.now() - 1000 * 60 * 34).toISOString(),
      disclaimer:
        "Cryptographic verification is deterministic proof that the notice was signed by the registered authority and has not been altered since issuance.",
    },

    email_forensics: {
      from: "KIIT Training & Placement <placement@kiit.ac.in>",
      from_address: "placement@kiit.ac.in",
      from_domain: "kiit.ac.in",
      reply_to: "placement@kiit.ac.in",
      reply_to_domain: "kiit.ac.in",
      return_path: "bounce@mailrelay.kiit.ac.in",
      return_path_domain: "kiit.ac.in",
      subject: "Campus Placement Drive 2026: Schedule & Registration",
      date: new Date(Date.now() - 1000 * 60 * 40).toUTCString(),
      message_id: "<20260827-kiit-placement-notice-4891@mailrelay.kiit.ac.in>",
      authentication: {
        spf: {
          status: "pass",
          sender_ip: "14.140.120.10",
          domain: "kiit.ac.in",
          explanation: "Sender IP 14.140.120.10 is authorized by kiit.ac.in SPF record.",
        },
        dkim: {
          status: "pass",
          domain: "kiit.ac.in",
          selector: "s2026k",
          explanation: "Cryptographic DKIM signature matches the public DNS key for kiit.ac.in.",
        },
        dmarc: {
          status: "pass",
          domain: "kiit.ac.in",
          policy: "reject",
          explanation: "Email satisfies DMARC alignment requirements under domain policy (p=reject).",
        },
      },
      received_chain: [
        {
          hop: 1,
          from_host: "internal-portal.kiit.ac.in",
          from_ip: "10.0.4.12",
          by_host: "mailrelay.kiit.ac.in",
          timestamp: "2026-08-27 13:45:00 UTC",
          is_origin_candidate: true,
          role: "Institutional submission MTA",
        },
        {
          hop: 2,
          from_host: "mailrelay.kiit.ac.in (14.140.120.10)",
          from_ip: "14.140.120.10",
          by_host: "mx.google.com",
          timestamp: "2026-08-27 13:45:04 UTC",
          is_origin_candidate: false,
          role: "External egress relay",
        },
      ],
      raw_headers_sample: `Received: from mailrelay.kiit.ac.in (14.140.120.10) by mx.google.com with ESMTPS id ab123; Wed, 27 Aug 2026 13:45:04 +0000
Authentication-Results: mx.google.com; spf=pass (google.com: domain of placement@kiit.ac.in designates 14.140.120.10 as permitted sender); dkim=pass header.i=@kiit.ac.in header.s=s2026k; dmarc=pass (p=REJECT) header.from=kiit.ac.in
From: KIIT Training & Placement <placement@kiit.ac.in>
Reply-To: placement@kiit.ac.in
To: students2026@kiit.ac.in
Subject: Campus Placement Drive 2026: Schedule & Registration
Date: Wed, 27 Aug 2026 19:15:00 +0530
Message-ID: <20260827-kiit-placement-notice-4891@mailrelay.kiit.ac.in>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8`,
    },

    geolocation_intelligence: {
      origin_ip: "14.140.120.10",
      country_name: "India",
      country_code: "IN",
      region_name: "Odisha",
      city: "Bhubaneswar",
      asn: 45820,
      as_org: "National Knowledge Network (NKN) / ERNET",
      infrastructure_type: "ISP / Educational Network",
      is_anomaly: false,
      infrastructure_assessment:
        "Sending infrastructure matches the known institutional IP allocation and expected geographic region (Bhubaneswar, Odisha).",
      disclaimer:
        "IP geolocation indicates the apparent network origin. IP geolocation is contextual evidence and may be affected by VPNs, proxies, cloud mail providers and relay infrastructure.",
    },

    url_intelligence: [
      {
        url: "https://kiit.ac.in/placements/drives-2026",
        domain: "kiit.ac.in",
        scheme: "https",
        is_ip_host: false,
        risk_level: "SAFE",
        indicators: [
          "Matches authenticated institutional root domain",
          "Valid HTTPS certificate",
        ],
      },
    ],

    ai_threat_analysis: {
      social_engineering: {
        level: "LOW",
        note: "Neutral administrative tone standard for placement announcements.",
      },
      credential_harvesting: {
        level: "LOW",
        note: "No credential or password request forms identified.",
      },
      urgency_manipulation: {
        level: "LOW",
        note: "Standard application timeline without coercive deadlines.",
      },
      impersonation_risk: {
        level: "LOW",
        note: "No spoofing indicators; matches verified institutional profile.",
      },
      contextual_summary:
        "AI threat engine identified no indicators of social engineering, credential harvesting, or coercion.",
    },

    anomalies: [
      {
        code: "AUTH_CLEAN",
        title: "Full Authentication Alignment",
        severity: "INFO",
        fact: "SPF, DKIM, and DMARC alignment verified successfully for domain kiit.ac.in.",
        inference: "The email transmission was authorized by the domain administrator.",
        limitations: [
          "Authentication confirms sending authorization but does not guarantee the content was signed without Ed25519 verification.",
        ],
      },
    ],

    timeline: [
      {
        step: "Email Received",
        timestamp: "13:45:00 UTC",
        details: "Ingested from campus mailrelay (14.140.120.10)",
      },
      {
        step: "Header Forensics",
        timestamp: "13:45:01 UTC",
        details: "SPF, DKIM, DMARC parsed and verified",
      },
      {
        step: "GeoIP & ASN Enriched",
        timestamp: "13:45:02 UTC",
        details: "Mapped to AS45820 (NKN Educational Infrastructure)",
      },
      {
        step: "AI Risk Inspection",
        timestamp: "13:45:03 UTC",
        details: "Zero social engineering anomalies flagged",
      },
      {
        step: "Cryptographic Verification",
        timestamp: "13:45:04 UTC",
        details: "Ed25519 signature validated against Institutional Registry",
      },
      {
        step: "Tamper-Evident Evidence Anchored",
        timestamp: "13:45:05 UTC",
        details: "Evidence hash recorded with SHA-256 provenance receipt",
      },
    ],
  },

  // =========================================================================
  // CASE 2: UNVERIFIED / TAMPERED (Notice Modified with Fraudulent Link)
  // =========================================================================
  tampered: {
    case_id: "CB-2026-7832",
    created_at_utc: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    verification_status: "UNVERIFIED",
    threat_level: "MEDIUM",
    risk_score: 58,
    confidence_score: 91,
    claimed_issuer: "Controller of Examinations",
    executive_summary:
      "The message references a legitimate university circular format, but cryptographic content integrity failed. The computed document hash does not match the published signature anchor. A registration payment URL inside the text appears to have been altered.",

    cryptographic_verification: {
      institution_name: "Autonomous Engineering College",
      institution_id: "INST-AEC-EXAM-04",
      signature_status: "INVALID",
      content_integrity: "MODIFIED",
      notice_status: "UNKNOWN",
      public_key_registered: true,
      public_key_fingerprint: "ed25519:33b1:98fa:c144:091a:ff10:72e1:14a9",
      evidence_hash_sha256:
        "7c9b8813f019a842b10901fa940e451103e9447a0981774e6f9821aa9012cd41",
      expected_hash_sha256:
        "1a4b9019918239acde789012344efaa89104001929384756ba89012736184910",
      blockchain_tx_id: "0x918ba01948ba98102391024881023984102948192049",
      verified_at: new Date(Date.now() - 1000 * 60 * 118).toISOString(),
      disclaimer:
        "Cryptographic proof is deterministic. The cryptographic signature does NOT match the payload, indicating the document was modified after initial signing.",
    },

    email_forensics: {
      from: "Exam Controller Office <circulars@aec-exams-portal.org>",
      from_address: "circulars@aec-exams-portal.org",
      from_domain: "aec-exams-portal.org",
      reply_to: "helpdesk-fees@external-payment-gateway.net",
      reply_to_domain: "external-payment-gateway.net",
      return_path: "bounces@aec-exams-portal.org",
      return_path_domain: "aec-exams-portal.org",
      subject: "Supplementary Examination Fee Circular & Registration Link",
      date: new Date(Date.now() - 1000 * 60 * 130).toUTCString(),
      message_id: "<circular-aug2026-48191@aec-exams-portal.org>",
      authentication: {
        spf: {
          status: "pass",
          sender_ip: "103.21.244.0",
          domain: "aec-exams-portal.org",
          explanation: "Sender IP is authorized for the domain 'aec-exams-portal.org' (newly created external portal).",
        },
        dkim: {
          status: "none",
          explanation: "No DKIM signature present on the message.",
        },
        dmarc: {
          status: "none",
          policy: "none",
          explanation: "No DMARC policy published on sending domain.",
        },
      },
      received_chain: [
        {
          hop: 1,
          from_host: "vps-web-node.hostingcloud.net",
          from_ip: "103.21.244.52",
          by_host: "mx.inbound-relay.com",
          timestamp: "2026-08-27 12:10:00 UTC",
          is_origin_candidate: true,
          role: "Origin VPS",
        },
      ],
      raw_headers_sample: `Received: from vps-web-node.hostingcloud.net (103.21.244.52) by mx.inbound-relay.com; Wed, 27 Aug 2026 12:10:00 +0000
From: Exam Controller Office <circulars@aec-exams-portal.org>
Reply-To: helpdesk-fees@external-payment-gateway.net
Subject: Supplementary Examination Fee Circular & Registration Link
Date: Wed, 27 Aug 2026 17:40:00 +0530`,
    },

    geolocation_intelligence: {
      origin_ip: "103.21.244.52",
      country_name: "Singapore",
      country_code: "SG",
      region_name: "Central Region",
      city: "Singapore",
      asn: 13335,
      as_org: "Cloud VPS Infrastructure Ltd",
      infrastructure_type: "Cloud / Hosting",
      is_anomaly: true,
      infrastructure_assessment:
        "Sending infrastructure is hosted on a commercial VPS in Singapore rather than the expected on-premises institutional mail server in India.",
      disclaimer:
        "IP geolocation is contextual evidence and may be affected by VPNs, proxies, cloud mail providers and relay infrastructure.",
    },

    url_intelligence: [
      {
        url: "http://exam-fee-remit-aec.xyz/pay",
        domain: "exam-fee-remit-aec.xyz",
        scheme: "http",
        is_ip_host: false,
        risk_level: "SUSPICIOUS",
        indicators: [
          "Unencrypted HTTP payment endpoint",
          "Domain registered recently on low-cost TLD (.xyz)",
          "Domain differs from official institutional website",
        ],
      },
    ],

    ai_threat_analysis: {
      social_engineering: {
        level: "MEDIUM",
        note: "Uses standard circular boilerplate with altered bank remittance instructions.",
      },
      credential_harvesting: {
        level: "MEDIUM",
        note: "Directs students to an unverified external payment form.",
      },
      urgency_manipulation: {
        level: "MEDIUM",
        note: "Imposes a strict 48-hour deadline to induce hasty payment.",
      },
      impersonation_risk: {
        level: "HIGH",
        note: "Sender domain 'aec-exams-portal.org' mimics institutional office.",
      },
      contextual_summary:
        "AI threat engine detected impersonation patterns and financial redirection tactics combined with altered circular text.",
    },

    anomalies: [
      {
        code: "CRYPTO_INTEGRITY_MISMATCH",
        title: "Content Integrity Mismatch",
        severity: "HIGH",
        fact: "Document SHA-256 hash does not match the registered hash associated with notice reference INST-AEC-EXAM-04.",
        inference: "The notice was modified after being issued by the institution.",
        limitations: [
          "Formatting changes or mail client whitespace normalization can alter body hashes if plain canonicalization was not used.",
        ],
      },
      {
        code: "REPLY_TO_DOMAIN_MISMATCH",
        title: "Reply-To Address Divergence",
        severity: "MEDIUM",
        fact: "Header 'From' domain (aec-exams-portal.org) does not match 'Reply-To' domain (external-payment-gateway.net).",
        inference: "Replies from the student will be routed to an unassociated external destination.",
        limitations: [
          "Legitimate outsourced payment vendors may occasionally use distinct support ticketing domains.",
        ],
      },
    ],

    timeline: [
      {
        step: "Email Ingestion",
        timestamp: "12:10:00 UTC",
        details: "Ingested from 103.21.244.52 (Cloud VPS)",
      },
      {
        step: "Header Analysis",
        timestamp: "12:10:01 UTC",
        details: "DKIM missing; Reply-To discrepancy flagged",
      },
      {
        step: "GeoIP Assessment",
        timestamp: "12:10:02 UTC",
        details: "Observed foreign cloud host (Singapore ASN 13335)",
      },
      {
        step: "Cryptographic Check",
        timestamp: "12:10:03 UTC",
        details: "Hash mismatch: Computed hash != Published notice anchor",
      },
      {
        step: "Evidence Logged",
        timestamp: "12:10:04 UTC",
        details: "Case marked UNVERIFIED / INTEGRITY FAILED",
      },
    ],
  },

  // =========================================================================
  // CASE 3: HIGH RISK (Critical Phishing / Credential & Financial Attack)
  // =========================================================================
  high_risk: {
    case_id: "CB-2026-1049",
    created_at_utc: new Date(Date.now() - 1000 * 60 * 15).toISOString(),
    verification_status: "HIGH_RISK",
    threat_level: "CRITICAL",
    risk_score: 92,
    confidence_score: 96,
    claimed_issuer: "State Bank of India (Claimed / Spoofed)",
    executive_summary:
      "Multiple independent high-severity indicators require immediate caution. The email attempts to impersonate State Bank of India with spoofed From headers. SPF, DKIM, and DMARC checks all failed. Sending infrastructure is an unauthorized bulletproof host with an IP-based login link and executable payload.",

    cryptographic_verification: {
      institution_name: "State Bank of India (Claimed)",
      institution_id: "UNKNOWN_CLAIM",
      signature_status: "INVALID",
      content_integrity: "UNKNOWN",
      notice_status: "UNKNOWN",
      public_key_registered: false,
      evidence_hash_sha256:
        "bf4d262b9a764d08129ebfc789912001928374ba129841029481920491048102",
      disclaimer:
        "No cryptographic proof exists for this communication. It cannot be verified against any trusted institutional registry.",
    },

    email_forensics: {
      from: "SBI Security Alert <noreply@sbi.co.in>",
      from_address: "noreply@sbi.co.in",
      from_domain: "sbi.co.in",
      reply_to: "verify-sbi@sbi-alerts-verify.com",
      reply_to_domain: "sbi-alerts-verify.com",
      return_path: "attacker@evil-phish.com",
      return_path_domain: "evil-phish.com",
      subject: "URGENT: Your SBI Account Will Be Suspended Within 24 Hours",
      date: new Date(Date.now() - 1000 * 60 * 20).toUTCString(),
      message_id: "<fake-msg-id-1234@evil-phish.com>",
      authentication: {
        spf: {
          status: "fail",
          sender_ip: "185.220.101.5",
          domain: "sbi.co.in",
          explanation: "Sender IP 185.220.101.5 is NOT authorized by sbi.co.in SPF record.",
        },
        dkim: {
          status: "fail",
          domain: "sbi.co.in",
          explanation: "DKIM signature invalid or spoofed for header.d=sbi.co.in.",
        },
        dmarc: {
          status: "fail",
          policy: "reject",
          explanation: "DMARC check failed — domain specifies strict rejection policy (p=reject).",
        },
      },
      received_chain: [
        {
          hop: 1,
          from_host: "mail.evil-phish.com (185.220.101.5)",
          from_ip: "185.220.101.5",
          by_host: "mx.google.com",
          timestamp: "2026-08-27 14:15:00 UTC",
          is_origin_candidate: true,
          role: "External spoofed sender",
        },
      ],
      raw_headers_sample: `Return-Path: <attacker@evil-phish.com>
Received: from mail.evil-phish.com (185.220.101.5) by mx.google.com with ESMTP id abc123; Wed, 27 Aug 2026 14:15:00 +0000
Authentication-Results: mx.google.com; spf=fail (sender IP is 185.220.101.5) smtp.mailfrom=sbi.co.in; dkim=fail header.d=sbi.co.in; dmarc=fail (p=REJECT) header.from=sbi.co.in
From: SBI Alert <noreply@sbi.co.in>
Reply-To: verify-sbi@sbi-alerts-verify.com
To: victim@gmail.com
Subject: URGENT: Your SBI Account Will Be Suspended
Date: Wed, 27 Aug 2026 14:15:00 -0700
Message-ID: <fake-msg-id-1234@evil-phish.com>`,
    },

    geolocation_intelligence: {
      origin_ip: "185.220.101.5",
      country_name: "Netherlands",
      country_code: "NL",
      region_name: "North Holland",
      city: "Amsterdam",
      asn: 206238,
      as_org: "HostPalace Web Solutions / Bulletproof Hosting",
      infrastructure_type: "Hosting / VPN / Known Tor Exit Node",
      is_anomaly: true,
      infrastructure_assessment:
        "Observed sending infrastructure (Amsterdam bulletproof hosting) differs completely from the expected banking infrastructure in India (Tata Communications / NSDL).",
      disclaimer:
        "IP geolocation indicates the apparent network origin. IP geolocation is contextual evidence and may be affected by VPNs, proxies, cloud mail providers and relay infrastructure.",
    },

    url_intelligence: [
      {
        url: "http://185.220.101.5/sbi-verify/login",
        domain: "185.220.101.5",
        scheme: "http",
        is_ip_host: true,
        risk_level: "MALICIOUS",
        indicators: [
          "Raw IP address host (no registered domain)",
          "Credential harvesting path (/login)",
          "Unencrypted HTTP communication",
          "Hosted on known malicious subnet",
        ],
      },
      {
        url: "http://sbi-update-security.xyz/verify",
        domain: "sbi-update-security.xyz",
        scheme: "http",
        is_ip_host: false,
        risk_level: "MALICIOUS",
        indicators: [
          "Typosquatting / brand spoofing in domain name",
          "Low-reputation generic TLD (.xyz)",
          "Domain age under 48 hours",
        ],
      },
    ],

    ai_threat_analysis: {
      social_engineering: {
        level: "HIGH",
        note: "Coercive urgency threatening immediate account deactivation within 24 hours.",
      },
      credential_harvesting: {
        level: "HIGH",
        note: "Directs user to input banking credentials on an unauthenticated raw-IP landing page.",
      },
      urgency_manipulation: {
        level: "HIGH",
        note: "High panic trigger: 'Account suspended permanently if not verified immediately'.",
      },
      impersonation_risk: {
        level: "HIGH",
        note: "Direct brand impersonation of State Bank of India without valid domain credentials.",
      },
      contextual_summary:
        "AI threat engine identified severe indicators of brand impersonation, urgent credential harvesting, and suspicious link payloads.",
    },

    anomalies: [
      {
        code: "AUTH_SPF_FAIL",
        title: "SPF Authentication Failure",
        severity: "HIGH",
        fact: "Sending IP 185.220.101.5 is not listed in the SPF policy of sbi.co.in.",
        inference: "The sender does not have permission from State Bank of India to transmit emails for this domain.",
        limitations: [
          "SPF can break during complex mail forwarding, but failure on direct MX connection indicates spoofing.",
        ],
      },
      {
        code: "AUTH_DMARC_FAIL",
        title: "DMARC Policy Rejection",
        severity: "CRITICAL",
        fact: "Both SPF and DKIM failed to align with header From domain sbi.co.in.",
        inference: "The email fails the domain's anti-spoofing policy and was designated for rejection.",
        limitations: [],
      },
      {
        code: "RAW_IP_URL_DETECTED",
        title: "Bare IP Address in URL",
        severity: "HIGH",
        fact: "The email body contains a clickable hyperlink pointing to a raw IP address (185.220.101.5) instead of a domain name.",
        inference: "Raw IP URLs are frequently used in phishing campaigns to bypass domain reputation blocklists.",
        limitations: [
          "Internal local network intranets occasionally use raw IPs, but public consumer mail should never use raw IPs.",
        ],
      },
      {
        code: "REPLY_TO_MISMATCH",
        title: "Dangerous Reply-To Mismatch",
        severity: "HIGH",
        fact: "From domain (sbi.co.in) differs from Reply-To domain (sbi-alerts-verify.com).",
        inference: "Replies from the victim will be redirected to an attacker-controlled mailbox.",
        limitations: [],
      },
    ],

    timeline: [
      {
        step: "Email Ingested",
        timestamp: "14:15:00 UTC",
        details: "Received from rogue IP 185.220.101.5",
      },
      {
        step: "Header Forensics",
        timestamp: "14:15:01 UTC",
        details: "SPF FAIL, DKIM FAIL, DMARC REJECT",
      },
      {
        step: "GeoIP & ASN Enriched",
        timestamp: "14:15:02 UTC",
        details: "Mapped to AS206238 (HostPalace Amsterdam)",
      },
      {
        step: "IOC Extraction",
        timestamp: "14:15:03 UTC",
        details: "Raw IP link and .exe payload detected",
      },
      {
        step: "AI Threat Evaluation",
        timestamp: "14:15:04 UTC",
        details: "Urgency + credential harvesting flagged HIGH RISK",
      },
      {
        step: "Evidence Hash Recorded",
        timestamp: "14:15:05 UTC",
        details: "Case CB-2026-1049 locked for forensic investigation",
      },
    ],
  },

  // =========================================================================
  // CASE 4: REVOKED (Previously Valid Circular Revoked by Authority)
  // =========================================================================
  revoked: {
    case_id: "CB-2026-4421",
    created_at_utc: new Date(Date.now() - 1000 * 60 * 300).toISOString(),
    verification_status: "REVOKED",
    threat_level: "MEDIUM",
    risk_score: 45,
    confidence_score: 99,
    claimed_issuer: "National Scholarship Portal (NSP)",
    executive_summary:
      "The communication was originally signed by an authenticated institutional issuer, but has since been explicitly REVOKED on the blockchain registry by the issuing authority due to an erratum and updated eligibility guidelines.",

    cryptographic_verification: {
      institution_name: "National Scholarship Portal / Ministry of Education",
      institution_id: "INST-NSP-GOV-09",
      signature_status: "VALID",
      content_integrity: "MATCH",
      notice_status: "REVOKED",
      public_key_registered: true,
      public_key_fingerprint: "ed25519:10aa:8831:bc44:901a:de33:1189:00fe",
      evidence_hash_sha256:
        "4c1029481920491048102bf4d262b9a764d08129ebfc789912001928374ba129",
      blockchain_tx_id: "0x33b1901a84f091238491029481029384019283019283019283",
      revocation_reason:
        "Notice superseded by Official Circular 2026/NSP-Rev2 regarding modified annual income threshold.",
      revoked_at: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
      disclaimer:
        "Cryptographic proof indicates this notice was originally authentic, but the issuer has flagged it as INVALID/REVOKED in the immutable registry.",
    },

    email_forensics: {
      from: "NSP Circulars <circulars@scholarships.gov.in>",
      from_address: "circulars@scholarships.gov.in",
      from_domain: "scholarships.gov.in",
      reply_to: "support@scholarships.gov.in",
      reply_to_domain: "scholarships.gov.in",
      return_path: "bounces@scholarships.gov.in",
      return_path_domain: "scholarships.gov.in",
      subject: "Post-Matric Scholarship Scheme 2026-27: Revised Guidelines (SUPERSEDED)",
      date: new Date(Date.now() - 1000 * 60 * 320).toUTCString(),
      message_id: "<2026-nsp-scheme-circular-001@scholarships.gov.in>",
      authentication: {
        spf: {
          status: "pass",
          sender_ip: "164.100.128.5",
          domain: "scholarships.gov.in",
          explanation: "NIC sending server 164.100.128.5 passed SPF validation.",
        },
        dkim: {
          status: "pass",
          domain: "scholarships.gov.in",
          explanation: "DKIM signature matches government domain registry.",
        },
        dmarc: {
          status: "pass",
          policy: "quarantine",
          explanation: "DMARC alignment passed.",
        },
      },
      received_chain: [
        {
          hop: 1,
          from_host: "nic-mail.gov.in",
          from_ip: "164.100.128.5",
          by_host: "mx.inbound.gov.in",
          timestamp: "2026-08-27 09:00:00 UTC",
          is_origin_candidate: true,
          role: "Government MTA",
        },
      ],
      raw_headers_sample: `From: NSP Circulars <circulars@scholarships.gov.in>
Subject: Post-Matric Scholarship Scheme 2026-27: Revised Guidelines
Date: Wed, 27 Aug 2026 14:30:00 +0530`,
    },

    geolocation_intelligence: {
      origin_ip: "164.100.128.5",
      country_name: "India",
      country_code: "IN",
      region_name: "Delhi",
      city: "New Delhi",
      asn: 9498,
      as_org: "National Informatics Centre (NIC)",
      infrastructure_type: "Government Infrastructure",
      is_anomaly: false,
      infrastructure_assessment:
        "Sending infrastructure is verified NIC government network (New Delhi).",
      disclaimer:
        "IP geolocation is contextual evidence and may be affected by VPNs, proxies, cloud mail providers and relay infrastructure.",
    },

    url_intelligence: [
      {
        url: "https://scholarships.gov.in/notices/2026/circular-01",
        domain: "scholarships.gov.in",
        scheme: "https",
        is_ip_host: false,
        risk_level: "SAFE",
        indicators: ["Official government portal"],
      },
    ],

    ai_threat_analysis: {
      social_engineering: {
        level: "LOW",
        note: "Official government circular text.",
      },
      credential_harvesting: {
        level: "LOW",
        note: "No credential fields requested.",
      },
      urgency_manipulation: {
        level: "LOW",
        note: "Standard application timeline.",
      },
      impersonation_risk: {
        level: "LOW",
        note: "Matches authenticated government profile.",
      },
      contextual_summary:
        "AI detected no malicious indicators, but cryptographic registry status confirms this notice has been superseded/revoked.",
    },

    anomalies: [
      {
        code: "REGISTRY_NOTICE_REVOKED",
        title: "Notice Revocation in Issuer Registry",
        severity: "HIGH",
        fact: "Issuer INST-NSP-GOV-09 submitted an on-chain revocation transaction for notice hash 4c10294...",
        inference: "The circular should no longer be relied upon by students for active decisions.",
        limitations: [],
      },
    ],

    timeline: [
      {
        step: "Email Ingested",
        timestamp: "09:00:00 UTC",
        details: "Received from NIC infrastructure (164.100.128.5)",
      },
      {
        step: "Header Forensics",
        timestamp: "09:00:01 UTC",
        details: "SPF and DKIM pass",
      },
      {
        step: "Registry Status Checked",
        timestamp: "09:00:02 UTC",
        details: "Notice marked REVOKED by issuing authority at 11:00 UTC",
      },
      {
        step: "Evidence Logged",
        timestamp: "09:00:03 UTC",
        details: "Case CB-2026-4421 recorded as REVOKED",
      },
    ],
  },
};

/**
 * Initial dataset to seed history if localStorage is empty
 */
export const INITIAL_HISTORY_SEEDS = [
  DEMO_CASES.verified,
  DEMO_CASES.tampered,
  DEMO_CASES.high_risk,
  DEMO_CASES.revoked,
];
