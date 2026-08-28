"""Forensic report generator — produces human-readable and JSON forensic reports."""

import json
from typing import Optional

from clickbait_forensics.models.forensic_case import ForensicCase


class ReportGenerator:
    """Generates explainable forensic reports from ForensicCase records."""

    @staticmethod
    def to_json(case: ForensicCase, indent: int = 2) -> str:
        """Serializes a ForensicCase to a structured JSON string."""
        return case.model_dump_json(indent=indent)

    @staticmethod
    def to_text_report(case: ForensicCase) -> str:
        """Generates a human-readable forensic investigation report."""
        lines = []
        lines.append("=" * 80)
        lines.append("CLICKBAIT FORENSIC INTELLIGENCE REPORT")
        lines.append("=" * 80)
        lines.append("")

        # Case metadata
        lines.append(f"Case ID:        {case.case_id}")
        lines.append(f"Generated:      {case.created_at_utc}")
        lines.append(f"Evidence Hash:  {case.evidence_record.evidence_hash}")
        lines.append(f"Module Version: {case.forensic_version}")
        lines.append("")

        # Threat assessment
        lines.append("-" * 80)
        lines.append("THREAT ASSESSMENT")
        lines.append("-" * 80)
        lines.append(f"Threat Level:   {case.deterministic_threat_level.value}")
        lines.append("")
        lines.append(case.executive_summary)
        lines.append("")

        # Email metadata
        e = case.email_forensics
        lines.append("-" * 80)
        lines.append("EMAIL METADATA")
        lines.append("-" * 80)
        lines.append(f"From:           {e.from_header}")
        lines.append(f"From Address:   {e.from_address}")
        lines.append(f"Reply-To:       {e.reply_to or 'N/A'}")
        lines.append(f"Return-Path:    {e.return_path or 'N/A'}")
        lines.append(f"To:             {', '.join(e.to_headers) if e.to_headers else 'N/A'}")
        lines.append(f"Subject:        {e.subject}")
        lines.append(f"Date:           {e.date_raw or 'N/A'}")
        lines.append(f"Message-ID:     {e.message_id or 'N/A'}")
        lines.append("")

        # Authentication
        lines.append("-" * 80)
        lines.append("EMAIL AUTHENTICATION")
        lines.append("-" * 80)
        if e.authentication.spf:
            for spf in e.authentication.spf:
                lines.append(f"SPF:    {spf.status.value.upper():12s}  IP: {spf.sender_ip or 'N/A':20s}  Domain: {spf.domain or 'N/A'}")
        else:
            lines.append("SPF:    NOT EVALUATED")
        if e.authentication.dkim:
            for dkim in e.authentication.dkim:
                lines.append(f"DKIM:   {dkim.status.value.upper():12s}  Domain: {dkim.domain or 'N/A'}")
        else:
            lines.append("DKIM:   NOT EVALUATED")
        if e.authentication.dmarc:
            lines.append(f"DMARC:  {e.authentication.dmarc.status.value.upper():12s}  Policy: {e.authentication.dmarc.policy or 'N/A'}  Action: {e.authentication.dmarc.action or 'N/A'}")
        else:
            lines.append("DMARC:  NOT EVALUATED")
        lines.append("")

        # Origin IP Analysis
        lines.append("-" * 80)
        lines.append("ORIGIN IP ANALYSIS")
        lines.append("-" * 80)
        lines.append(f"Primary Origin IP:  {e.origin_ip or 'UNDETERMINED'}")
        lines.append(f"Confidence:         {e.origin_ip_confidence.value}")
        lines.append(f"Total Candidates:   {len(e.ip_candidates)}")
        for c in e.ip_candidates:
            lines.append(f"  [{c.confidence.value:8s}] {c.ip:20s}  Role: {c.role}")
            for reason in c.reasons:
                lines.append(f"           Reason: {reason}")
            for lim in c.limitations:
                lines.append(f"           Limitation: {lim}")
        lines.append("")

        # GeoIP Intelligence
        if case.enriched_ips:
            lines.append("-" * 80)
            lines.append("GEOLOCATION INTELLIGENCE")
            lines.append("-" * 80)
            for ip_str, enriched in case.enriched_ips.items():
                if enriched.geo:
                    lines.append(f"IP: {ip_str}")
                    lines.append(f"  Country:  {enriched.geo.country_name} ({enriched.geo.country_code})")
                    lines.append(f"  Region:   {enriched.geo.region_name or 'N/A'}")
                    lines.append(f"  City:     {enriched.geo.city or 'N/A'}")
                if enriched.asn:
                    lines.append(f"  ASN:      AS{enriched.asn.asn} ({enriched.asn.as_org})")
                    lines.append(f"  Network:  {enriched.asn.network_cidr or 'N/A'}")
                infra = enriched.infrastructure
                if infra.is_cloud_provider:
                    lines.append(f"  Cloud:    {infra.cloud_provider_name}")
                if infra.is_known_mail_relay:
                    lines.append(f"  Relay:    {infra.mail_relay_brand}")
                if infra.is_vpn_or_proxy:
                    lines.append(f"  VPN/Proxy: DETECTED")
                if infra.is_tor_node:
                    lines.append(f"  Tor:      DETECTED")
                lines.append("")

        # Anomaly Indicators
        ar = case.anomaly_report
        lines.append("-" * 80)
        lines.append(f"ANOMALY INDICATORS ({ar.total_anomalies} total, max severity: {ar.max_severity.value})")
        lines.append("-" * 80)
        if ar.indicators:
            for i, ind in enumerate(ar.indicators, 1):
                lines.append(f"{i}. [{ind.severity.value}] {ind.title} (Code: {ind.code})")
                lines.append(f"   FACT:      {ind.fact}")
                lines.append(f"   INFERENCE: {ind.inference}")
                for lim in ind.limitations:
                    lines.append(f"   LIMITATION: {lim}")
                lines.append("")
        else:
            lines.append("No anomalies detected.")
            lines.append("")

        # URLs
        if e.urls:
            lines.append("-" * 80)
            lines.append(f"EXTRACTED URLs ({len(e.urls)})")
            lines.append("-" * 80)
            for url in e.urls[:20]:
                flags = []
                if url.is_ip_host:
                    flags.append("IP-HOST")
                if url.has_credentials:
                    flags.append("CREDENTIALS")
                flag_str = f" [{', '.join(flags)}]" if flags else ""
                lines.append(f"  {url.raw_url}{flag_str}")
            lines.append("")

        # Attachments
        if e.attachments:
            lines.append("-" * 80)
            lines.append(f"ATTACHMENTS ({len(e.attachments)})")
            lines.append("-" * 80)
            for att in e.attachments:
                flags = []
                if att.is_executable:
                    flags.append("EXECUTABLE")
                if att.is_suspicious_extension:
                    flags.append("SUSPICIOUS")
                flag_str = f" [{', '.join(flags)}]" if flags else ""
                lines.append(f"  {att.filename} ({att.content_type}, {att.size_bytes}B){flag_str}")
                lines.append(f"    SHA-256: {att.sha256_hash}")
            lines.append("")

        # Evidence timeline
        if case.evidence_timeline:
            lines.append("-" * 80)
            lines.append("EVIDENCE TIMELINE")
            lines.append("-" * 80)
            for evt in case.evidence_timeline:
                ts = evt.timestamp_iso or "N/A"
                lines.append(f"  [{ts}] {evt.event_type}: {evt.description}")
            lines.append("")

        # Footer
        lines.append("=" * 80)
        lines.append("DISCLAIMER: This report is generated by automated deterministic analysis.")
        lines.append("No single indicator alone proves an email is malicious.")
        lines.append("AI risk assessment, if attached, is provided by a separate analysis engine.")
        lines.append("=" * 80)

        return "\n".join(lines)
