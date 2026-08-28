"""Cloud provider, known mail relay, and VPN/proxy/datacenter infrastructure detection."""

import ipaddress
from typing import Optional, List

from clickbait_forensics.models.geoip import GeoIPRecord, ASNRecord, InfrastructureContext


# Known cloud provider ASNs and organization name fragments
CLOUD_PROVIDER_ASNS = {
    # Amazon / AWS
    16509: "Amazon Web Services (AWS)",
    14618: "Amazon Web Services (AWS)",
    # Google Cloud
    15169: "Google Cloud (GCP)",
    396982: "Google Cloud (GCP)",
    # Microsoft Azure
    8075: "Microsoft Azure",
    8068: "Microsoft Azure",
    # DigitalOcean
    14061: "DigitalOcean",
    # Hetzner
    24940: "Hetzner Online",
    # OVH / OVHcloud
    16276: "OVHcloud",
    # Linode / Akamai Cloud
    63949: "Akamai/Linode",
    # Vultr
    20473: "Vultr Holdings",
    # Cloudflare
    13335: "Cloudflare",
    # Oracle Cloud
    31898: "Oracle Cloud",
    # Alibaba Cloud
    45102: "Alibaba Cloud",
}

CLOUD_ORG_KEYWORDS = [
    "amazon", "aws", "google cloud", "gcp", "microsoft", "azure",
    "digitalocean", "hetzner", "ovh", "linode", "akamai", "vultr",
    "cloudflare", "oracle cloud", "alibaba cloud", "tencent cloud",
    "rackspace", "scaleway", "upcloud", "contabo",
]

# Known institutional/transactional email relay services
MAIL_RELAY_ASNS = {
    # SendGrid (Twilio)
    11377: "SendGrid (Twilio)",
    # Mailgun (Sinch)
    36291: "Mailgun (Sinch)",
    # Postmark (ActiveCampaign)
    27357: "Postmark",
    # SparkPost / MessageBird
    14907: "SparkPost",
}

MAIL_RELAY_ORG_KEYWORDS = [
    "sendgrid", "mailgun", "postmark", "sparkpost", "messagebird",
    "mailchimp", "sendinblue", "brevo", "mailjet", "elastic email",
    "google workspace", "google apps", "microsoft 365", "office 365",
    "outlook.com", "zoho", "protonmail", "fastmail",
    "mimecast", "barracuda", "proofpoint",
]

# Known VPN / Proxy / Anonymizer ASN keywords
VPN_PROXY_ORG_KEYWORDS = [
    "mullvad", "nordvpn", "expressvpn", "surfshark", "protonvpn",
    "pia", "private internet access", "cyberghost", "ipvanish",
    "torguard", "hide.me", "windscribe",
]

# Known Tor exit relay ASNs (partial, non-exhaustive)
TOR_ORG_KEYWORDS = [
    "tor exit", "tor relay", "torservers",
]


class CloudAndRelayDetector:
    """Classifies IP infrastructure context from GeoIP + ASN data.

    This is a DETERMINISTIC heuristic layer. It does NOT claim certainty.
    Every classification includes documented limitations.
    """

    @classmethod
    def classify(
        cls,
        ip: str,
        geo: Optional[GeoIPRecord],
        asn: Optional[ASNRecord],
    ) -> InfrastructureContext:
        """Produces an InfrastructureContext for the given IP based on ASN/Org data."""
        is_cloud = False
        cloud_name: Optional[str] = None
        is_relay = False
        relay_brand: Optional[str] = None
        is_vpn = False
        is_tor = False
        is_datacenter = False
        notes: List[str] = []
        limitations: List[str] = [
            "IP geolocation identifies routing infrastructure, not sender physical presence.",
        ]

        org_lower = ""
        asn_number = None
        if asn:
            org_lower = (asn.as_org or "").lower()
            asn_number = asn.asn

        # 1. Cloud Provider Detection
        if asn_number and asn_number in CLOUD_PROVIDER_ASNS:
            is_cloud = True
            is_datacenter = True
            cloud_name = CLOUD_PROVIDER_ASNS[asn_number]
            notes.append(f"IP belongs to known cloud provider AS{asn_number} ({cloud_name}).")
        elif org_lower:
            for keyword in CLOUD_ORG_KEYWORDS:
                if keyword in org_lower:
                    is_cloud = True
                    is_datacenter = True
                    cloud_name = keyword.title()
                    notes.append(f"Organization name matches known cloud provider keyword: '{keyword}'.")
                    break

        # 2. Known Mail Relay Detection
        if asn_number and asn_number in MAIL_RELAY_ASNS:
            is_relay = True
            relay_brand = MAIL_RELAY_ASNS[asn_number]
            notes.append(f"IP belongs to known transactional email relay AS{asn_number} ({relay_brand}).")
            limitations.append(
                "Legitimate organizations commonly route email through third-party relay services."
            )
        elif org_lower:
            for keyword in MAIL_RELAY_ORG_KEYWORDS:
                if keyword in org_lower:
                    is_relay = True
                    relay_brand = keyword.title()
                    notes.append(f"Organization name matches known mail relay keyword: '{keyword}'.")
                    limitations.append(
                        "Legitimate organizations commonly route email through third-party relay services."
                    )
                    break

        # 3. VPN / Proxy Detection
        if org_lower:
            for keyword in VPN_PROXY_ORG_KEYWORDS:
                if keyword in org_lower:
                    is_vpn = True
                    notes.append(f"Organization name matches known VPN/proxy provider: '{keyword}'.")
                    limitations.append(
                        "VPN/proxy usage does not inherently indicate malicious intent."
                    )
                    break

        # 4. Tor Detection
        if org_lower:
            for keyword in TOR_ORG_KEYWORDS:
                if keyword in org_lower:
                    is_tor = True
                    notes.append(f"Organization name matches known Tor infrastructure: '{keyword}'.")
                    limitations.append(
                        "Tor exit nodes are used by both privacy-conscious users and threat actors."
                    )
                    break

        # 5. Datacenter heuristic (non-cloud but hosting)
        if not is_cloud and org_lower:
            hosting_keywords = ["hosting", "datacenter", "data center", "server", "colo", "vps"]
            for keyword in hosting_keywords:
                if keyword in org_lower:
                    is_datacenter = True
                    notes.append(f"Organization name suggests datacenter/hosting infrastructure: '{keyword}'.")
                    break

        if is_cloud:
            limitations.append(
                "Cloud providers and mail relays mask the end-user origin."
            )

        return InfrastructureContext(
            is_cloud_provider=is_cloud,
            cloud_provider_name=cloud_name,
            is_known_mail_relay=is_relay,
            mail_relay_brand=relay_brand,
            is_vpn_or_proxy=is_vpn,
            is_tor_node=is_tor,
            is_datacenter=is_datacenter,
            notes=notes,
            limitations=limitations,
        )
