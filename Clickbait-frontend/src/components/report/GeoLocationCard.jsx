import {
  Globe2,
  Server,
  AlertTriangle,
  Building,
  MapPin,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

export function GeoLocationCard({ geoData }) {
  if (!geoData) return null;

  const {
    origin_ip = "0.0.0.0",
    country_name = "Unknown Country",
    country_code = "",
    region_name = "",
    city = "",
    asn = 0,
    as_org = "Unknown Provider",
    infrastructure_type = "Unknown",
    is_anomaly = false,
    infrastructure_assessment = "",
    disclaimer = "IP geolocation is contextual evidence and may be affected by VPNs, proxies, cloud mail providers and relay infrastructure.",
  } = geoData;

  const locationString = [city, region_name, country_name]
    .filter(Boolean)
    .join(", ");

  return (
    <div className="report-card geo-intelligence-card">
      <div className="card-top-header">
        <div className="card-title-group">
          <Globe2 size={20} className="text-orange" />
          <h3>GeoLocation & Infrastructure Intelligence</h3>
        </div>
        <span className="card-hint">Autonomous System & Route Telemetry</span>
      </div>

      <p className="section-description">
        Analyzes the physical network origin, Autonomous System (ASN), and sending server infrastructure classification.
      </p>

      {/* GEO GRID */}
      <div className="geo-data-grid">
        <div className="geo-metric-box">
          <div className="geo-label">
            <Server size={15} />
            <span>Apparent Origin IP</span>
          </div>
          <strong className="geo-value mono-text">{origin_ip}</strong>
          <span className="geo-sub">Identified from earliest untrusted hop</span>
        </div>

        <div className="geo-metric-box">
          <div className="geo-label">
            <MapPin size={15} />
            <span>Apparent Location</span>
          </div>
          <strong className="geo-value">{locationString || "Unknown"}</strong>
          {country_code && <span className="geo-sub">Country Code: {country_code}</span>}
        </div>

        <div className="geo-metric-box">
          <div className="geo-label">
            <Building size={15} />
            <span>Autonomous System (ASN)</span>
          </div>
          <strong className="geo-value">{asn ? `AS${asn}` : "Unallocated"}</strong>
          <span className="geo-sub">{as_org}</span>
        </div>

        <div className="geo-metric-box">
          <div className="geo-label">
            <Server size={15} />
            <span>Infrastructure Type</span>
          </div>
          <strong className={`geo-value ${is_anomaly ? "text-yellow" : ""}`}>
            {infrastructure_type}
          </strong>
          <span className="geo-sub">
            {is_anomaly ? "Differs from standard campus relay" : "Standard institutional allocation"}
          </span>
        </div>
      </div>

      {/* INFRASTRUCTURE ASSESSMENT */}
      {infrastructure_assessment && (
        <div className={`infra-assessment-card ${is_anomaly ? "warning-border" : "normal-border"}`}>
          <div className="assessment-title-row">
            {is_anomaly ? (
              <ShieldAlert size={17} className="text-yellow" />
            ) : (
              <ShieldCheck size={17} className="text-green" />
            )}
            <strong>Infrastructure Assessment</strong>
          </div>
          <p className="assessment-text">{infrastructure_assessment}</p>
        </div>
      )}

      {/* EPISTEMIC DISCLAIMER */}
      <div className="geo-disclaimer-box">
        <Info size={15} />
        <span>
          <strong>Epistemic Guidance:</strong> {disclaimer}
        </span>
      </div>
    </div>
  );
}

export default GeoLocationCard;
