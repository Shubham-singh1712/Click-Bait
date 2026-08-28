# CLICKBAIT AI Security Intelligence Engine

> **Don't Guess. Verify.**  
> Explainable, evidence-based contextual threat intelligence for emails, institutional notices, and digital communications.

---

## 1. What is this module?

In simple terms:  
When students or employees receive an urgent email or notice (e.g., *"Your account will be suspended in 24 hours"* or *"Pay Rs. 1,200 for a guaranteed internship"*), it is hard to tell whether it is legitimate or a scam.

The **CLICKBAIT AI Security Intelligence Engine** analyzes the communication text, links, and sender domains. It isolates suspicious patterns and explains **why** something looks risky in simple, everyday language.

### What it does NOT do:
* It is **NOT** a black-box detector that blindly guesses "Yes/No".
* It **never claims 100% proof** (e.g., it will never say *"Definitely phishing"*).
* It does **NOT** replace cryptographic verification (SPF/DKIM or Ed25519 digital signatures belong to the backend/cryptographic module).
* It does **NOT** run OCR itself (it accepts pre-extracted OCR text from the OCR module).

---

## 2. Architecture & Pipeline

```
              ┌──────────────────────────────────────────────┐
              │          Structured Communication JSON        │
              │  (source, sender, subject, body, URLs, OCR)  │
              └──────────────────────┬───────────────────────┘
                                     │
         ┌───────────────────────────┼───────────────────────────┐
         ▼                           ▼                           ▼
┌──────────────────┐       ┌──────────────────┐       ┌──────────────────┐
│ Message Analyzer │       │   URL Analyzer   │       │ Domain Analyzer  │
│                  │       │                  │       │                  │
│ • Urgency / Panic│       │ • Bare IP hosts  │       │ • Typosquatting  │
│ • Credentials    │       │ • Login paths    │       │ • Brand mimicry  │
│ • Payment demands│       │ • Unencrypted HTTP│      │ • Disposable TLDs│
│ • Authority bait │       │ • Shorteners     │       │ • Domain mismatch│
└────────┬─────────┘       └────────┬─────────┘       └────────┬─────────┘
         │                          │                          │
         └──────────────────────────┼──────────────────────────┘
                                    ▼
                     ┌──────────────────────────────┐
                     │     Master Risk Engine       │
                     │  • Deterministic Aggregation │
                     │  • Score 0–100 Calculation   │
                     │  • LOW / MEDIUM / HIGH Tier  │
                     └──────────────┬───────────────┘
                                    ▼
                     ┌──────────────────────────────┐
                     │     Explainability Layer     │
                     │  • Plain-English Evidence    │
                     │  • Student Recommendations   │
                     │  • Epistemic Disclaimers     │
                     └──────────────────────────────┘
```

---

## 3. How Scoring Works

The engine uses **deterministic rule-based heuristics** plus contextual weighting:

1. **Indicator Isolation:** Each analyzer extracts observable indicators with standard severity levels (`LOW`, `MEDIUM`, `HIGH`).
2. **Weight Summation:** Indicator weights are summed:
   * Direct Credential Request: `+35`
   * Bare IP Address in URL: `+40`
   * Threat of Suspension / Penalty: `+30`
   * Brand Typosquatting Pattern: `+35`
   * Coercive Urgency Pressure: `+25`
   * Unencrypted HTTP on Login/Payment: `+25`
   * Low-Reputation TLD: `+20`
   * URL Shortener: `+20`
3. **Score Normalization:** Scaled between `0` and `100`.
4. **Classification:**
   * **`LOW` (Score 0–34):** Very few suspicious indicators. Message appears consistent with standard administrative notices.
   * **`MEDIUM` (Score 35–64):** Some inconsistencies or caution indicators (e.g. deadline pressure with third-party form). Verification advised.
   * **`HIGH` (Score 65–100):** Multiple independent risk signals (e.g. raw IP host, credential request, urgency threats).

---

## 4. API Endpoints

### `GET /health`
Returns service status.

**Response:**
```json
{
  "status": "healthy",
  "service": "clickbait-ai-engine",
  "version": "1.0.0",
  "description": "AI Security Intelligence Engine for CLICKBAIT",
  "timestamp_utc": "2026-08-27T19:49:15.556Z"
}
```

---

### `POST /analyze`
Analyzes structured communication data.

**Request:**
```json
{
  "source": "email",
  "sender": "noreply@sbi.co.in",
  "subject": "URGENT: Your Account Will Be Suspended",
  "body": "Please re-verify your KYC password immediately at: http://185.220.101.5/sbi-verify/login",
  "urls": ["http://185.220.101.5/sbi-verify/login"],
  "domains": ["185.220.101.5"],
  "ocrText": ""
}
```

**Response:**
```json
{
  "status": "success",
  "source": "email",
  "risk_assessment": {
    "risk_score": 100,
    "risk_level": "HIGH",
    "confidence_percent": 96,
    "summary": "Multiple independent risk indicators suggest caution. The communication exhibits patterns commonly associated with social engineering, credential harvesting, or deceptive links.",
    "recommended_action": "Do NOT click any links, download attachments, or provide passwords or financial information. Confirm this notice directly through your institution's official portal."
  },
  "categories": {
    "social_engineering": { "level": "LOW", "note": "No deceptive manipulation detected." },
    "credential_harvesting": { "level": "HIGH", "note": "Direct requests for login passwords, KYC re-verification, or sensitive authentication details." },
    "urgency_manipulation": { "level": "HIGH", "note": "The communication enforces strict deadline pressure or mentions account restrictions." },
    "impersonation_risk": { "level": "LOW", "note": "No institutional impersonation indicators found." },
    "url_domain_risk": { "level": "HIGH", "note": "Unusual link destination (e.g., bare IP address, URL shortener, or domain divergence)." }
  },
  "evidence_indicators": [
    {
      "type": "COERCIVE_URGENCY",
      "severity": "HIGH",
      "reason": "The communication enforces strict deadline pressure, which is commonly used in social engineering to bypass critical evaluation."
    },
    {
      "type": "CREDENTIAL_REQUEST",
      "severity": "HIGH",
      "reason": "The communication solicits confidential security credentials, which official institutions never request via plain text messages."
    },
    {
      "type": "IP_BASED_URL",
      "severity": "HIGH",
      "reason": "The link points directly to a raw numerical IP address instead of a registered institutional domain, bypassing domain reputation controls."
    }
  ],
  "extracted_artifacts": {
    "analyzed_urls": [
      {
        "url": "http://185.220.101.5/sbi-verify/login",
        "domain": "185.220.101.5",
        "is_https": false,
        "is_ip_host": true,
        "risk_level": "HIGH",
        "flags": ["Numerical IP host", "Sensitive login/payment path", "Unencrypted HTTP on sensitive path"]
      }
    ],
    "analyzed_domains": [
      {
        "domain": "185.220.101.5",
        "risk_level": "MEDIUM",
        "flags": ["Diverges from sender domain (sbi.co.in)"]
      }
    ]
  },
  "epistemic_disclaimer": "Risk level is contextual evidence and does NOT constitute mathematical authenticity proof. Valid cryptographic signatures take precedence over heuristic AI risk models.",
  "cryptographic_boundary_note": "AI threat analysis provides contextual evaluation. Cryptographic verification (Ed25519 signatures & blockchain registry) is evaluated independently by the cryptographic module.",
  "timestamp_utc": "2026-08-27T19:49:22.599Z"
}
```

---

## 5. Running & Testing

### Installation
```bash
cd CLICKBAIT-AI-ENGINE
npm install
```

### Running Automated Tests
```bash
npm test
```
Executes all 13 unit, integration, and scenario tests:
* Scenario 1: Genuine College Internship Notice (`LOW` risk)
* Scenario 2: Suspicious Phishing Email (`HIGH` risk)
* Scenario 3: Scholarship Notice Screenshot (`LOW`/`MEDIUM` risk)
* Scenario 4: Tampered Communication (Explains inconsistencies & cryptographic boundaries)
* API Endpoints: `GET /health` & `POST /analyze`

### Starting the Server
```bash
npm start
```
Starts Express server on `http://localhost:3002`.

---

## 6. Epistemic Principles & Limitations

1. **Context vs Proof:** An email marked `HIGH` indicates high risk of deception; it is not mathematical proof. Cryptographic digital signatures (Ed25519) and SPF/DKIM DNS authentication take precedence.
2. **Urgency alone is not phishing:** Legitimate college placement drives or scholarship applications have deadlines. The engine only flags urgency as high risk when paired with credential requests, unverified links, or financial demands.
3. **No Automatic Browsing:** URLs are analyzed statically by inspection of hostname, TLD, protocol, and path patterns without active crawling to avoid triggering tracking tokens.
