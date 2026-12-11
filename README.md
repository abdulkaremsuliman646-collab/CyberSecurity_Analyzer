# 🛡️ CyberSecurity Hybrid URL Analyzer

A hybrid phishing and malicious URL detection system combining **rule-based security heuristics**, **SSL/TLS certificate validation**, **DNS & WHOIS network intelligence**, and a **live Machine Learning classifier**, exposed via a **FastAPI REST API** and a **modern Web Dashboard**.

---

## ✨ Key Features

- **Rule-Based URL Inspection:** Detects raw IP addresses, suspicious keywords, excessive subdomains, `@` redirection tricks, abnormal length, and missing HTTPS.
- **SSL & Network Intelligence:** Verifies SSL certificate validity/expiration, DNS resolution, domain age (WHOIS), and HTTP redirect chains.
- **Live Machine Learning Scoring:** Integrates a trained `scikit-learn` classifier to calculate real-time phishing probability (`ml_probability`).
- **REST API & Web Dashboard:** Built with `FastAPI` and `Uvicorn`, serving both interactive Swagger docs (`/docs`) and a dark-mode Web UI (`/`).
- **Automated Reporting & Logging:** Exports enriched `JSON` and `CSV` reports and records scan events/errors in `reports/analyzer.log`.
- **Automated Unit Testing:** Backed by **16 passing unit tests** covering core logic, ML scoring, reporting, API endpoints, and Web UI.

---

## 🗂️ Project Structure

```text
CyberSecurity_Analyzer/
├── src/
│   ├── api.py                     # FastAPI REST endpoints & Web UI route
│   ├── risk_analyzer.py           # Hybrid scoring engine
│   ├── url_feature_extractor.py   # Lexical URL feature extraction
│   ├── ssl_analyzer.py            # SSL/TLS certificate checks
│   ├── network_intel.py           # DNS, WHOIS & redirect analysis
│   ├── live_ml.py                 # Live ML inference module
│   ├── report_generator.py        # Batch scanning & JSON/CSV export
│   ├── logger_config.py           # Centralized logging setup
│   └── static/
│       └── index.html             # Web Dashboard UI
├── tests/
│   └── test_analyzer.py           # 16 automated unit tests
├── Dockerfile                     # Container configuration
├── .dockerignore
└── requirements.txt