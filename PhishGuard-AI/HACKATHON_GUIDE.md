# PhishGuard AI — Hackathon Presentation & Judge Q&A Guide

## 1. Project Overview
**PhishGuard AI** is a safe, explainable URL phishing and risk-analysis dashboard built for beginners and security analysts. Instead of acting as a black box or risking malware execution by visiting unknown links, it performs static lexical inspection of URLs, combines transparent heuristic rules with an independent Scikit-learn classifier, logs scans in SQLite, and exports downloadable PDF reports.

## 2. Problem Statement
Phishing remains one of the most common initial attack vectors for credential theft and financial fraud. Everyday users and beginners often cannot spot subtle URL deception—such as Punycode lookalike domains (`xn--`), `@` redirection tricks, nested subdomains, raw IP hosts, or urgency keywords—and traditional "safe/unsafe" tools rarely explain *why* a link looks suspicious or clarify the limits of URL-only checks.

## 3. Proposed Solution
PhishGuard AI inspects submitted URLs **purely as text (zero network requests)** and presents:
- A **0–100 Rule-Based Risk Score** (`Low`, `Medium`, `High`) with exact triggered reasons and evidence.
- A **separate Scikit-learn Machine Learning assessment** trained on 17 lexical URL features.
- **Defanged URL display** (`hxxp://...[.]...`) to prevent accidental clicks.
- **Persistent SQLite scan history** with analytics charts and **one-click PDF report export**.
- **Explicit safety disclaimers** reminding users that a Low score is never a guarantee of safety.

## 4. System Architecture
1. **Presentation Layer (`app.py` + `.streamlit/config.toml`):** Dark navy cybersecurity SaaS interface with sidebar navigation, KPI metrics, Plotly gauges/charts, and interactive sample demos.
2. **Validation & Rule Engine (`detector.py`):** Validates `http://` / `https://` input, blocks unsafe schemes (`javascript:`, `data:`, `file:`), parses components via `urllib.parse` and `ipaddress`, and scores 8 heuristic categories.
3. **Machine Learning Module (`ml_model.py`, `data/phishing_dataset.csv`, `models/`):** Extracts 17 numerical lexical features and runs a persisted `RandomForestClassifier` independently of the rule engine.
4. **Persistence Layer (`database.py`):** Stores scan records and aggregates statistics in SQLite using parameterized queries.
5. **Reporting Layer (`report.py`):** Generates self-contained PDF security reports via `fpdf2`.

## 5. Technologies Used
- **Python 3.13**
- **Streamlit (`1.68.0`)** — Interactive cybersecurity dashboard
- **Scikit-learn (`1.9.1`)** — `RandomForestClassifier` + evaluation metrics
- **Pandas (`3.1.2`)** — Dataset handling and scan history tables
- **Plotly (`7.2.0`)** — Risk gauge, donut distribution, trend, and feature-importance charts
- **SQLite (`sqlite3`)** — Local persistent scan history
- **fpdf2 (`2.9.0`)** — Downloadable PDF scan reports
- **pytest (`9.2.0`)** — Automated unit, integration, and `AppTest` UI tests

## 6. Key Innovations
- **Zero-Fetch Security Model:** Submitted URLs are never visited, resolved, or executed.
- **Honest AI Separation:** Rule-based heuristics and the Scikit-learn ML classifier are kept in separate modules and labeled separately on screen and in PDF exports.
- **Beginner-Friendly Explainability:** Every rule shows points added, exact evidence, and why attackers use that trick, plus URL defanging and structural anatomy.
- **Safety-First Framing:** Explicitly warns that Low risk scores do not prove a site is safe.

## 7. Testing Results
- **Automated `pytest` suite (`tests/test_phishguard.py`):** **13 / 13 tests passed** covering URL validation, all 8 detection categories, ML model training/prediction, SQLite CRUD/stats, Unicode-safe PDF export, and Streamlit UI flows via `AppTest`.
- **Live Server Verification (`--server.enableAgentApi=true`):** Confirmed clean startup, zero console warnings/tracebacks, and successful end-to-end execution across all 5 views (`Dashboard Overview`, `URL Scanner`, `Scan History`, `ML Insights & Demos`, `Security & Limitations`).
- **Starter ML Model Evaluation (`89` rows, `66` train / `23` test):** Achieved `100%` accuracy/F1 on the small, cleanly separated starter dataset (explicitly documented as a compact educational dataset rather than production threat intelligence).

## 8. Future Enhancements
- Train the ML classifier on large, real-world labelled corpora (e.g., PhishTank, OpenPhish, Tranco benign lists) with cross-validation.
- Add optional, sandboxed passive checks (e.g., offline WHOIS/TLS metadata or threat-feed hash lookups via user-configured API keys).
- Support batch CSV URL scanning and SOC/SIEM JSON export.
- Add URL similarity/typosquatting distance checks (Levenshtein distance against protected brand domains).

---

## 9. 2-Minute Live Demonstration Script

- **0:00 – 0:25 | Hook & Problem:**
  > "Hi judges! Phishing attacks often hide inside tricky URLs—like raw IP addresses, lookalike Punycode domains, or `@` redirects—and most beginners don't know *why* a link is dangerous. I built **PhishGuard AI**, a zero-fetch cybersecurity dashboard that inspects URLs safely and explains every finding."
- **0:25 – 0:55 | Live Scan (High-Risk Demo):**
  > *(Open **URL Scanner** -> click **Demo 1**)*
  > "First, notice PhishGuard AI **never visits or opens** the submitted URL—it only parses the text locally. Here I'm scanning a synthetic demonstration URL using a raw IP, unencrypted HTTP, and phishing keywords. Our **Rule-Based Heuristic Engine** scores it High Risk and lists the exact evidence and point breakdown, while defanging the URL as `hxxp://` so no one clicks it by mistake."
- **0:55 – 1:25 | Honest ML Separation & PDF Export:**
  > *(Scroll to the ML card & PDF button)*
  > "Next to the rules, we show a **separate Scikit-learn RandomForestClassifier** trained on 17 lexical features—we don't pretend rule-based scoring is AI. And notice our warning banner: even if a URL scores Low, we never claim it's guaranteed safe, because static URL checks can't see webpage HTML or brand-new HTTPS domains. With one click, I can export a formatted **PDF security report**."
- **1:25 – 1:50 | Dashboard Analytics & SQLite History:**
  > *(Open **Dashboard Overview**, **Scan History**, and **ML Insights & Demos**)*
  > "Every scan is saved in **SQLite** using parameterized queries, feeding our live Plotly charts on the Dashboard Overview, filterable Scan History, and ML Insights showing top feature importances."
- **1:50 – 2:00 | Wrap-up:**
  > "PhishGuard AI is fully tested with 13 automated tests and ready to scale with larger datasets and passive threat feeds. Thank you!"

---

## 10. Code Walkthrough for Judges' Questions

- **Q: How do you make sure scanning a malicious URL doesn't infect your server?**
  - *Answer:* "`detector.py` only uses Python's standard `urllib.parse.urlsplit` and `ipaddress` modules to inspect characters and structure. There are zero `requests`, `urllib.request`, or socket calls anywhere in the scanner, and `validate_url()` rejects schemes like `javascript:` or `data:` before parsing."
- **Q: How does your scoring work vs. your Machine Learning model?**
  - *Answer:* "`detector.py` uses deterministic weighted rules across 8 phishing indicators (capped at 100, Low 0–29, Medium 30–59, High 60–100). Separately, `ml_model.py` extracts 17 numeric features (length, digit ratio, Shannon entropy, dot/hyphen counts, HTTPS flag, etc.) and runs a `RandomForestClassifier` trained on `data/phishing_dataset.csv`. Both results are displayed independently."
- **Q: How do you prevent SQL injection in scan history?**
  - *Answer:* "In `database.py`, every `INSERT`, `SELECT`, and `DELETE` uses parameterized `?` placeholders rather than string formatting."
- **Q: Why do you defang URLs?**
  - *Answer:* "Converting `http://` to `hxxp://` and `.` to `[.]` in `defang_url()` prevents chat apps, browsers, and PDF viewers from turning a potentially malicious URL into an accidental clickable link."
