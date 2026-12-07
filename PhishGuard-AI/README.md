# PhishGuard AI

**PhishGuard AI** is a cybersecurity hackathon prototype built with Python and Streamlit that analyzes suspicious URLs statically, calculates an explainable risk score (`0–100`), runs an independent Scikit-learn machine learning classifier, logs scans in SQLite, and exports downloadable PDF reports.

> **Security & Prototype Notice:** PhishGuard AI inspects only the text and structure of a URL. It **never** visits, resolves, or executes submitted URLs. A **Low** risk score does **not** guarantee that a website is safe.

---

## Features

- **Dark Cybersecurity Dashboard:** Overview metrics, risk distribution donut chart, and recent scan risk trajectory built with Plotly.
- **Safe URL Scanner:** Strict `http://` / `https://` input validation that blocks dangerous schemes (`javascript:`, `data:`, `file:`, `vbscript:`) and defangs URLs (`hxxp://example[.]com`) for safe display.
- **Transparent Rule-Based Engine (`detector.py`):** Evaluates 8 explicit heuristic checks:
  1. Suspicious phishing/urgency/credential keywords
  2. Excessively long URLs
  3. Raw or obfuscated IP addresses instead of domain names
  4. Multiple nested subdomains
  5. Suspicious `@` userinfo deception
  6. Punycode (`xn--`) and non-ASCII IDN homograph indicators
  7. Unencrypted `http://` instead of `https://`
  8. Unusual domain structures (excessive hyphens, high-abuse TLDs, URL shorteners, non-standard ports, `//` path redirects, high hostname entropy)
- **Independent Machine Learning Module (`ml_model.py`):** Trains a genuine `RandomForestClassifier` (Scikit-learn) on 17 lexical features from `data/phishing_dataset.csv` and reports its probability score separately from the rule-based score.
- **SQLite Scan History (`database.py`):** Persists scans locally using parameterized SQL queries, supports filtering and record inspection, and lets users clear history.
- **PDF Report Export (`report.py`):** Generates downloadable PDF security reports (`fpdf2`) containing the URL, timestamp, detection methods, risk score/level, detection reasons, and prototype limitations.
- **Sample Demonstration URLs:** Built-in demo buttons clearly labeled as demonstration examples, not verified threat intelligence.

---

## Project Structure

```text
PhishGuard-AI/
├── app.py                     # Main Streamlit dashboard and multi-view UI
├── detector.py                # Input validation + transparent rule-based heuristic engine
├── ml_model.py                # Scikit-learn RandomForest trainer and lexical predictor
├── database.py                # Parameterized SQLite history storage and statistics
├── report.py                  # Downloadable PDF report builder (fpdf2)
├── requirements.txt           # Python dependencies
├── pytest.ini                 # Pytest configuration
├── .streamlit/
│   └── config.toml            # Dark navy cybersecurity Streamlit theme
├── assets/
│   └── shield_logo.svg        # Custom SVG shield logo
├── data/
│   ├── phishing_dataset.csv   # Labelled starter dataset for the ML classifier
│   └── scan_history.db        # Auto-created SQLite database
├── models/
│   ├── url_classifier.joblib  # Trained Scikit-learn model artifact
│   └── model_metadata.json    # Evaluation metrics and feature importances
└── tests/
    └── test_phishguard.py     # Automated unit, integration, and AppTest UI tests
```

---

## How to Run Locally (Windows PowerShell)

From inside `d:\HACKATHON\PhishGuard-AI`:

```powershell
# 1. Activate the virtual environment (optional if calling .venv\Scripts\python.exe directly)
.\.venv\Scripts\Activate.ps1

# 2. (Optional) Retrain the ML model from the CSV dataset
.\.venv\Scripts\python.exe ml_model.py

# 3. Launch the Streamlit application
.\.venv\Scripts\python.exe -m streamlit run app.py
```

### Run Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Limitations

- Analyzes URL text and structure only; does not fetch webpage HTML, inspect JavaScript, or verify live SSL certificates or domain age (WHOIS/DNS).
- The bundled ML dataset (`data/phishing_dataset.csv`, 89 rows) is a compact educational starter dataset; production deployment requires large, continuously updated threat datasets and multi-layer verification.
- Never rely on a Low risk score as proof that a link is safe.
