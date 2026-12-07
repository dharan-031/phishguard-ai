"""
Automated unit and integration tests for PhishGuard AI.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import database as db_module
from database import (
    clear_scan_history,
    get_scan_by_id,
    get_scan_history,
    get_scan_stats,
    init_db,
    save_scan,
)
from detector import analyze_url, defang_url, validate_url
from ml_model import extract_lexical_features, predict_url_ml, train_and_save_model
from report import generate_pdf_report


class TestUrlValidation:
    def test_rejects_empty_and_whitespace(self) -> None:
        assert validate_url("")[0] is False
        assert validate_url("   ")[0] is False
        assert validate_url("https://example.com/has space")[0] is False

    def test_rejects_dangerous_schemes(self) -> None:
        for bad in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
        ):
            ok, _, err = validate_url(bad)
            assert ok is False
            assert err is not None

    def test_requires_http_or_https(self) -> None:
        assert validate_url("example.com")[0] is False
        assert validate_url("ftp://files.example.com")[0] is False

    def test_accepts_valid_urls(self) -> None:
        ok, norm, err = validate_url("  https://docs.python.org/3/library/urllib.parse.html  ")
        assert ok is True
        assert norm == "https://docs.python.org/3/library/urllib.parse.html"
        assert err is None


class TestRuleDetector:
    def test_detects_ip_http_and_keywords(self) -> None:
        res = analyze_url("http://192.0.2.45/paypal/login-verify-password.php")
        assert res.is_valid is True
        rule_ids = {r.rule_id for r in res.reasons}
        assert "INSECURE_HTTP" in rule_ids
        assert "IP_HOST" in rule_ids
        assert "SUSPICIOUS_KEYWORDS" in rule_ids
        assert res.risk_level == "High"
        assert 60 <= res.risk_score <= 100

    def test_detects_punycode_at_subdomains_and_tld(self) -> None:
        res = analyze_url(
            "http://accounts.google.com@xn--pple-43d.login.verify-session.tk/auth/update-password?token=12345678901234567890"
        )
        assert res.is_valid is True
        rule_ids = {r.rule_id for r in res.reasons}
        assert "AT_SYMBOL" in rule_ids
        assert "PUNYCODE_IDN" in rule_ids
        assert "MULTIPLE_SUBDOMAINS" in rule_ids
        assert "UNUSUAL_TLD" in rule_ids
        assert "LONG_URL" in rule_ids
        assert res.risk_score <= 100
        assert res.risk_level == "High"

    def test_detects_unusual_structures_and_shortener(self) -> None:
        res = analyze_url("http://bit.ly/verify-wallet-access")
        rule_ids = {r.rule_id for r in res.reasons}
        assert "URL_SHORTENER" in rule_ids
        assert "INSECURE_HTTP" in rule_ids

        res_port = analyze_url("https://secure-login-verify-portal.example.com:8443//redirect")
        port_ids = {r.rule_id for r in res_port.reasons}
        assert "UNUSUAL_PORT" in port_ids
        assert "PATH_DOUBLE_SLASH" in port_ids
        assert "EXCESSIVE_HYPHENS" in port_ids

    def test_low_score_includes_limitations_disclaimer(self) -> None:
        res = analyze_url("https://docs.python.org/3/library/urllib.parse.html")
        assert res.is_valid is True
        assert res.risk_level == "Low"
        assert "does NOT guarantee" in res.limitations

    def test_defang_url(self) -> None:
        assert defang_url("https://example.com/login") == "hxxps://example[.]com/login"
        assert defang_url("http://192.0.2.1/test") == "hxxp://192[.]0[.]2[.]1/test"


class TestMachineLearningModule:
    def test_feature_extraction_and_training(self, tmp_path: Path) -> None:
        model_path = tmp_path / "url_classifier.joblib"
        meta_path = tmp_path / "model_metadata.json"

        feats = extract_lexical_features("http://192.0.2.1/login")
        assert feats["is_ip"] == 1
        assert feats["is_https"] == 0

        metadata = train_and_save_model(model_path=model_path, metadata_path=meta_path)
        assert model_path.exists()
        assert meta_path.exists()
        assert metadata["accuracy"] >= 0.75

        phish_pred = predict_url_ml(
            "http://192.0.2.45/paypal/webscr/login-verify-account.php?urgent=confirm",
            model_path=model_path,
            metadata_path=meta_path,
        )
        benign_pred = predict_url_ml(
            "https://docs.python.org/3/library/urllib.parse.html",
            model_path=model_path,
            metadata_path=meta_path,
        )
        assert phish_pred.ml_risk_score > benign_pred.ml_risk_score
        assert "RandomForestClassifier" in phish_pred.detection_method


class TestDatabaseAndReport:
    def test_sqlite_crud_and_stats(self, tmp_path: Path) -> None:
        db_path = tmp_path / "test_scans.db"
        init_db(db_path)

        scan_id = save_scan(
            url="http://192.0.2.45/login",
            defanged_url="hxxp://192[.]0[.]2[.]45/login",
            detection_method="Rule-Based Heuristic Engine",
            risk_score=72,
            risk_level="High",
            reasons=[{"title": "IP Address", "severity": "High", "points": 28}],
            ml_score=85,
            ml_level="High",
            ml_method="Scikit-Learn RandomForestClassifier",
            db_path=db_path,
        )
        assert scan_id > 0

        history = get_scan_history(db_path=db_path)
        assert len(history) == 1
        assert history.iloc[0]["risk_level"] == "High"

        row = get_scan_by_id(scan_id, db_path=db_path)
        assert row is not None
        assert row["url"] == "http://192.0.2.45/login"

        stats = get_scan_stats(db_path=db_path)
        assert stats["total_scans"] == 1
        assert stats["high_count"] == 1

        deleted = clear_scan_history(db_path=db_path)
        assert deleted == 1
        assert get_scan_stats(db_path=db_path)["total_scans"] == 0

    def test_pdf_generation_handles_unicode(self) -> None:
        pdf_bytes = generate_pdf_report(
            url="https://xn--pple-43d.example.com/login?q=✓",
            defanged_url="hxxps://xn--pple-43d[.]example[.]com/login?q=✓",
            scan_date="2026-12-07 19:45:00",
            risk_score=65,
            risk_level="High",
            detection_method="Rule-Based Heuristic Engine",
            reasons=[
                {
                    "title": "Punycode Domain",
                    "severity": "High",
                    "points": 24,
                    "explanation": "Homograph check.",
                    "evidence": "xn--pple-43d",
                }
            ],
            ml_score=78,
            ml_level="High",
            ml_method="Scikit-Learn RandomForestClassifier",
        )
        assert isinstance(pdf_bytes, bytes)
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 800


class TestStreamlitAppUI:
    def test_app_navigation_scan_and_history_flow(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        test_db = tmp_path / "ui_test_scans.db"
        monkeypatch.setattr(db_module, "DEFAULT_DB_PATH", test_db)
        init_db(test_db)

        app_path = str(PROJECT_ROOT / "app.py")
        at = AppTest.from_file(app_path, default_timeout=15).run()
        assert not at.exception

        # Click "Open URL Scanner" button on empty Dashboard Overview
        at.button[0].click().run()
        assert not at.exception
        assert at.sidebar.radio(key="nav_page").value == "URL Scanner"

        # Test invalid scheme validation error
        at.text_input(key="scanner_url_input").set_value("javascript:alert(1)")
        at.form_submit_button[0].click().run()
        assert not at.exception
        assert len(at.error) >= 1

        # Test Demo 1 button callback on URL Scanner
        at.button(key="demo_btn_0").click().run()
        assert not at.exception
        assert len(at.warning) >= 1
        assert get_scan_stats(test_db)["total_scans"] == 1

        # Test manual valid URL scan
        at.text_input(key="scanner_url_input").set_value(
            "https://docs.python.org/3/library/urllib.parse.html"
        )
        at.form_submit_button[0].click().run()
        assert not at.exception
        assert get_scan_stats(test_db)["total_scans"] == 2

        # Navigate to ML Insights & Demos and click Load & scan callback
        at.sidebar.radio(key="nav_page").set_value("ML Insights & Demos").run()
        assert not at.exception
        at.button(key="load_demo_1").click().run()
        assert not at.exception
        assert at.sidebar.radio(key="nav_page").value == "URL Scanner"
        assert get_scan_stats(test_db)["total_scans"] == 3

        # Navigate across remaining pages and test clear history
        for page_name in ("Security & Limitations", "Dashboard Overview", "Scan History"):
            at.sidebar.radio(key="nav_page").set_value(page_name).run()
            assert not at.exception

        at.checkbox(key="confirm_clear_history").check().run()
        at.button(key="execute_clear_history").click().run()
        assert not at.exception
        assert get_scan_stats(test_db)["total_scans"] == 0
