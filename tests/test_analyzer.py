import csv
import json
import os
import sys
import tempfile
import unittest
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from url_utils import normalize_url
from risk_analyzer import analyze_url_full, calculate_risk_score
from report_generator import scan_urls_from_file, save_json_report, save_csv_report
from ml_model import load_model, predict_with_threshold
from url_feature_extractor import has_ip_address, find_suspicious_keywords, extract_url_features
from network_intel import is_ip_address

class TestCyberSecurityAnalyzer(unittest.TestCase):



    
    def test_suspicious_url_detection(self):
        result = analyze_url_full("http://192.168.1.50/login-verify-account")
        self.assertEqual(result["url_features"]["hostname"], "192.168.1.50")
        self.assertGreater(result["risk_assessment"]["score"], 0)
        self.assertGreater(len(result["risk_assessment"]["reasons"]), 0)

    def test_missing_urls_file_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            scan_urls_from_file("not_found_file.txt")

    def test_load_saved_model_success(self):
        model = load_model()
        self.assertIsNotNone(model)

    def test_load_missing_model_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            load_model("models/non_existent_model.joblib")

    def test_predict_with_threshold_logic(self):
        class FakeModel:
            def predict_proba(self, X):
                return np.array([
                    [0.55, 0.45],
                    [0.70, 0.30]
                ])

        fake_model = FakeModel()
        dummy_X = [[0], [0]]

        preds_at_040 = predict_with_threshold(fake_model, dummy_X, threshold=0.40)
        preds_at_050 = predict_with_threshold(fake_model, dummy_X, threshold=0.50)

        self.assertEqual(list(preds_at_040), [1, 0])
        self.assertEqual(list(preds_at_050), [0, 0])

    def test_json_and_csv_report_export(self):
        sample_results = [
            {
                "url": "http://192.168.1.50/login",
                "url_features": {"hostname": "192.168.1.50"},
                "ssl_report": {"valid_ssl": False},
                "risk_assessment": {
                    "score": 85,
                    "risk_level": "HIGH",
                    "reasons": ["IP address used", "No valid SSL"]
                }
            }
        ]

        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path = os.path.join(tmp_dir, "test_report.json")
            csv_path = os.path.join(tmp_dir, "test_report.csv")

            save_json_report(sample_results, filepath=json_path)
            save_csv_report(sample_results, filepath=csv_path)

            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(csv_path))

            with open(json_path, "r", encoding="utf-8") as jf:
                loaded_json = json.load(jf)
            self.assertEqual(loaded_json[0]["url"], "http://192.168.1.50/login")

            with open(csv_path, "r", encoding="utf-8") as cf:
                rows = list(csv.reader(cf))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1][5], "IP address used; No valid SSL")

    def test_url_feature_extraction(self):
        self.assertTrue(has_ip_address("192.168.1.50"))
        self.assertFalse(has_ip_address("google.com"))

        keywords = find_suspicious_keywords("http://example.com/login-verify-bank")
        self.assertIn("login", keywords)

    def test_risk_score_calculation(self):
        features = extract_url_features("http://192.168.1.50/login-verify-account")
        fake_bad_ssl = {"valid_ssl": False, "issuer": None, "days_left": 0}

        assessment = calculate_risk_score(features, fake_bad_ssl)
        self.assertGreater(assessment["score"], 0)
        self.assertGreater(len(assessment["reasons"]), 0)

    def test_url_normalization(self):
        self.assertEqual(normalize_url("  google.com  "), "https://google.com")
        self.assertEqual(normalize_url("http://example.com"), "http://example.com")
        self.assertEqual(normalize_url("   "), "")

    def test_is_ip_address(self):
        self.assertTrue(is_ip_address("192.168.1.10"))
        self.assertFalse(is_ip_address("www.google.com"))
        self.assertFalse(is_ip_address(""))

    def test_network_intel_risk_scoring(self):
        clean_url_features = {
            "uses_https": True,
            "has_ip": False,
            "has_at_symbol": False,
            "url_length": 25,
            "digit_ratio": 0.0,
            "subdomain_count": 1,
            "suspicious_keywords_count": 0,
            "suspicious_keywords": []
        }
        clean_ssl = {"valid_ssl": True, "days_left": 90}
        risky_network = {
            "has_valid_dns": False,
            "domain_age_days": 5,
            "redirect_count": 3
        }

        result = calculate_risk_score(clean_url_features, clean_ssl, risky_network)

        self.assertEqual(result["score"], 60)
        self.assertEqual(result["risk_level"], "HIGH RISK (PHISHING)")

    def test_find_suspicious_keywords(self):
        self.assertEqual(find_suspicious_keywords("https://LOGIN.bank-test.com"), ['login', 'bank'])
        self.assertEqual(find_suspicious_keywords("https://www.google.com"), [])

    def test_hybrid_ml_risk_scoring(self):
        clean_features = {
            "uses_https": True,
            "has_ip": False,
            "has_at_symbol": False,
            "url_length": 25,
            "digit_ratio": 0.0,
            "subdomain_count": 1,
            "suspicious_keywords_count": 0,
            "suspicious_keywords": []
        }
        clean_ssl = {"valid_ssl": True, "days_left": 90}
        result = calculate_risk_score(clean_features, clean_ssl, ml_prob=0.85)
        self.assertEqual(result["score"], 25)
        self.assertTrue(any("AI Model" in r for r in result["reasons"]))
    def test_csv_report_includes_ai_and_network_fields(self):
        import os
        import tempfile

        sample_results = [{
            "url": "http://suspicious-bank-login.test",
            "url_features": {"hostname": "suspicious-bank-login.test"},
            "ssl_report": {"valid_ssl": False, "days_left": None},
            "network_intel": {
                "has_valid_dns": False,
                "domain_age_days": 10,
                "redirect_count": 3
            },
            "ml_probability": 88.5,
            "risk_assessment": {
                "score": 90,
                "risk_level": "HIGH RISK (PHISHING)",
                "reasons": ["AI Model detected high phishing probability (88.5%)"]
            }
        }]

        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = os.path.join(tmp_dir, "test_report.csv")
            save_csv_report(sample_results, filepath=csv_path)
            with open(csv_path, "r", encoding="utf-8") as f:
                content = f.read()

            self.assertIn("AI Phishing Prob (%)", content)
            self.assertIn("88.5", content)
            self.assertIn("Valid DNS", content)
            self.assertIn("10", content)

    def test_api_endpoints(self):
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from api import app

        client = TestClient(app)

        health_res = client.get("/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.json()["status"], "ok")

        empty_res = client.post("/analyze", json={"url": "   "})
        self.assertEqual(empty_res.status_code, 400)

        fake_report = {
            "url": "https://example.com",
            "risk_assessment": {"score": 0, "risk_level": "SAFE", "reasons": []}
        }
        with patch("api.analyze_url_full", return_value=fake_report):
            single_res = client.post("/analyze", json={"url": "https://example.com"})
            self.assertEqual(single_res.status_code, 200)
            self.assertEqual(single_res.json()["risk_assessment"]["risk_level"], "SAFE")

            batch_res = client.post("/analyze/batch", json={"urls": ["https://example.com", "https://test.com"]})
            self.assertEqual(batch_res.status_code, 200)
            self.assertEqual(batch_res.json()["count"], 2)
    def test_web_ui_endpoint(self):
        from fastapi.testclient import TestClient
        from api import app

        client = TestClient(app)
        res = client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Hybrid URL Security Analyzer", res.text)
def test_security_headers_middleware(self):
        from fastapi.testclient import TestClient
        from api import app

        client = TestClient(app)
        res = client.get("/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res.headers.get("referrer-policy"), "no-referrer")

def test_scan_history_endpoint(self):
        from fastapi.testclient import TestClient
        from api import app

        client = TestClient(app)
        res = client.get("/history")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("count", data)
        self.assertIn("history", data)
        self.assertIsInstance(data["history"], list)
def test_export_history_endpoints(self):
        from fastapi.testclient import TestClient
        from api import app

        client = TestClient(app)
        res_json = client.get("/export?format=json")
        self.assertEqual(res_json.status_code, 200)
        self.assertIn("history", res_json.json())

        res_csv = client.get("/export?format=csv")
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("timestamp,url,score,risk_level,ml_probability", res_csv.text)

        res_bad = client.get("/export?format=xml")
        self.assertEqual(res_bad.status_code, 400)
if __name__ == "__main__":
    unittest.main()