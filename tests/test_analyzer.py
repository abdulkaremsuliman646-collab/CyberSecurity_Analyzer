import os
import sys
import unittest
import numpy as np
import csv
import json
import tempfile


sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from risk_analyzer import analyze_url_full
from report_generator import scan_urls_from_file, save_json_report, save_csv_report
from ml_model import load_model, predict_with_threshold

class TestCyberSecurityAnalyzer(unittest.TestCase):

    def test_suspicious_url_detection(self):

        result = analyze_url_full("http://192.168.1.50/login-verify-account")
        self.assertEqual(result["url_features"]["hostname"], "192.168.1.50")
        self.assertGreater(result["risk_assessment"]["score"], 0.5)
        self.assertGreater(len(result["risk_assessment"]["reasons"]), 0)

    def test_missing_urls_file_raises_error(self):
        # 2. بنتأكد إن دالة الفحص الجماعي بترفع خطأ لو اسم الملف مو موجود
        with self.assertRaises(FileNotFoundError):
            scan_urls_from_file("not_found_file.txt")

    def test_load_saved_model_success(self):
        # 3. بنتأكد إن الموديل المحفوظ بيتحمّل بنجاح ومو فاضي (None)
        model = load_model()
        self.assertIsNotNone(model)

    def test_load_missing_model_raises_error(self):
        # 4. بنتأكد إن تحميل موديل غير موجود بيرفع FileNotFoundError بأمان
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

        # عند 0.40: الـ 45% لازم تنكمش (1)، وعند 0.50 بتفلت (0)
        self.assertEqual(list(preds_at_040), [1, 0])
        self.assertEqual(list(preds_at_050), [0, 0])

def test_json_and_csv_report_export(self):
        # بيانات تجريبية جاهزة بنفس الشكل اللي بتتوقعه save_csv_report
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
            self.assertEqual(rows[1][5], "IP address used, No valid SSL")

if __name__ == "__main__":
    unittest.main()