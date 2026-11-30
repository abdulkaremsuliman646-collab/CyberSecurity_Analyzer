import os
import sys
import unittest


sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from risk_analyzer import analyze_url_full
from report_generator import scan_urls_from_file
from ml_model import load_model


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


if __name__ == "__main__":
    unittest.main()