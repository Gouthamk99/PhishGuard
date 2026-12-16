
import unittest

from io import BytesIO
from pypdf import PdfReader

from analyzer import analyze_email
from report_generator import generate_pdf_report


class TestPDFReport(unittest.TestCase):

    def setUp(self):

        self.normal_email = (
            "Hi John, our team meeting is scheduled "
            "for Monday at 10 AM."
        )

        self.phishing_email = (
            "URGENT! Your account has been suspended. "
            "Act now and verify your account. "
            "Enter your password immediately. "
            "http://192.0.2.10/login"
        )

        self.result = analyze_email(self.phishing_email)

    def extract_pdf_text(self, buffer):

        buffer.seek(0)

        reader = PdfReader(buffer)

        return "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

    # Test 1: PDF buffer type

    def test_pdf_buffer_type(self):

        buffer = generate_pdf_report(self.result)

        self.assertIsInstance(buffer, BytesIO)

    # Test 2: Valid PDF signature

    def test_pdf_signature(self):

        buffer = generate_pdf_report(self.result)

        self.assertTrue(
            buffer.getvalue().startswith(b"%PDF-")
        )

    # Test 3: PDF contains pages

    def test_pdf_pages(self):

        buffer = generate_pdf_report(self.result)

        reader = PdfReader(buffer)

        self.assertGreaterEqual(len(reader.pages), 1)

    # Test 4: Report title

    def test_report_title(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        self.assertIn("PhishGuard", text)

        self.assertIn(
            "Phishing Email Analysis Report", text
        )

    # Test 5: Risk score accuracy

    def test_risk_score_accuracy(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        expected_score = f"{self.result['risk_score']}/100"

        self.assertIn(expected_score, text)

    # Test 6: Risk level accuracy

    def test_risk_level_accuracy(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        self.assertIn(self.result["risk_level"], text)

    # Test 7: Low-risk email report

    def test_low_risk_report(self):

        result = analyze_email(self.normal_email)

        buffer = generate_pdf_report(result)

        text = self.extract_pdf_text(buffer)

        self.assertEqual(result["risk_score"], 0)

        self.assertIn("0/100", text)

        self.assertIn(result["risk_level"], text)

    # Test 8: Suspicious URL accuracy

    def test_suspicious_url(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        self.assertIn("http://192.0.2.10/login", text)

    # Test 9: Special characters

    def test_special_characters(self):

        result = analyze_email(
            "URGENT! Verify your account. "
            "http://example.com/login?a=1&b=2"
        )

        buffer = generate_pdf_report(result)

        text = self.extract_pdf_text(buffer)

        self.assertIn(
            "http://example.com/login?a=1&b=2",
            text
        )

    # Test 10: Security recommendations

    def test_security_recommendations(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        self.assertIn("Security Recommendations", text)

    # Test 11: Disclaimer

    def test_disclaimer(self):

        buffer = generate_pdf_report(self.result)

        text = self.extract_pdf_text(buffer)

        self.assertIn("Disclaimer", text)

    # Test 12: Multiple-page report

    def test_multiple_page_report(self):

        email = "URGENT! Verify your account.\n"

        email += "\n".join(
            f"http://example.com/login/{i}"
            for i in range(1, 101)
        )

        result = analyze_email(email)

        buffer = generate_pdf_report(result)

        reader = PdfReader(buffer)

        self.assertGreater(len(reader.pages), 1)

        text = self.extract_pdf_text(buffer)

        self.assertIn(
            "http://example.com/login/100", text
        )


if __name__ == "__main__":
    unittest.main()
