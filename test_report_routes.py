
import unittest

from io import BytesIO
from html.parser import HTMLParser
from pypdf import PdfReader

from app import app, report_serializer
from analyzer import analyze_email


class ReportTokenParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):

        attributes = dict(attrs)

        if (
            tag == "input"
            and attributes.get("name") == "report_token"
        ):
            self.token = attributes.get("value")


class TestReportRoutes(unittest.TestCase):

    def setUp(self):

        self.client = app.test_client()

        self.email = (
            "URGENT! Your account has been suspended. "
            "Act now and verify your account. "
            "Enter your password immediately. "
            "http://192.0.2.10/login"
        )

        self.result = analyze_email(self.email)

        self.token = report_serializer.dumps(
            self.result
        )

    def download_report(self):

        return self.client.post(
            "/download-report",
            data={"report_token": self.token}
        )

    # Test 1: Successful PDF download

    def test_successful_download(self):

        response = self.download_report()

        self.assertEqual(response.status_code, 200)

    # Test 2: PDF content type

    def test_pdf_content_type(self):

        response = self.download_report()

        self.assertEqual(
            response.mimetype,
            "application/pdf"
        )

    # Test 3: Valid PDF response

    def test_valid_pdf_response(self):

        response = self.download_report()

        self.assertTrue(
            response.data.startswith(b"%PDF-")
        )

        reader = PdfReader(BytesIO(response.data))

        self.assertGreaterEqual(
            len(reader.pages), 1
        )

    # Test 4: Download filename

    def test_download_filename(self):

        response = self.download_report()

        disposition = response.headers.get(
            "Content-Disposition", ""
        )

        self.assertIn("attachment", disposition)

        self.assertIn(
            "PhishGuard_Analysis_Report.pdf",
            disposition
        )

    # Test 5: Cache protection

    def test_cache_control(self):

        response = self.download_report()

        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store"
        )

    # Test 6: MIME sniffing protection

    def test_nosniff_header(self):

        response = self.download_report()

        self.assertEqual(
            response.headers.get(
                "X-Content-Type-Options"
            ),
            "nosniff"
        )

    # Test 7: Missing token

    def test_missing_token(self):

        response = self.client.post(
            "/download-report",
            data={}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Report token is missing.",
            response.data
        )

    # Test 8: Invalid token

    def test_invalid_token(self):

        response = self.client.post(
            "/download-report",
            data={"report_token": "invalid_token"}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Invalid or modified report token.",
            response.data
        )

    # Test 9: GET method rejection

    def test_get_method_rejected(self):

        response = self.client.get(
            "/download-report"
        )

        self.assertEqual(response.status_code, 405)

    # Test 10: PDF risk score accuracy

    def test_pdf_risk_score_accuracy(self):

        response = self.download_report()

        reader = PdfReader(BytesIO(response.data))

        text = "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

        expected_score = (
            f"{self.result['risk_score']}/100"
        )

        self.assertIn(expected_score, text)

    # Test 11: Complete analysis-to-download flow

    def test_complete_report_workflow(self):

        analysis_response = self.client.post(
            "/analyze",
            data={"email_text": self.email}
        )

        self.assertEqual(
            analysis_response.status_code, 200
        )

        parser = ReportTokenParser()

        parser.feed(
            analysis_response.get_data(as_text=True)
        )

        self.assertTrue(parser.token)

        verified_result = report_serializer.loads(
            parser.token,
            max_age=600
        )

        self.assertEqual(
            verified_result,
            self.result
        )

        download_response = self.client.post(
            "/download-report",
            data={"report_token": parser.token}
        )

        self.assertEqual(
            download_response.status_code, 200
        )

        self.assertTrue(
            download_response.data.startswith(b"%PDF-")
        )

    # Test 12: Analysis page cache protection

    def test_analysis_cache_control(self):

        response = self.client.post(
            "/analyze",
            data={"email_text": self.email}
        )

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store"
        )


if __name__ == "__main__":
    unittest.main()
