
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
            "MailVeyrix_Analysis_Report.pdf",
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

        expected_result = {
            "urgency": self.result["urgency"],
            "credentials": self.result["credentials"],
            "urls": self.result["urls"],
            "suspicious_urls": self.result["suspicious_urls"],
            "url_findings": [
                item["findings"]
                for item in self.result["url_analysis"]
                if item["is_suspicious"]
            ],
            "risk_score": self.result["risk_score"],
            "risk_level": self.result["risk_level"],
            "reply_to_mismatch": self.result["reply_to_mismatch"],
            "sender_domain_flags": self.result["sender_domain_flags"],
            "impersonation_flags": self.result["impersonation_flags"],
            "sender_available": bool(self.result["sender"]),
            "reply_to_available": bool(self.result["reply_to"]),
            "attachment_count": 0,
            "suspicious_attachment_count": 0,
            "attachment_risk_score": 0,
            "attachment_details": [],
        }

        self.assertEqual(verified_result, expected_result)

        for field in (
            "headers",
            "sender",
            "reply_to",
            "sender_domain",
            "reply_to_domain"
        ):
            self.assertNotIn(field, verified_result)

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


    def test_advanced_report_token_privacy(self):

        email_text = (
            "From: private-sender@paypa1.example\n"
            "To: private-recipient@company.example\n"
            "Reply-To: private-reply@other.example\n"
            "Subject: Confidential Subject Marker\n\n"
            "Please verify your account immediately."
        )

        response = self.client.post(
            "/analyze",
            data={"email_text": email_text}
        )

        self.assertEqual(response.status_code, 200)

        parser = ReportTokenParser()
        parser.feed(response.get_data(as_text=True))

        self.assertTrue(parser.token)

        payload = report_serializer.loads(
            parser.token,
            max_age=600
        )

        for field in (
            "headers",
            "sender",
            "reply_to",
            "sender_domain",
            "reply_to_domain"
        ):
            self.assertNotIn(field, payload)

        for sensitive_value in (
            "private-sender@paypa1.example",
            "private-recipient@company.example",
            "private-reply@other.example",
            "Confidential Subject Marker"
        ):
            self.assertNotIn(
                sensitive_value, str(payload)
            )

        self.assertTrue(payload["reply_to_mismatch"])
        self.assertTrue(payload["impersonation_flags"])
        self.assertTrue(payload["sender_available"])
        self.assertTrue(payload["reply_to_available"])


    def test_advanced_pdf_report(self):

        from io import BytesIO
        from pypdf import PdfReader

        email_text = (
            "From: support@paypa1.example\n"
            "Reply-To: verify@other.example\n"
            "Subject: Urgent\n\n"
            "Please verify your account immediately."
        )

        response = self.client.post(
            "/analyze",
            data={"email_text": email_text}
        )

        self.assertEqual(response.status_code, 200)

        parser = ReportTokenParser()
        parser.feed(response.get_data(as_text=True))

        self.assertTrue(parser.token)

        download = self.client.post(
            "/download-report",
            data={"report_token": parser.token}
        )

        self.assertEqual(download.status_code, 200)
        self.assertTrue(download.data.startswith(b"%PDF-"))

        reader = PdfReader(BytesIO(download.data))

        pdf_text = "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

        self.assertIn(
            "Advanced Sender Analysis", pdf_text
        )

        self.assertIn(
            "Possible paypal domain impersonation",
            pdf_text
        )

        self.assertIn(
            "Sender and Reply-To domains do not match",
            pdf_text
        )

        self.assertNotIn(
            "support@paypa1.example", pdf_text
        )

        self.assertNotIn(
            "verify@other.example", pdf_text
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
