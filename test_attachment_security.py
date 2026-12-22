
import unittest

from io import BytesIO
from email.message import EmailMessage
from unittest.mock import patch

from pypdf import PdfReader

from app import app, report_serializer
from eml_parser import MAX_ATTACHMENTS
from report_generator import generate_pdf_report

from test_attachment_integration import AttachmentTokenParser


class TestAttachmentSecurity(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

    def create_email(self):
        message = EmailMessage()

        message["From"] = "sender@example.com"
        message["To"] = "receiver@example.com"
        message["Subject"] = "Security test"

        message.set_content(
            "Please review the attached document."
        )

        return message

    def add_attachment(
        self,
        message,
        filename,
        content=b"SYNTHETIC_TEST_ONLY"
    ):
        message.add_attachment(
            content,
            maintype="application",
            subtype="octet-stream",
            filename=filename
        )

    def upload_email(self, message):
        return self.client.post(
            "/analyze",
            data={
                "email_file": (
                    BytesIO(message.as_bytes()),
                    "security_test.eml"
                )
            },
            content_type="multipart/form-data"
        )

    def extract_token(self, response):
        self.assertEqual(response.status_code, 200)

        parser = AttachmentTokenParser()

        parser.feed(
            response.get_data(as_text=True)
        )

        self.assertIsNotNone(parser.token)

        return parser.token

    def decode_report(self, response):
        return report_serializer.loads(
            self.extract_token(response),
            max_age=600
        )

    # Test 1: HTML injection protection

    def test_filename_html_injection(self):
        message = self.create_email()

        filename = "<script>alert(1)</script>.pdf"

        self.add_attachment(message, filename)

        response = self.upload_email(message)

        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)

        self.assertNotIn(
            "<script>alert(1)</script>",
            html
        )

        self.assertIn(
            "&lt;script&gt;",
            html
        )

    # Test 2: Signed token filename privacy

    def test_original_filename_excluded_from_token(self):
        message = self.create_email()

        filename = "PRIVATE_DOCUMENT_123.pdf.exe"

        self.add_attachment(message, filename)

        response = self.upload_email(message)

        report = self.decode_report(response)

        self.assertNotIn(filename, str(report))

        self.assertEqual(
            len(report["attachment_details"]),
            1
        )

        for attachment in report["attachment_details"]:

            self.assertNotIn("filename", attachment)
            self.assertNotIn("extensions", attachment)

    # Test 3: Attachment content privacy

    def test_attachment_content_excluded(self):
        message = self.create_email()

        marker = b"PRIVATE_BINARY_CONTENT_987654"

        self.add_attachment(
            message,
            "invoice.pdf",
            content=marker
        )

        response = self.upload_email(message)

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            marker.decode(),
            response.get_data(as_text=True)
        )

        report = self.decode_report(response)

        self.assertNotIn(
            marker.decode(),
            str(report)
        )

    # Test 4: PDF filename privacy

    def test_original_filename_excluded_from_pdf(self):
        message = self.create_email()

        filename = "CONFIDENTIAL_FILENAME_123.exe"

        self.add_attachment(message, filename)

        response = self.upload_email(message)

        download = self.client.post(
            "/download-report",
            data={
                "report_token": self.extract_token(response)
            }
        )

        self.assertEqual(download.status_code, 200)

        reader = PdfReader(BytesIO(download.data))

        text = "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

        self.assertNotIn(filename, text)

        self.assertIn(
            "7. Attachment Analysis",
            text
        )

    # Test 5: No explicit attachment file saving

    def test_no_explicit_attachment_file_save(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "../../synthetic_test.exe"
        )

        with patch(
            "werkzeug.datastructures.FileStorage.save"
        ) as mocked_save:

            response = self.upload_email(message)

            self.assertEqual(
                response.status_code,
                200
            )

            mocked_save.assert_not_called()

    # Test 6: Attachment count limit

    def test_excessive_attachments_rejected(self):
        message = self.create_email()

        for index in range(MAX_ATTACHMENTS + 1):

            self.add_attachment(
                message,
                f"document_{index}.pdf"
            )

        response = self.upload_email(message)

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            "too many attachments",
            response.get_data(as_text=True).lower()
        )

    # Test 7: PDF markup injection protection

    def test_pdf_markup_escaping(self):
        report = {
            "risk_score": 30,
            "risk_level": "Medium Risk",
            "urgency": [],
            "credentials": [],
            "urls": [],
            "suspicious_urls": [],
            "attachment_count": 1,
            "suspicious_attachment_count": 1,
            "attachment_risk_score": 30,
            "attachment_details": [
                {
                    "extension": ".pdf",
                    "content_type": "application/pdf",
                    "risk_score": 30,
                    "risk_level": "Medium Risk",
                    "findings": [
                        "<b>TEST_MARKUP</b>"
                    ]
                }
            ]
        }

        buffer = generate_pdf_report(report)

        buffer.seek(0)

        reader = PdfReader(buffer)

        text = "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

        self.assertIn(
            "<b>TEST_MARKUP</b>",
            text
        )

    # Test 8: Signed token tampering protection

    def test_attachment_report_token_tampering(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "invoice.pdf.exe"
        )

        response = self.upload_email(message)

        token = self.extract_token(response)

        payload, signature = token.rsplit(".", 1)

        replacement = (
            "A" if signature[0] != "A" else "B"
        )

        tampered_token = (
            payload
            + "."
            + replacement
            + signature[1:]
        )

        download = self.client.post(
            "/download-report",
            data={
                "report_token": tampered_token
            }
        )

        self.assertEqual(download.status_code, 400)


if __name__ == "__main__":
    unittest.main()
