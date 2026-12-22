
import unittest

from io import BytesIO
from email.message import EmailMessage
from html.parser import HTMLParser

from pypdf import PdfReader

from app import app, report_serializer


class AttachmentTokenParser(HTMLParser):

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


class TestAttachmentIntegration(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()


    def upload_email(
        self,
        filename="invoice.pdf.exe",
        subtype="octet-stream",
        content=b"SYNTHETIC_TEST_ONLY"
    ):

        message = EmailMessage()

        message["From"] = "sender@example.com"
        message["To"] = "receiver@example.com"
        message["Subject"] = "Document review"

        message.set_content(
            "Please review the attached document."
        )

        message.add_attachment(
            content,
            maintype="application",
            subtype=subtype,
            filename=filename
        )

        return self.client.post(
            "/analyze",
            data={
                "email_file": (
                    BytesIO(message.as_bytes()),
                    "test.eml"
                )
            },
            content_type="multipart/form-data"
        )


    def extract_token(self, response):

        parser = AttachmentTokenParser()

        parser.feed(
            response.get_data(as_text=True)
        )

        self.assertIsNotNone(parser.token)

        return parser.token


    def decode_report(self, response):

        token = self.extract_token(response)

        return report_serializer.loads(
            token,
            max_age=600
        )


    def download_pdf(self, response):

        token = self.extract_token(response)

        download = self.client.post(
            "/download-report",
            data={"report_token": token}
        )

        self.assertEqual(download.status_code, 200)

        return download


    def extract_pdf_text(self, response):

        reader = PdfReader(
            BytesIO(response.data)
        )

        return "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )


    def test_attachment_upload_success(self):

        response = self.upload_email()

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            "Attachment Analysis",
            response.get_data(as_text=True)
        )


    def test_attachment_dashboard_filename(self):

        response = self.upload_email()

        self.assertIn(
            "invoice.pdf.exe",
            response.get_data(as_text=True)
        )


    def test_attachment_dashboard_findings(self):

        response = self.upload_email()

        html = response.get_data(as_text=True)

        self.assertIn(
            "Potentially dangerous file extension",
            html
        )

        self.assertIn(
            "Deceptive double file extension",
            html
        )


    def test_attachment_report_risk_score(self):

        response = self.upload_email()

        report = self.decode_report(response)

        self.assertEqual(report["risk_score"], 90)

        self.assertEqual(
            report["risk_level"],
            "High Risk"
        )

        self.assertEqual(
            report["attachment_risk_score"],
            90
        )


    def test_attachment_report_counts(self):

        response = self.upload_email()

        report = self.decode_report(response)

        self.assertEqual(
            report["attachment_count"],
            1
        )

        self.assertEqual(
            report["suspicious_attachment_count"],
            1
        )

        self.assertEqual(
            len(report["attachment_details"]),
            1
        )


    def test_normal_pdf_attachment_low_risk(self):

        response = self.upload_email(
            filename="invoice.pdf",
            subtype="pdf"
        )

        report = self.decode_report(response)

        self.assertEqual(report["risk_score"], 0)

        self.assertEqual(
            report["suspicious_attachment_count"],
            0
        )


    def test_attachment_pdf_download(self):

        response = self.upload_email()

        download = self.download_pdf(response)

        self.assertEqual(
            download.mimetype,
            "application/pdf"
        )

        self.assertTrue(
            download.data.startswith(b"%PDF")
        )


    def test_attachment_pdf_findings(self):

        response = self.upload_email()

        download = self.download_pdf(response)

        text = self.extract_pdf_text(download)

        self.assertIn(
            "7. Attachment Analysis",
            text
        )

        self.assertIn(
            "Deceptive double file extension",
            text
        )

        self.assertIn(
            "Potentially dangerous file extension",
            text
        )

        self.assertIn(
            "8. Security Recommendations",
            text
        )


if __name__ == "__main__":
    unittest.main()
