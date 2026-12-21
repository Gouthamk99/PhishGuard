
import unittest

from io import BytesIO
from html.parser import HTMLParser
from unittest.mock import patch

from app import app, report_serializer
from eml_parser import MAX_EML_SIZE


class TokenParser(HTMLParser):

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


class TestEMLUpload(unittest.TestCase):

    def setUp(self):

        self.client = app.test_client()

        self.valid_email = (
            b"From: support@paypa1.example\n"
            b"Reply-To: verify@other.example\n"
            b"Subject: Urgent account verification\n"
            b"\n"
            b"Please verify your account immediately.\n"
            b"Visit https://paypa1.example/login"
        )

    def upload(self, data, filename="test.eml"):

        return self.client.post(
            "/analyze",
            data={
                "email_file": (
                    BytesIO(data), filename
                )
            },
            content_type="multipart/form-data"
        )

    def test_upload_page(self):

        response = self.client.get("/analyze")

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b' name="email_file"',
            response.data
        )

    def test_valid_upload(self):

        response = self.upload(self.valid_email)

        self.assertEqual(response.status_code, 200)

    def test_invalid_extension(self):

        response = self.upload(
            self.valid_email, "test.exe"
        )

        self.assertEqual(response.status_code, 400)

    def test_empty_upload(self):

        response = self.upload(b"")

        self.assertEqual(response.status_code, 400)

    def test_invalid_email(self):

        response = self.upload(b"Invalid content")

        self.assertEqual(response.status_code, 400)

    def test_oversized_file(self):

        response = self.upload(
            b"A" * (MAX_EML_SIZE + 1)
        )

        self.assertEqual(response.status_code, 400)

    def test_oversized_request(self):

        response = self.upload(
            b"A" * (2 * 1024 * 1024)
        )

        self.assertEqual(response.status_code, 413)

    def test_missing_filename(self):

        response = self.upload(
            self.valid_email, ""
        )

        self.assertEqual(response.status_code, 400)

    def test_text_and_file_rejected(self):

        response = self.client.post(
            "/analyze",
            data={
                "email_text": "Test message",
                "email_file": (
                    BytesIO(self.valid_email),
                    "test.eml"
                )
            },
            content_type="multipart/form-data"
        )

        self.assertEqual(response.status_code, 400)

    def test_multiple_files_rejected(self):

        response = self.client.post(
            "/analyze",
            data={
                "email_file": [
                    (BytesIO(self.valid_email), "one.eml"),
                    (BytesIO(self.valid_email), "two.eml")
                ]
            },
            content_type="multipart/form-data"
        )

        self.assertEqual(response.status_code, 400)

    def test_no_explicit_file_save(self):

        with patch(
            "werkzeug.datastructures.FileStorage.save"
        ) as save:

            response = self.upload(
                self.valid_email,
                "../../test.eml"
            )

            self.assertEqual(response.status_code, 200)
            save.assert_not_called()

    def test_cache_control(self):

        response = self.upload(self.valid_email)

        self.assertEqual(
            response.headers.get("Cache-Control"),
            "no-store"
        )

    def test_high_risk_detection(self):

        response = self.upload(self.valid_email)

        parser = TokenParser()

        parser.feed(
            response.get_data(as_text=True)
        )

        self.assertIsNotNone(parser.token)

        result = report_serializer.loads(
            parser.token
        )

        self.assertEqual(
            result["risk_level"], "High Risk"
        )

        self.assertTrue(
            result["reply_to_mismatch"]
        )

    def test_html_url_analysis(self):

        data = (
            b"Subject: HTML email\n"
            b"Content-Type: text/html; charset=utf-8\n\n"
            b'<a href="https://paypa1.example/login">'
            b'Verify account</a>'
        )

        response = self.upload(data)

        self.assertEqual(response.status_code, 200)

        parser = TokenParser()

        parser.feed(
            response.get_data(as_text=True)
        )

        self.assertIsNotNone(parser.token)

        result = report_serializer.loads(
            parser.token
        )

        self.assertIn(
            "https://paypa1.example/login",
            result["suspicious_urls"]
        )

    def test_pdf_download(self):

        response = self.upload(self.valid_email)

        parser = TokenParser()

        parser.feed(
            response.get_data(as_text=True)
        )

        self.assertIsNotNone(parser.token)

        pdf_response = self.client.post(
            "/download-report",
            data={"report_token": parser.token}
        )

        self.assertEqual(
            pdf_response.status_code, 200
        )

        self.assertTrue(
            pdf_response.data.startswith(b"%PDF")
        )

    def test_existing_text_analysis(self):

        response = self.client.post(
            "/analyze",
            data={
                "email_text": "Hello, normal email."
            }
        )

        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
