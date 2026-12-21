
import unittest

from io import BytesIO
from email.message import EmailMessage
from unittest.mock import patch

from app import app
from eml_parser import (
    parse_eml,
    EMLParseError,
    MAX_MIME_PARTS
)
from html_email_parser import extract_html_content


class TestEMLSecurity(unittest.TestCase):

    def setUp(self):

        self.client = app.test_client()

        self.valid_email = (
            b"From: sender@example.com\n"
            b"Subject: Security test\n\n"
            b"Hello World"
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

    def test_excessive_mime_parts(self):

        message = EmailMessage()

        message["Subject"] = "MIME limit test"

        message.make_mixed()

        for _ in range(MAX_MIME_PARTS + 1):

            part = EmailMessage()

            part.set_content("Test")

            message.attach(part)

        with self.assertRaises(EMLParseError):

            parse_eml(
                "many_parts.eml",
                message.as_bytes()
            )

    def test_nested_mime_defect(self):

        data = (
            b"Subject: Nested MIME test\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; "
            b"boundary=outer\n\n"
            b"--outer\n"
            b"Content-Type: multipart/mixed; "
            b"boundary=missing\n\n"
            b"Invalid nested multipart\n"
            b"--outer--\n"
        )

        with self.assertRaises(EMLParseError):

            parse_eml("nested.eml", data)

    def test_malformed_base64(self):

        data = (
            b"Subject: Invalid encoding\n"
            b"Content-Type: text/plain\n"
            b"Content-Transfer-Encoding: base64\n\n"
            b"SGVsbG8$"
        )

        with self.assertRaises(EMLParseError):

            parse_eml("invalid_encoding.eml", data)

    def test_unknown_charset_fallback(self):

        data = (
            b"Subject: Charset test\n"
            b"Content-Type: text/plain; "
            b"charset=unknown-charset\n\n"
            b"Hello World"
        )

        result = parse_eml("charset.eml", data)

        self.assertIn(
            "Hello World", result["plain_text"]
        )

    def test_duplicate_subject(self):

        data = (
            b"Subject: First subject\n"
            b"Subject: Second subject\n\n"
            b"Hello"
        )

        with self.assertRaises(EMLParseError):

            parse_eml("duplicate.eml", data)

    def test_excessive_html_urls(self):

        html = "".join(
            f'<a href="https://example.com/{i}">'
            'Click</a>'
            for i in range(201)
        )

        data = (
            b"Subject: URL limit test\n"
            b"Content-Type: text/html\n\n"
            + html.encode("utf-8")
        )

        with self.assertRaisesRegex(
            EMLParseError,
            "too many embedded URLs"
        ):

            parse_eml("many_urls.eml", data)

    def test_template_content_ignored(self):

        result = extract_html_content(
            "<template>"
            "<p>Hidden template content</p>"
            "</template>"
            "<p>Visible content</p>"
        )

        self.assertNotIn(
            "Hidden template content",
            result["text"]
        )

        self.assertIn(
            "Visible content", result["text"]
        )

    def test_html_injection_escaped(self):

        data = (
            b"Subject: Injection test\n"
            b"Content-Type: text/plain\n\n"
            b'Visit https://example.com/login'
            b'?x=<script>alert(1)</script>'
        )

        response = self.upload(data)

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            b"<script>alert(1)</script>",
            response.data
        )

    def test_url_attribute_injection_escaped(self):

        data = (
            b"Subject: HTML injection test\n"
            b"Content-Type: text/html\n\n"
            b'<a href="https://example.com/login?'
            b'x=&lt;script&gt;alert(1)&lt;/script&gt;">'
            b'Click here</a>'
        )

        response = self.upload(data)

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            b"<script>alert(1)</script>",
            response.data
        )

        self.assertIn(
            b"&lt;script&gt;",
            response.data
        )

    def test_oversized_report_token(self):

        with patch(
            "app.report_serializer.dumps",
            return_value="A" * (128 * 1024 + 1)
        ):

            response = self.upload(
                self.valid_email
            )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"report exceeds the allowed size",
            response.data
        )

    def test_no_outbound_socket_connection(self):

        with patch(
            "socket.socket.connect",
            side_effect=AssertionError(
                "Unexpected outbound connection"
            )
        ) as connection:

            response = self.upload(
                b"Subject: URL test\n\n"
                b"https://example.com/login"
            )

            self.assertEqual(
                response.status_code, 200
            )

            connection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
