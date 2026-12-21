
import unittest

from email.message import EmailMessage

from eml_parser import (
    parse_eml,
    EMLParseError,
    MAX_EML_SIZE,
    MAX_BODY_LENGTH
)


class TestEMLParser(unittest.TestCase):

    def setUp(self):

        self.valid_email = (
            b"From: sender@example.com\n"
            b"To: receiver@example.com\n"
            b"Subject: Test email\n"
            b"\n"
            b"Hello World"
        )

    def test_valid_email(self):

        result = parse_eml(
            "test.eml", self.valid_email
        )

        self.assertEqual(
            result["plain_text"], "Hello World"
        )

    def test_sender_extraction(self):

        result = parse_eml(
            "test.eml", self.valid_email
        )

        self.assertEqual(
            result["headers"]["from"],
            "sender@example.com"
        )

    def test_subject_extraction(self):

        result = parse_eml(
            "test.eml", self.valid_email
        )

        self.assertEqual(
            result["headers"]["subject"],
            "Test email"
        )

    def test_uppercase_extension(self):

        result = parse_eml(
            "test.EML", self.valid_email
        )

        self.assertIn(
            "Hello World", result["plain_text"]
        )

    def test_invalid_extension(self):

        with self.assertRaises(EMLParseError):
            parse_eml("test.exe", self.valid_email)

    def test_empty_file(self):

        with self.assertRaises(EMLParseError):
            parse_eml("empty.eml", b"")

    def test_invalid_email(self):

        with self.assertRaises(EMLParseError):
            parse_eml("invalid.eml", b"Hello World")

    def test_oversized_file(self):

        with self.assertRaises(EMLParseError):
            parse_eml(
                "large.eml",
                b"A" * (MAX_EML_SIZE + 1)
            )

    def test_oversized_body(self):

        data = (
            b"Subject: Large email\n\n"
            + b"A" * (MAX_BODY_LENGTH + 1)
        )

        with self.assertRaises(EMLParseError):
            parse_eml("large.eml", data)

    def test_duplicate_sender(self):

        data = (
            b"From: first@example.com\n"
            b"From: second@example.com\n"
            b"Subject: Test\n\n"
            b"Hello"
        )

        with self.assertRaises(EMLParseError):
            parse_eml("duplicate.eml", data)

    def test_duplicate_reply_to(self):

        data = (
            b"From: sender@example.com\n"
            b"Reply-To: first@example.com\n"
            b"Reply-To: second@example.com\n\n"
            b"Hello"
        )

        with self.assertRaises(EMLParseError):
            parse_eml("duplicate.eml", data)

    def test_base64_body(self):

        data = (
            b"Subject: Encoded email\n"
            b"Content-Type: text/plain; charset=utf-8\n"
            b"Content-Transfer-Encoding: base64\n\n"
            b"SGVsbG8gV29ybGQ="
        )

        result = parse_eml("encoded.eml", data)

        self.assertEqual(
            result["plain_text"], "Hello World"
        )

    def test_quoted_printable_body(self):

        data = (
            b"Subject: Encoded email\n"
            b"Content-Type: text/plain; charset=utf-8\n"
            b"Content-Transfer-Encoding: quoted-printable\n\n"
            b"Hello=20World"
        )

        result = parse_eml("encoded.eml", data)

        self.assertEqual(
            result["plain_text"], "Hello World"
        )

    def test_multipart_email(self):

        message = EmailMessage()

        message["From"] = "sender@example.com"
        message["Subject"] = "Multipart test"

        message.set_content("Plain text message")

        message.add_alternative(
            '<a href="https://example.com/login">'
            'Verify account</a>',
            subtype="html"
        )

        result = parse_eml(
            "multipart.eml", message.as_bytes()
        )

        self.assertIn(
            "Plain text message", result["plain_text"]
        )

        self.assertIn(
            "Verify account",
            result["html_visible_text"]
        )

        self.assertIn(
            "https://example.com/login",
            result["html_urls"]
        )

    def test_attachment_ignored(self):

        message = EmailMessage()

        message["Subject"] = "Attachment test"

        message.set_content("Safe message body")

        message.add_attachment(
            "ATTACHMENT_SECRET_CONTENT",
            subtype="plain",
            filename="attachment.txt"
        )

        result = parse_eml(
            "attachment.eml", message.as_bytes()
        )

        self.assertNotIn(
            "ATTACHMENT_SECRET_CONTENT",
            result["plain_text"]
        )

    def test_malformed_multipart(self):

        data = (
            b"Subject: Malformed email\n"
            b"Content-Type: multipart/mixed; "
            b"boundary=missing\n\n"
            b"Invalid multipart content"
        )

        with self.assertRaises(EMLParseError):
            parse_eml("malformed.eml", data)


if __name__ == "__main__":
    unittest.main()
