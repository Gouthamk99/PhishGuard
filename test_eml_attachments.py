
import unittest

from email.message import EmailMessage

from eml_parser import (
    parse_eml,
    EMLParseError,
    MAX_ATTACHMENTS
)


class TestEMLAttachments(unittest.TestCase):

    def create_email(self):

        message = EmailMessage()

        message["From"] = "sender@example.com"
        message["To"] = "receiver@example.com"
        message["Subject"] = "Document review"

        message.set_content(
            "Please review the attached documents."
        )

        return message


    def add_attachment(
        self,
        message,
        filename,
        subtype="octet-stream",
        content=b"SYNTHETIC_TEST_ONLY"
    ):

        message.add_attachment(
            content,
            maintype="application",
            subtype=subtype,
            filename=filename
        )


    def test_email_without_attachments(self):
        message = self.create_email()

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(result["attachments"], [])
        self.assertEqual(result["attachment_count"], 0)


    def test_single_pdf_attachment(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "invoice.pdf",
            subtype="pdf"
        )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(result["attachment_count"], 1)

        self.assertEqual(
            result["attachments"][0]["risk_score"],
            0
        )


    def test_dangerous_attachment(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "setup.exe"
        )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(
            result["suspicious_attachment_count"],
            1
        )

        self.assertEqual(
            result["attachments"][0]["risk_score"],
            60
        )


    def test_multiple_attachments(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "invoice.pdf",
            subtype="pdf"
        )

        self.add_attachment(
            message,
            "payment.pdf.exe"
        )

        self.add_attachment(
            message,
            "documents.zip",
            subtype="zip"
        )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(result["attachment_count"], 3)

        self.assertEqual(
            result["suspicious_attachment_count"],
            2
        )

        scores = [
            attachment["risk_score"]
            for attachment in result["attachments"]
        ]

        self.assertEqual(scores, [0, 90, 15])


    def test_email_body_preserved(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "setup.exe"
        )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(
            result["plain_text"].strip(),
            "Please review the attached documents."
        )


    def test_attachment_content_not_returned(self):
        message = self.create_email()

        self.add_attachment(
            message,
            "invoice.pdf",
            subtype="pdf",
            content=b"PRIVATE_ATTACHMENT_TEST_CONTENT"
        )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertNotIn(
            "PRIVATE_ATTACHMENT_TEST_CONTENT",
            str(result)
        )


    def test_maximum_allowed_attachments(self):
        message = self.create_email()

        for index in range(MAX_ATTACHMENTS):

            self.add_attachment(
                message,
                f"document_{index}.pdf",
                subtype="pdf"
            )

        result = parse_eml(
            "test.eml",
            message.as_bytes()
        )

        self.assertEqual(
            result["attachment_count"],
            MAX_ATTACHMENTS
        )


    def test_excessive_attachments_rejected(self):
        message = self.create_email()

        for index in range(MAX_ATTACHMENTS + 1):

            self.add_attachment(
                message,
                f"document_{index}.pdf",
                subtype="pdf"
            )

        with self.assertRaises(EMLParseError):

            parse_eml(
                "test.eml",
                message.as_bytes()
            )


if __name__ == "__main__":
    unittest.main()
