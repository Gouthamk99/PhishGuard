
import unittest

from analyzer import (
    analyze_email,
    calculate_attachment_risk
)

from attachment_analyzer import analyze_attachment


class TestAttachmentRisk(unittest.TestCase):

    def setUp(self):

        self.pdf = analyze_attachment(
            "invoice.pdf",
            "application/pdf"
        )

        self.exe = analyze_attachment(
            "setup.exe",
            "application/octet-stream"
        )

        self.fake_pdf = analyze_attachment(
            "invoice.pdf.exe",
            "application/octet-stream"
        )

        self.archive = analyze_attachment(
            "documents.zip",
            "application/zip"
        )

        self.macro = analyze_attachment(
            "salary.xlsm",
            "application/octet-stream"
        )


    def test_no_attachments(self):
        result = analyze_email(
            "Hello, have a nice day."
        )

        self.assertEqual(result["attachment_count"], 0)
        self.assertEqual(result["attachments"], [])
        self.assertEqual(result["attachment_risk_score"], 0)
        self.assertEqual(result["risk_score"], 0)


    def test_safe_attachment(self):
        result = analyze_email(
            "Please review the document.",
            attachments=[self.pdf]
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["attachment_count"], 1)
        self.assertEqual(
            result["suspicious_attachment_count"],
            0
        )


    def test_executable_attachment_risk(self):
        result = analyze_email(
            "Please review the file.",
            attachments=[self.exe]
        )

        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["risk_level"], "High Risk")


    def test_double_extension_risk(self):
        result = analyze_email(
            "Please review the invoice.",
            attachments=[self.fake_pdf]
        )

        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["risk_level"], "High Risk")


    def test_multiple_archives_not_accumulated(self):
        result = analyze_email(
            "Here are the documents.",
            attachments=[self.archive] * 5
        )

        self.assertEqual(result["attachment_count"], 5)
        self.assertEqual(result["attachment_risk_score"], 15)
        self.assertEqual(result["risk_score"], 15)


    def test_highest_attachment_risk_selected(self):
        result = analyze_email(
            "Please review the files.",
            attachments=[
                self.pdf,
                self.fake_pdf,
                self.archive
            ]
        )

        self.assertEqual(result["attachment_count"], 3)

        self.assertEqual(
            result["suspicious_attachment_count"],
            2
        )

        self.assertEqual(result["attachment_risk_score"], 90)


    def test_combined_phishing_indicators(self):
        result = analyze_email(
            "Urgent! Please enter your password.",
            attachments=[self.exe]
        )

        self.assertEqual(result["risk_score"], 85)


    def test_overall_risk_capped_at_100(self):
        result = analyze_email(
            "Urgent! Act now! Enter your password.",
            attachments=[self.fake_pdf]
        )

        self.assertEqual(result["risk_score"], 100)


    def test_macro_medium_risk(self):
        result = analyze_email(
            "Please review the spreadsheet.",
            attachments=[self.macro]
        )

        self.assertEqual(result["risk_score"], 35)
        self.assertEqual(result["risk_level"], "Medium Risk")


    def test_attachment_score_validation(self):
        self.assertEqual(
            calculate_attachment_risk(None),
            0
        )

        self.assertEqual(
            calculate_attachment_risk(
                [{"risk_score": -20}]
            ),
            0
        )

        self.assertEqual(
            calculate_attachment_risk(
                [{"risk_score": 150}]
            ),
            100
        )

        self.assertEqual(
            calculate_attachment_risk(
                [{"risk_score": "90"}]
            ),
            0
        )


if __name__ == "__main__":
    unittest.main()
