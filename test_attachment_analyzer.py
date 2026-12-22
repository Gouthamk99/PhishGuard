
import unittest

from attachment_analyzer import (
    normalize_filename,
    extract_extension,
    extract_all_extensions,
    build_attachment_metadata,
    detect_double_extension,
    detect_mime_mismatch,
    analyze_attachment
)


class TestAttachmentAnalyzer(unittest.TestCase):

    def test_normal_pdf(self):
        result = analyze_attachment(
            "invoice.pdf",
            "application/pdf"
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low Risk")
        self.assertFalse(result["is_suspicious"])


    def test_dangerous_executable(self):
        result = analyze_attachment(
            "setup.exe",
            "application/octet-stream"
        )

        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["risk_level"], "High Risk")

        self.assertIn(
            "Potentially dangerous file extension",
            result["findings"]
        )


    def test_uppercase_extension(self):
        result = analyze_attachment(
            "SETUP.EXE",
            "application/octet-stream"
        )

        self.assertEqual(result["extension"], ".exe")
        self.assertEqual(result["risk_score"], 60)


    def test_deceptive_double_extension(self):
        result = analyze_attachment(
            "invoice.pdf.exe",
            "application/octet-stream"
        )

        self.assertEqual(result["risk_score"], 90)

        self.assertIn(
            "Deceptive double file extension",
            result["findings"]
        )


    def test_legitimate_multiple_dots(self):
        result = analyze_attachment(
            "report.final.pdf",
            "application/pdf"
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertFalse(result["is_suspicious"])


    def test_macro_enabled_document(self):
        result = analyze_attachment(
            "salary.xlsm",
            "application/octet-stream"
        )

        self.assertEqual(result["risk_score"], 35)
        self.assertEqual(result["risk_level"], "Medium Risk")

        self.assertIn(
            "Macro-enabled document",
            result["findings"]
        )


    def test_archive_attachment(self):
        result = analyze_attachment(
            "documents.zip",
            "application/zip"
        )

        self.assertEqual(result["risk_score"], 15)

        self.assertIn(
            "Archive attachment requires caution",
            result["findings"]
        )


    def test_mime_type_mismatch(self):
        result = analyze_attachment(
            "invoice.pdf",
            "application/x-msdownload"
        )

        self.assertEqual(result["risk_score"], 30)

        self.assertIn(
            "File extension and MIME type mismatch",
            result["findings"]
        )


    def test_generic_mime_type(self):
        self.assertFalse(
            detect_mime_mismatch(
                ".pdf",
                "application/octet-stream"
            )
        )


    def test_mime_type_normalization(self):
        result = build_attachment_metadata(
            "document.txt",
            "TEXT/PLAIN; charset=UTF-8"
        )

        self.assertEqual(
            result["content_type"],
            "text/plain"
        )


    def test_missing_filename(self):
        result = analyze_attachment(
            "",
            "application/octet-stream"
        )

        self.assertTrue(result["filename_missing"])

        self.assertIn(
            "Attachment filename is missing",
            result["findings"]
        )


    def test_missing_extension(self):
        result = analyze_attachment(
            "README",
            "text/plain"
        )

        self.assertEqual(result["extension"], "")
        self.assertEqual(result["risk_score"], 10)

        self.assertIn(
            "Attachment has no file extension",
            result["findings"]
        )


    def test_long_filename(self):
        filename = "a" * 300 + ".pdf"

        result = analyze_attachment(
            filename,
            "application/pdf"
        )

        self.assertTrue(result["filename_too_long"])

        self.assertLessEqual(
            len(result["filename"]),
            255
        )

        self.assertIn(
            "Excessively long attachment filename",
            result["findings"]
        )


    def test_path_separator_detection(self):
        result = analyze_attachment(
            "../../invoice.pdf",
            "application/pdf"
        )

        self.assertIn(
            "Filename contains path separators",
            result["findings"]
        )


    def test_hidden_unicode_character(self):
        result = analyze_attachment(
            "invoice\u202e.pdf.exe",
            "application/octet-stream"
        )

        self.assertIn(
            "Filename contains hidden or control characters",
            result["findings"]
        )

        self.assertEqual(result["risk_score"], 100)


    def test_trailing_dots_and_spaces(self):
        result = analyze_attachment(
            "setup.exe. ",
            "application/octet-stream"
        )

        self.assertEqual(result["extension"], ".exe")

        self.assertIn(
            "Filename contains trailing dots or spaces",
            result["findings"]
        )


    def test_unicode_normalization(self):
        self.assertEqual(
            normalize_filename("invoice．pdf"),
            "invoice.pdf"
        )


    def test_extract_all_extensions(self):
        self.assertEqual(
            extract_all_extensions("invoice.pdf.exe"),
            [".pdf", ".exe"]
        )


    def test_double_extension_detection(self):
        self.assertTrue(
            detect_double_extension("invoice.pdf.exe")
        )

        self.assertFalse(
            detect_double_extension("report.final.pdf")
        )


    def test_invalid_filename_type(self):
        self.assertEqual(
            normalize_filename(None),
            ""
        )

        self.assertEqual(
            extract_extension(None),
            ""
        )


if __name__ == "__main__":
    unittest.main()
