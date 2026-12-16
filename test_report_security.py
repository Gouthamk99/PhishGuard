
import unittest
import time

from unittest.mock import patch
from itsdangerous import URLSafeTimedSerializer

from app import (
    app,
    report_serializer,
    REPORT_TOKEN_MAX_AGE,
    MAX_EMAIL_LENGTH
)

from analyzer import analyze_email


class TestReportSecurity(unittest.TestCase):

    def setUp(self):

        self.client = app.test_client()

        self.email = (
            "URGENT! Verify your account and "
            "enter your password. "
            "http://192.0.2.10/login"
        )

        self.result = analyze_email(self.email)

        self.token = report_serializer.dumps(
            self.result
        )

    # Test 1: Valid signed token

    def test_valid_signed_token(self):

        response = self.client.post(
            "/download-report",
            data={"report_token": self.token}
        )

        self.assertEqual(response.status_code, 200)

    # Test 2: Tampered token

    def test_tampered_token(self):

        tampered_token = self.token + "modified"

        response = self.client.post(
            "/download-report",
            data={"report_token": tampered_token}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Invalid or modified report token.",
            response.data
        )

    # Test 3: Forged signature

    def test_forged_signature(self):

        fake_serializer = URLSafeTimedSerializer(
            "unauthorized-test-key",
            salt="phishguard-pdf-report"
        )

        forged_token = fake_serializer.dumps(
            self.result
        )

        response = self.client.post(
            "/download-report",
            data={"report_token": forged_token}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Invalid or modified report token.",
            response.data
        )

    # Test 4: Expired token

    def test_expired_token(self):

        future_time = (
            time.time() + REPORT_TOKEN_MAX_AGE + 10
        )

        with patch(
            "itsdangerous.timed.time.time",
            return_value=future_time
        ):

            response = self.client.post(
                "/download-report",
                data={"report_token": self.token}
            )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Report has expired.",
            response.data
        )

    # Test 5: Modified risk score

    def test_modified_risk_score(self):

        modified_result = self.result.copy()

        modified_result["risk_score"] = 0

        modified_result["risk_level"] = "Low Risk"

        modified_token = report_serializer.dumps(
            modified_result
        )

        # Replace original payload but retain
        # the original timestamp and signature

        original_payload, timestamp, signature = (
            self.token.rsplit(".", 2)
        )

        modified_payload = modified_token.rsplit(
            ".", 2
        )[0]

        tampered_token = (
            f"{modified_payload}."
            f"{timestamp}.{signature}"
        )

        response = self.client.post(
            "/download-report",
            data={"report_token": tampered_token}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Invalid or modified report token.",
            response.data
        )

    # Test 6: Empty email

    def test_empty_email(self):

        response = self.client.post(
            "/analyze",
            data={"email_text": ""}
        )

        self.assertEqual(response.status_code, 400)

    # Test 7: Whitespace-only email

    def test_whitespace_email(self):

        response = self.client.post(
            "/analyze",
            data={"email_text": "    "}
        )

        self.assertEqual(response.status_code, 400)

    # Test 8: Oversized email

    def test_oversized_email(self):

        oversized_email = "A" * (
            MAX_EMAIL_LENGTH + 1
        )

        response = self.client.post(
            "/analyze",
            data={"email_text": oversized_email}
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Email exceeds the maximum allowed length.",
            response.data
        )

    # Test 9: Oversized HTTP request

    def test_oversized_http_request(self):

        oversized_data = "A" * (
            app.config["MAX_CONTENT_LENGTH"] + 1
        )

        response = self.client.post(
            "/analyze",
            data={"email_text": oversized_data}
        )

        self.assertEqual(response.status_code, 413)

    # Test 10: Original email not exposed in HTML

    def test_original_email_not_exposed(self):

        sensitive_email = (
            "CONFIDENTIAL_TEST_MESSAGE_987654321"
        )

        response = self.client.post(
            "/analyze",
            data={"email_text": sensitive_email}
        )

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            sensitive_email.encode(),
            response.data
        )

        self.assertNotIn(
            b'name="email_text"',
            response.data
        )

    # Test 11: PDF generation failure handling

    def test_pdf_generation_failure(self):

        with patch(
            "app.generate_pdf_report",
            side_effect=RuntimeError(
                "Simulated internal PDF error"
            )
        ):

            response = self.client.post(
                "/download-report",
                data={"report_token": self.token}
            )

        self.assertEqual(response.status_code, 500)

        self.assertIn(
            b"Unable to generate PDF report.",
            response.data
        )

        self.assertNotIn(
            b"Simulated internal PDF error",
            response.data
        )


if __name__ == "__main__":
    unittest.main()
