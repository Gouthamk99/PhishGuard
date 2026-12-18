
import unittest

from analyzer import (
    extract_email_headers,
    extract_email_address,
    extract_email_domain,
    detect_reply_to_mismatch,
    detect_suspicious_sender_domain,
    detect_domain_impersonation,
    calculate_risk_score,
    analyze_email
)


class TestAdvancedDetection(unittest.TestCase):

    # 1. Valid email headers

    def test_valid_headers(self):
        text = (
            "From: Support <help@company.example>\n"
            "Reply-To: reply@company.example\n"
            "Subject: Meeting\n\n"
            "Hello."
        )

        headers = extract_email_headers(text)

        self.assertEqual(headers["subject"], "Meeting")
        self.assertEqual(
            extract_email_address(headers["from"]),
            "help@company.example"
        )

    # 2. Body-only email compatibility

    def test_body_only_email(self):
        headers = extract_email_headers(
            "Hello, our meeting is tomorrow."
        )

        self.assertTrue(
            all(value == "" for value in headers.values())
        )

    # 3. Duplicate sender headers

    def test_duplicate_sender(self):
        text = (
            "From: first@company.example\n"
            "From: second@other.example\n\n"
            "Hello."
        )

        self.assertEqual(
            extract_email_headers(text)["from"], ""
        )

    # 4. Malformed header block

    def test_malformed_header_block(self):
        text = (
            "From: help@company.example\n"
            "Invalid header line\n\n"
            "Hello."
        )

        self.assertEqual(
            extract_email_headers(text)["from"], ""
        )

    # 5. Multiple sender addresses

    def test_multiple_sender_addresses(self):
        text = (
            "From: first@company.example, "
            "second@other.example\n\n"
            "Hello."
        )

        self.assertEqual(
            extract_email_headers(text)["from"], ""
        )

    # 6. Headers embedded in the body

    def test_body_header_not_extracted(self):
        text = (
            "Hello customer.\n\n"
            "From: fake@other.example\n"
            "Subject: Verification\n\n"
            "Message content."
        )

        self.assertEqual(
            extract_email_headers(text)["from"], ""
        )

    # 7. Missing header separator

    def test_missing_header_separator(self):
        text = "From: help@company.example"

        self.assertEqual(
            extract_email_headers(text)["from"], ""
        )

    # 8. Windows CRLF line endings

    def test_crlf_headers(self):
        text = (
            "From: help@company.example\r\n"
            "Subject: Meeting\r\n\r\n"
            "Hello."
        )

        self.assertEqual(
            extract_email_headers(text)["from"],
            "help@company.example"
        )

    # 9. Address normalization

    def test_address_normalization(self):
        self.assertEqual(
            extract_email_address(
                "Support <HELP@COMPANY.EXAMPLE>"
            ),
            "help@company.example"
        )

    # 10. Invalid domains

    def test_invalid_domains(self):
        addresses = [
            "invalid",
            "user@",
            "@company.example",
            "user@@company.example",
            "user@bad..example",
            "user@-bad.example",
            "user@bad-.example",
            "user@bad_domain.example"
        ]

        for address in addresses:
            with self.subTest(address=address):
                self.assertEqual(
                    extract_email_domain(address), ""
                )

    # 11. Reply-To mismatch

    def test_reply_to_mismatch(self):
        headers = {
            "from": "help@company.example",
            "reply_to": "verify@other.example"
        }

        self.assertTrue(
            detect_reply_to_mismatch(headers)
        )

    # 12. Matching domains

    def test_matching_domains(self):
        headers = {
            "from": "help@company.example",
            "reply_to": "support@company.example"
        }

        self.assertFalse(
            detect_reply_to_mismatch(headers)
        )

    # 13. Missing Reply-To

    def test_missing_reply_to(self):
        headers = {
            "from": "help@company.example",
            "reply_to": ""
        }

        self.assertFalse(
            detect_reply_to_mismatch(headers)
        )

    # 14. IP-based sender domain

    def test_ip_sender_domain(self):
        flags = detect_suspicious_sender_domain(
            "192.0.2.10"
        )

        self.assertIn(
            "IP-based sender domain", flags
        )

    # 15. Punycode correction

    def test_punycode_detection(self):
        flags = detect_suspicious_sender_domain(
            "xn--example-9za.example"
        )

        self.assertIn(
            "Punycode sender domain", flags
        )

        self.assertNotIn(
            "Excessive hyphens in sender domain",
            flags
        )

    # 16. Excessive hyphens

    def test_excessive_hyphens(self):
        flags = detect_suspicious_sender_domain(
            "customer-service-help-desk.example"
        )

        self.assertIn(
            "Excessive hyphens in sender domain",
            flags
        )

    # 17. Suspicious keywords

    def test_suspicious_keywords(self):
        flags = detect_suspicious_sender_domain(
            "secure-login-verify.example"
        )

        self.assertIn(
            "Multiple suspicious keywords in sender domain",
            flags
        )

    # 18. Trusted domain

    def test_trusted_domain(self):
        self.assertEqual(
            detect_domain_impersonation("paypal.com"),
            []
        )

    # 19. Trusted subdomain

    def test_trusted_subdomain(self):
        self.assertEqual(
            detect_domain_impersonation(
                "support.paypal.com"
            ),
            []
        )

    # 20. Lookalike domain

    def test_lookalike_domain(self):
        self.assertIn(
            "Possible paypal domain impersonation",
            detect_domain_impersonation(
                "paypa1.example"
            )
        )

    # 21. Typosquatting

    def test_typosquatting(self):
        self.assertIn(
            "Possible paypal typosquatting",
            detect_domain_impersonation(
                "paypall.example"
            )
        )

    # 22. Deceptive subdomain

    def test_deceptive_subdomain(self):
        self.assertIn(
            "Possible paypal domain impersonation",
            detect_domain_impersonation(
                "paypal.com.example"
            )
        )

    # 23. Normal domain

    def test_normal_domain(self):
        self.assertEqual(
            detect_domain_impersonation(
                "company.example"
            ),
            []
        )

    # 24. Backward-compatible risk scoring

    def test_legacy_risk_scoring(self):
        score = calculate_risk_score(
            ["urgent"],
            ["password"],
            ["http://example.com"]
        )

        self.assertEqual(score, 45)

    # 25. Advanced risk scoring

    def test_advanced_risk_scoring(self):
        score = calculate_risk_score(
            [],
            [],
            [],
            True,
            ["flag1", "flag2", "flag3", "flag4"],
            ["impersonation"]
        )

        self.assertEqual(score, 85)

    # 26. Maximum risk score

    def test_risk_score_cap(self):
        score = calculate_risk_score(
            ["urgent"] * 20,
            ["password"] * 20,
            [],
            True
        )

        self.assertEqual(score, 100)

    # 27. Complete advanced phishing analysis

    def test_advanced_phishing_email(self):
        text = (
            "From: PayPal Support "
            "<support@paypa1.example>\n"
            "Reply-To: verify@other.example\n"
            "Subject: Urgent\n\n"
            "Please verify your account immediately "
            "and enter your password at "
            "http://paypa1.example/login"
        )

        result = analyze_email(text)

        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "High Risk")
        self.assertTrue(result["reply_to_mismatch"])
        self.assertTrue(result["impersonation_flags"])
        self.assertTrue(result["suspicious_urls"])

    # 28. Normal email regression

    def test_normal_email(self):
        result = analyze_email(
            "Hello, our meeting is tomorrow."
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low Risk")


if __name__ == "__main__":
    unittest.main()
