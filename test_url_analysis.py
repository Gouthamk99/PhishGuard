
import unittest

from analyzer import (
    normalize_url_hostname,
    analyze_single_url,
    analyze_urls,
    inspect_urls,
    analyze_email
)


class TestURLAnalysis(unittest.TestCase):

    def assertFinding(self, url, expected):
        result = analyze_single_url(url)
        self.assertTrue(result["is_suspicious"])
        self.assertIn(expected, result["findings"])

    # 1. Normal HTTPS URL
    def test_normal_https(self):
        result = analyze_single_url("https://example.com")
        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["findings"], [])

    # 2. HTTP detection
    def test_http(self):
        self.assertFinding(
            "http://example.com",
            "Unencrypted HTTP connection"
        )

    # 3. Hostname normalization
    def test_hostname_normalization(self):
        self.assertEqual(
            normalize_url_hostname("EXAMPLE.COM."),
            "example.com"
        )

    # 4. Deceptive userinfo
    def test_deceptive_userinfo(self):
        url = "https://paypal.com@other.example"
        result = analyze_single_url(url)

        self.assertEqual(
            result["hostname"], "other.example"
        )

        self.assertIn(
            "Potentially deceptive URL user information",
            result["findings"]
        )

    # 5. Embedded credentials
    def test_embedded_credentials(self):
        self.assertFinding(
            "https://user:secret@example.com",
            "Potentially deceptive URL user information"
        )

    # 6. Brand impersonation
    def test_brand_impersonation(self):
        self.assertFinding(
            "https://paypa1.example",
            "Possible paypal domain impersonation"
        )

    # 7. Typosquatting
    def test_typosquatting(self):
        self.assertFinding(
            "https://paypall.example",
            "Possible paypal typosquatting"
        )

    # 8. Deceptive subdomain
    def test_deceptive_subdomain(self):
        self.assertFinding(
            "https://paypal.com.example",
            "Possible paypal domain impersonation"
        )

    # 9. Trusted brand domain
    def test_trusted_brand(self):
        result = analyze_single_url("https://paypal.com")
        self.assertFalse(result["is_suspicious"])

    # 10. Trusted brand subdomain
    def test_trusted_subdomain(self):
        result = analyze_single_url(
            "https://support.paypal.com"
        )
        self.assertFalse(result["is_suspicious"])

    # 11. Non-standard port
    def test_non_standard_port(self):
        self.assertFinding(
            "https://example.com:8443",
            "Non-standard destination port: 8443"
        )

    # 12. Standard HTTPS port
    def test_standard_port(self):
        result = analyze_single_url(
            "https://example.com:443"
        )
        self.assertFalse(result["is_suspicious"])

    # 13. Invalid port
    def test_invalid_port(self):
        self.assertFinding(
            "https://example.com:99999",
            "Malformed or invalid URL"
        )

    # 14. IPv4 destination
    def test_ipv4_destination(self):
        self.assertFinding(
            "https://192.0.2.10",
            "IP-based URL destination"
        )

    # 15. IPv6 destination
    def test_ipv6_destination(self):
        self.assertFinding(
            "https://[2001:db8::1]",
            "IP-based URL destination"
        )

    # 16. URL shortener
    def test_url_shortener(self):
        self.assertFinding(
            "https://bit.ly/demo",
            "URL shortening service detected"
        )

    # 17. False shortener match
    def test_false_shortener_match(self):
        result = analyze_single_url(
            "https://bit.ly.example"
        )
        self.assertNotIn(
            "URL shortening service detected",
            result["findings"]
        )

    # 18. Punycode detection
    def test_punycode(self):
        self.assertFinding(
            "https://xn--example-9za.example",
            "Punycode URL hostname detected"
        )

    # 19. Double encoding
    def test_double_encoding(self):
        self.assertFinding(
            "https://example.com/%2561",
            "Potential double URL encoding"
        )

    # 20. Encoded control characters
    def test_encoded_control(self):
        self.assertFinding(
            "https://example.com/%0A",
            "Encoded control characters detected"
        )

    # 21. Encoded suspicious keyword
    def test_encoded_keyword(self):
        self.assertFinding(
            "https://example.com/%6Cogin",
            "Suspicious URL keywords: login"
        )

    # 22. Missing hostname
    def test_missing_hostname(self):
        self.assertFinding(
            "https://",
            "Malformed or invalid URL"
        )

    # 23. Excessive URL length
    def test_long_url(self):
        self.assertFinding(
            "https://example.com/" + "a" * 120,
            "Excessive URL length"
        )

    # 24. Invalid hostname
    def test_invalid_hostname(self):
        self.assertFinding(
            "https://bad..example",
            "Malformed or invalid URL"
        )

    # 25. Unsupported URL scheme
    def test_unsupported_scheme(self):
        self.assertFinding(
            "ftp://example.com",
            "Malformed or invalid URL"
        )

    # 26. Ambiguous backslash
    def test_backslash(self):
        self.assertFinding(
            "https://example.com/path\\file",
            "Ambiguous backslash in URL"
        )

    # 27. Duplicate URL handling
    def test_duplicate_urls(self):
        urls = [
            "http://example.com",
            "http://example.com",
            "https://example.com"
        ]

        results = analyze_urls(urls)

        self.assertEqual(len(results), 2)

    # 28. Backward compatibility
    def test_inspect_urls_compatibility(self):
        urls = [
            "https://example.com",
            "http://example.com"
        ]

        self.assertEqual(
            inspect_urls(urls),
            ["http://example.com"]
        )

    # 29. Multiple findings in one URL
    def test_multiple_findings(self):
        result = analyze_single_url(
            "http://paypa1.example:8443/login"
        )

        self.assertGreaterEqual(
            len(result["findings"]), 4
        )

    # 30. Risk scoring without double counting
    def test_url_risk_scoring(self):
        result = analyze_email(
            "Visit http://paypa1.example:8443/login"
        )

        self.assertEqual(result["risk_score"], 20)
        self.assertEqual(
            len(result["suspicious_urls"]), 1
        )

    # 31. Repeated URL risk scoring
    def test_repeated_url_risk(self):
        result = analyze_email(
            "http://example.com http://example.com"
        )

        self.assertEqual(result["risk_score"], 20)

    # 32. Complete email integration
    def test_email_integration(self):
        result = analyze_email(
            "Please verify your account immediately "
            "at https://paypa1.example/login"
        )

        self.assertIn("url_analysis", result)
        self.assertEqual(len(result["url_analysis"]), 1)

        self.assertTrue(
            result["url_analysis"][0]["is_suspicious"]
        )

        self.assertIn(
            "Possible paypal domain impersonation",
            result["url_analysis"][0]["findings"]
        )

    # 33. Email without URLs
    def test_email_without_urls(self):
        result = analyze_email(
            "Our meeting is tomorrow."
        )

        self.assertEqual(result["url_analysis"], [])
        self.assertEqual(result["risk_score"], 0)



class TestURLReportIntegration(unittest.TestCase):

    def setUp(self):
        from app import app

        self.client = app.test_client()

        self.email = (
            "Visit http://paypa1.example:8443/login"
        )

    def get_analysis_response(self):

        return self.client.post(
            "/analyze",
            data={"email_text": self.email}
        )

    # 34. URL findings displayed in browser.
    def test_web_url_findings(self):

        response = self.get_analysis_response()

        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)

        self.assertIn(
            "Possible paypal domain impersonation",
            html
        )

        self.assertIn(
            "Non-standard destination port: 8443",
            html
        )

    # 35. Signed report contains URL findings.
    def test_signed_url_findings(self):

        from app import report_serializer
        from test_report_routes import ReportTokenParser

        response = self.get_analysis_response()

        parser = ReportTokenParser()

        parser.feed(response.get_data(as_text=True))

        self.assertTrue(parser.token)

        payload = report_serializer.loads(
            parser.token,
            max_age=600
        )

        self.assertIn("url_findings", payload)

        self.assertIn(
            "Possible paypal domain impersonation",
            payload["url_findings"][0]
        )

        self.assertNotIn("url_analysis", payload)

    # 36. PDF contains detailed URL findings.
    def test_pdf_url_findings(self):

        from io import BytesIO
        from pypdf import PdfReader
        from test_report_routes import ReportTokenParser

        response = self.get_analysis_response()

        parser = ReportTokenParser()

        parser.feed(response.get_data(as_text=True))

        self.assertTrue(parser.token)

        pdf_response = self.client.post(
            "/download-report",
            data={"report_token": parser.token}
        )

        self.assertEqual(
            pdf_response.status_code, 200
        )

        reader = PdfReader(
            BytesIO(pdf_response.data)
        )

        text = " ".join(
            page.extract_text() or ""
            for page in reader.pages
        )

        self.assertIn(
            "Possible paypal domain impersonation",
            text
        )

        self.assertIn(
            "Non-standard destination port: 8443",
            text
        )

    # 37. Normal URL produces no threat findings.
    def test_normal_url_web_response(self):

        response = self.client.post(
            "/analyze",
            data={
                "email_text":
                    "Visit https://example.com"
            }
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            "No suspicious URLs detected",
            response.get_data(as_text=True)
        )


if __name__ == "__main__":
    unittest.main()
