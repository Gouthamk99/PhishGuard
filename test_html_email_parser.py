
import unittest

from html_email_parser import extract_html_content


class TestHTMLEmailParser(unittest.TestCase):

    def test_visible_text(self):

        result = extract_html_content(
            "<p>Hello World</p>"
        )

        self.assertEqual(
            result["text"], "Hello World"
        )

    def test_hidden_link_destination(self):

        result = extract_html_content(
            '<a href="https://paypa1.example/login">'
            'https://paypal.com</a>'
        )

        self.assertIn(
            "https://paypa1.example/login",
            result["urls"]
        )

        self.assertIn(
            "https://paypal.com", result["text"]
        )

    def test_script_ignored(self):

        result = extract_html_content(
            "<p>Hello</p>"
            "<script>alert('test')</script>"
        )

        self.assertNotIn(
            "alert", result["text"]
        )

    def test_style_ignored(self):

        result = extract_html_content(
            "<style>body {color:red}</style>"
            "<p>Hello</p>"
        )

        self.assertNotIn(
            "color:red", result["text"]
        )

    def test_javascript_url_ignored(self):

        result = extract_html_content(
            '<a href="javascript:alert(1)">Click</a>'
        )

        self.assertEqual(result["urls"], [])

    def test_data_url_ignored(self):

        result = extract_html_content(
            '<a href="data:text/html,test">Click</a>'
        )

        self.assertEqual(result["urls"], [])

    def test_duplicate_urls(self):

        result = extract_html_content(
            '<a href="https://example.com">One</a>'
            '<a href="https://example.com">Two</a>'
        )

        self.assertEqual(
            len(result["urls"]), 1
        )

    def test_html_entity_decoding(self):

        result = extract_html_content(
            '<a href="https://example.com?a=1&amp;b=2">'
            'Click</a>'
        )

        self.assertIn(
            "https://example.com?a=1&b=2",
            result["urls"]
        )

    def test_protocol_relative_url(self):

        result = extract_html_content(
            '<a href="//example.com/login">Click</a>'
        )

        self.assertIn(
            "https://example.com/login",
            result["urls"]
        )

    def test_form_action(self):

        result = extract_html_content(
            '<form action="https://example.com/submit">'
            '</form>'
        )

        self.assertIn(
            "https://example.com/submit",
            result["urls"]
        )

    def test_image_source(self):

        result = extract_html_content(
            '<img src="https://example.com/pixel">'
        )

        self.assertIn(
            "https://example.com/pixel",
            result["urls"]
        )

    def test_empty_html(self):

        result = extract_html_content("")

        self.assertEqual(result["text"], "")
        self.assertEqual(result["urls"], [])


if __name__ == "__main__":
    unittest.main()
