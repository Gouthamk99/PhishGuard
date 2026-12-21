
from html.parser import HTMLParser


class EmailHTMLParser(HTMLParser):

    def __init__(self):

        super().__init__(convert_charrefs=True)

        self.text_parts = []
        self.urls = []
        self.ignored_tags = []

    def handle_starttag(self, tag, attrs):

        tag = tag.lower()

        if tag in ("script", "style", "template"):
            self.ignored_tags.append(tag)
            return

        if self.ignored_tags:
            return

        attributes = dict(attrs)

        if tag in ("a", "area", "link"):
            self.add_url(attributes.get("href"))

        elif tag == "form":
            self.add_url(attributes.get("action"))

        elif tag in ("img", "iframe"):
            self.add_url(attributes.get("src"))

        if tag in (
            "p", "br", "div", "li",
            "tr", "section", "article"
        ):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):

        tag = tag.lower()

        if self.ignored_tags:

            if tag == self.ignored_tags[-1]:
                self.ignored_tags.pop()

            return

        if tag in ("p", "div", "li", "tr"):
            self.text_parts.append("\n")

    def handle_data(self, data):

        if not self.ignored_tags:
            self.text_parts.append(data)

    def add_url(self, value):

        if not value:
            return

        value = value.strip()

        if value.startswith("//"):
            value = "https:" + value

        if value.lower().startswith(
            ("http://", "https://")
        ):
            self.urls.append(value)

    def get_result(self):

        return {
            "text": "".join(
                self.text_parts
            ).strip(),

            "urls": list(
                dict.fromkeys(self.urls)
            )
        }


def extract_html_content(html_text):

    parser = EmailHTMLParser()

    parser.feed(html_text)
    parser.close()

    return parser.get_result()
