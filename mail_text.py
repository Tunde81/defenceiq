"""Plain-text alternative for HTML emails (standard library only).

Every transactional email should carry a text/plain part next to the HTML: it is what spam filters, text-only clients and
screen readers rely on. html_to_text() keeps the words, line structure and every link URL (a reset or verification link
must survive in the text version), drops <style>/<script>/<head>, and unescapes entities."""
import re
from html import unescape
from html.parser import HTMLParser

_BLOCK = {"p", "div", "br", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "section", "header", "footer",
          "blockquote", "hr", "center"}
_SKIP = {"style", "script", "head", "title"}


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.href, self.link_text = [], 0, None, []

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self.skip += 1
        elif tag == "a":
            self.href = dict(attrs).get("href")
            self.link_text = []
        elif tag == "li":
            self.out.append("\n- ")
        elif tag in _BLOCK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
        elif tag == "a":
            text = "".join(self.link_text).strip()
            href = (self.href or "").strip()
            if href and not href.startswith(("mailto:", "#", "javascript:")) and href != text:
                self.out.append(f" ({href})" if text else href)
            self.href = None
        elif tag in _BLOCK or tag in ("td", "th"):
            self.out.append("\n" if tag in _BLOCK else " ")

    def handle_data(self, data):
        if self.skip:
            return
        self.out.append(data)
        if self.href is not None:
            self.link_text.append(data)


def html_to_text(html: str) -> str:
    if not html:
        return ""
    p = _TextExtractor()
    p.feed(html)
    p.close()
    text = unescape("".join(p.out)).replace("\xa0", " ")
    lines = [re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in text.split("\n")]
    text = "\n".join(lines)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"
