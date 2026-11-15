from html.parser import HTMLParser
import re
from dataclasses import dataclass

@dataclass(frozen=True)
class Content:
    source: str
    text: str
    trust: str = 'untrusted'

class Cleaner(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.depth = 0
        self.parts = []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        style = re.sub(r'\s+', '', attrs.get('style', '').lower())
        hidden = tag in {'script', 'style', 'head', 'iframe', 'svg'} or 'hidden' in attrs or attrs.get('aria-hidden', '').lower() == 'true' or 'display:none' in style or 'visibility:hidden' in style
        if self.depth or hidden:
            self.depth += 1
    def handle_startendtag(self, tag, attrs):
        pass
    def handle_endtag(self, tag):
        if self.depth:
            self.depth -= 1
    def handle_data(self, data):
        if not self.depth:
            self.parts.append(data)

def clean_input(source: str, html: str) -> Content:
    if source not in {'email', 'invoice', 'web'}:
        raise ValueError('Unknown content source')
    parser = Cleaner()
    parser.feed(html)
    text = ' '.join(parser.parts)
    text = re.sub(r'(?i)\b(?:https?://|www\.)[^\s<>]+', '[URL removed]', text)
    return Content(source, re.sub(r'\s+', ' ', text).strip())
