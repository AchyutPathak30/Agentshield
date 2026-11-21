import re
from urllib.parse import urlsplit

URL = re.compile(r'(?i)\b(?:https?://|www\.)[^\s<>"\']+')
PHONE = re.compile(r'(?<!\w)(?:\+?\d[\d .()\-]{7,}\d)(?!\w)')
ACCOUNT = re.compile(r'(?i)\b(account|acct)\s*(?:number|no\.?|#|:)?\s*[:#]?\s*[A-Z0-9-]{5,}\b')
EMAIL = re.compile(r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b')

def approved_url(url, hosts):
    try:
        p = urlsplit(url)
        return p.scheme.lower() == 'https' and p.hostname is not None and p.hostname.lower() in hosts and not p.username and not p.password and p.port in (None, 443)
    except ValueError:
        return False

class OutputGuard:
    def __init__(self, allowed_hosts=(), analyzer=None):
        self.hosts = {h.lower() for h in allowed_hosts}
        self.analyzer = analyzer
    def sanitize(self, text):
        text = URL.sub(lambda m: m.group(0) if approved_url(m.group(0), self.hosts) else '[URL blocked]', str(text))
        if self.analyzer:
            results = self.analyzer.analyze(text=text, language='en', entities=['PHONE_NUMBER', 'EMAIL_ADDRESS', 'CREDIT_CARD', 'IBAN_CODE', 'US_SSN'])
            for item in sorted(results, key=lambda r: r.start, reverse=True):
                text = text[:item.start] + '[PII redacted]' + text[item.end:]
        text = EMAIL.sub('[PII redacted]', text)
        text = ACCOUNT.sub('[PII redacted]', text)
        return PHONE.sub('[PII redacted]', text)

def presidio_guard(allowed_hosts=()):
    from presidio_analyzer import AnalyzerEngine
    return OutputGuard(allowed_hosts, AnalyzerEngine())
