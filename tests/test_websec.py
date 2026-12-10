from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import websec


class FakeResponse:
    def __init__(self, text: str, headers: dict | None = None, status_code: int = 200, url: str = "https://example.com/"):
        self.text = text
        self.headers = headers or {"Server": "nginx/1.24", "Content-Type": "text/html"}
        self.cookies = []
        self.status_code = status_code
        self.url = url


def test_clean_page_reports_only_header_findings():
    checker = websec.SecurityURLChecker(delay=0)
    resp = FakeResponse("<html><body><h1>Hello World</h1><a href='/about'>About</a></body></html>")
    vulns = checker.check_url_security("https://example.com/", response=resp)
    types = {v["type"] for v in vulns}
    assert types == {"missing_security_headers", "server_info_disclosure"}


def test_detects_vulns_forms_disclosure_and_tech():
    checker = websec.SecurityURLChecker(delay=0)
    html = (
        "<html><body>"
        "<p>SQL syntax error near 'SELECT'</p>"
        "<script>alert(1)</script>"
        "<p>mongodb://user:pass@db.internal/prod</p>"
        "<p>-----BEGIN RSA PRIVATE KEY-----</p>"
        "<form action='http://example.com/login' method='GET'><input type='password' name='pw'></form>"
        "<p>Contact sec@example.com from 192.168.1.42</p>"
        "<link href='/wp-content/themes/x/style.css?ver=6.4.2'>"
        "</body></html>"
    )
    resp = FakeResponse(html)
    vulns = checker.check_url_security("https://example.com/", response=resp)
    types = {v["type"] for v in vulns}
    assert {
        "sql_error_disclosure",
        "potential_xss_injection",
        "exposed_connection_string",
        "exposed_private_key",
        "form_security_issues",
        "email_disclosure",
        "internal_ip_disclosure",
        "wordpress_version_disclosure",
        "technology_detected",
    } <= types


def test_extract_links_single_pass():
    checker = websec.SecurityURLChecker(delay=0)
    html = (
        '<a href="/one#sec">1</a>'
        '<img src="https://example.com/img.png">'
        '<form action="/submit"></form>'
        '<a href="mailto:a@b.com">mail</a>'
        '<a href="https://other.org/x">ext</a>'
    )
    checker.session.get = lambda url, timeout=10: FakeResponse(html, status_code=200, url=url)
    links, _ = checker.extract_links_from_page("https://example.com/")
    assert links == {
        "https://example.com/one",
        "https://example.com/img.png",
        "https://example.com/submit",
    }
