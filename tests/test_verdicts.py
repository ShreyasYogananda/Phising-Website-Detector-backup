"""Exercise the live verdict policy without contacting the example hosts."""

from unittest.mock import Mock

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

import app
from analyzer import domain_checker, link_crawler
from analyzer.verdict import UNVERIFIED


HOME = "https://example.org/"
SAFE = {"unified_verdict": "Likely safe", "hybrid_risk_score": 12}
CREDENTIAL_FORM = '<form action="https://collect.example.net/"><input type="password"></form>'


def response(url=HOME, **changes):
    return {"url": url, "reachable": True, "status_code": 200, "content_type": "text/html; charset=utf-8",
            "tls_valid": True, "body": "<p>Welcome to the public library.</p>", "redirects": 0, **changes}


@pytest.fixture
def client(monkeypatch):
    # Keep real input parsing, final-domain checks, URL scoring and API serialization.
    monkeypatch.setattr(domain_checker, "resolve_host", lambda host: {"resolves": True, "blocked": False})
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(domain_checker, "suggest_alternatives", lambda host: [])
    monkeypatch.setattr(domain_checker, "_checked_request", lambda url: response(url))
    monkeypatch.setattr(app, "inspect_subpages", lambda *args: {"links": []})
    return TestClient(app.app)


def analyze(client, url=HOME, detailed=False):
    r = client.post("/api/analyze", json={"url": url, "enable_page_analysis": detailed})
    assert r.status_code == 200
    data = r.json()
    assert data["unified_verdict"] == data["parent_status"] == data["domain_check"]["parent_status"]
    assert data["reason"] and data["summary_statement"] == data["reason"]
    assert "body" not in (data["domain_check"]["http"] or {})
    return data


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500, 502, 503, 599])
def test_error_document_is_not_analyzed_as_the_requested_page(client, monkeypatch, status):
    # Even a login challenge on a server error page is not the requested resource.
    def fetch(url, **kwargs):
        return response(url, status_code=status, body=CREDENTIAL_FORM)
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(link_crawler, "_checked_request", fetch)
    crawl = Mock()
    monkeypatch.setattr(app, "inspect_subpages", crawl)
    data = analyze(client, detailed=True)
    row = link_crawler._inspect_subpage(HOME, "example.org", True)
    assert data["unified_verdict"] == row["verdict"] == UNVERIFIED
    assert f"HTTP {status}" in data["reason"] and f"HTTP {status}" in row["reason"]
    assert not data["red_flags"] and not row["red_flags"]
    crawl.assert_not_called()


@pytest.mark.parametrize("changes,reason", [
    ({"content_type": "application/pdf", "body": ""}, "application/pdf"),
    ({"content_type": "image/png"}, "image/png"),
    ({"body": "  "}, "empty page"),
    ({"reachable": False, "status_code": None, "error": "The website timed out."}, "timed out"),
    ({"reachable": False, "blocked": True, "error": "Private redirect blocked."}, "blocked"),
    ({"tls_valid": False}, "HTTPS"),
])
def test_missing_evidence_has_a_precise_reason(client, monkeypatch, changes, reason):
    def fetch(url, **kwargs):
        return response(url, **changes)
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(link_crawler, "_checked_request", fetch)
    single = analyze(client)
    batch = client.post("/api/batch", json={"urls": [HOME]}).json()["results"][0]
    row = link_crawler._inspect_subpage(HOME, "example.org", True)
    assert single["unified_verdict"] == row["verdict"] == batch["verdict"] == UNVERIFIED
    assert all(reason in item["reason"] for item in (single, row, batch))


@pytest.mark.parametrize("code", [
    "if (location.href == x) showMenu()",
    "if (window.location.href === x) showMenu()",
    "document.location == url",
    "window.location.href != url",
    "window.location.href !== x",
    "const where = location => location.href",
])
def test_comparisons_are_not_navigation(code):
    soup = BeautifulSoup(f"<script>{code}</script>", "html.parser")
    assert not link_crawler._red_flags(soup, HOME)


@pytest.mark.parametrize("code", [
    "location.href = next", "window.location = next", "document.location.href=next",
    "location.replace(next)", "window.location.assign(next)",
])
def test_actual_navigation_is_still_detected(code):
    soup = BeautifulSoup(f"<script>{code}</script>", "html.parser")
    assert [f["code"] for f in link_crawler._red_flags(soup, HOME)] == ["javascript_redirect"]


@pytest.mark.parametrize("html,expected,reason", [
    ('<iframe hidden></iframe><iframe hidden></iframe>', "Likely safe", "iframe"),
    ('<meta http-equiv="refresh" content="5">', "Likely safe", "meta refresh"),
    ('<script>location.href = next</script>', "Likely safe", "JavaScript"),
    ('<a href="https://example.com/">example.net</a>', "Likely safe", "visible domain"),
    ('<script>if (location.href == x) init()</script><iframe hidden></iframe>', "Likely safe", "iframe"),
    ('<iframe hidden></iframe><script>location.assign(next)</script>', "Suspicious", "2 distinct"),
    ('<meta http-equiv="refresh"><a href="/home">example.net</a>', "Suspicious", "2 distinct"),
    (CREDENTIAL_FORM, "High risk", "collect.example.net"),
    ('<a href="https://192.0.2.1/login">Login</a>', "High risk", "IP address"),
])
def test_same_content_policy_for_parent_batch_and_subpage(client, monkeypatch, html, expected, reason):
    def fetch(url, **kwargs):
        return response(url, body=html)
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(link_crawler, "_checked_request", fetch)
    monkeypatch.setattr(app.RiskExplainer, "analyze_url", lambda url: dict(SAFE))
    single = analyze(client, detailed=True)
    batch = client.post("/api/batch", json={"urls": [HOME]}).json()["results"][0]
    row = link_crawler._inspect_subpage(HOME, "example.org", True)
    assert single["unified_verdict"] == batch["verdict"] == row["verdict"] == expected
    assert single["reason"] == batch["reason"] == row["reason"]
    assert reason in single["reason"]
    if expected == "Likely safe":
        assert "Note:" in single["reason"]
    assert single["domain_check"]["legitimacy"]["verified_genuine"] == (expected == "Likely safe")


@pytest.mark.parametrize("score,verdict", [(48, "Suspicious"), (83, "High risk")])
def test_model_warning_survives_clean_page(client, monkeypatch, score, verdict):
    monkeypatch.setattr(app.RiskExplainer, "analyze_url",
                        lambda url: {"unified_verdict": verdict, "hybrid_risk_score": score})
    result = analyze(client)
    assert result["unified_verdict"] == verdict
    assert f"{score}/100" in result["reason"]


def test_redirect_is_judged_on_the_actual_login_destination(client, monkeypatch):
    target = "https://login.microsoftonline.com/common/oauth2/authorize"
    age = Mock(return_value=750)
    monkeypatch.setattr(domain_checker, "domain_age_days", age)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {"example.org": 3, "microsoftonline.com": 21})
    fetch = Mock(side_effect=lambda url: response(target, redirects=1, left_domain=True,
                 body='<title>Microsoft sign in</title><form><input type="password"></form>'))
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    data = analyze(client, detailed=True)
    assert data["unified_verdict"] == "Likely safe"
    assert data["url"] == target
    evidence = data["domain_check"]["legitimacy"]
    assert evidence["assessed_domain"] == "microsoftonline.com"
    assert evidence["tranco_rank"] == 21 and not evidence["same_registered_domain"]
    assert not evidence["hard_negative"] and not data["red_flags"]
    age.assert_called_once_with("microsoftonline.com")
    fetch.assert_called_once_with(HOME)


def test_redirect_to_phishing_keeps_real_url_detector_warning(client, monkeypatch):
    target = "https://apple-account-security-alert-resolution.top/signin/auth"
    monkeypatch.setattr(domain_checker, "_checked_request",
                        lambda url: response(target, left_domain=True, redirects=1))
    data = analyze(client)
    assert data["url"] == target and data["unified_verdict"] == "High risk"
    assert "65-point threshold" in data["reason"]


def test_optional_check_catches_false_brand_on_password_page(client, monkeypatch):
    monkeypatch.setattr(domain_checker, "_checked_request",
                        lambda url: response(url, body='<title>PayPal sign in</title><input type="password">'))
    data = analyze(client, detailed=True)
    assert data["unified_verdict"] == "High risk"
    assert "password page" in data["reason"] and "example.org" in data["reason"]


def test_dns_failure_and_private_input_have_a_visible_verdict(client, monkeypatch):
    monkeypatch.setattr(domain_checker, "resolve_host",
                        lambda host: {"resolves": False, "blocked": False, "error": "NXDOMAIN"})
    for url in (HOME, "https://localhost/"):
        data = analyze(client, url)
        assert data["prediction_skipped"] and data["unified_verdict"] == UNVERIFIED
        assert data["verdict_badge"] == "neutral" and data["reason"] == data["domain_check"]["message"]

def test_independent_url_danger_is_explained_even_on_a_blocked_page(client, monkeypatch):
    # A blocked page is unknown. Keep the independent URL warning in the explanation.
    def fetch(url, **kwargs):
        return response(url, status_code=403, body="Access denied")

    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(link_crawler, "_checked_request", fetch)
    target = "https://apple-account-security-alert-resolution.top/signin/auth"
    data = analyze(client, target)
    row = link_crawler._inspect_subpage(target, "apple-account-security-alert-resolution.top", True)
    assert data["unified_verdict"] == row["verdict"] == UNVERIFIED
    assert "HTTP 403" in data["reason"] and "Avoid entering credentials" in data["reason"]
    assert row["reason"] == data["reason"]


def test_age_does_not_alone_create_suspicion(client, monkeypatch):
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: 8)
    data = analyze(client)
    assert data["unified_verdict"] == UNVERIFIED and "8 days old" in data["reason"]
