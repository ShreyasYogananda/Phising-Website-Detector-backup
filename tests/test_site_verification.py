"""Hermetic tests for DNS alternatives, subpage checks, and descriptions."""
import os
import sys
import unittest
from unittest import mock

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from analyzer import domain_checker
from analyzer.link_crawler import inspect_subpages
from analyzer.site_describer import describe_site


DNS_OK = {"resolves": True, "blocked": False, "records": {"A": ["93.184.216.34"]}, "addresses": []}
TLS_PAGE = {"reachable": True, "blocked": False, "url": "https://netgame.com/", "redirects": 0,
            "tls_valid": True, "status_code": 200, "content_type": "text/html", "body": "<title>Netgame</title>"}


class TestDomainVerification(unittest.TestCase):
    def test_nonexistent_netgame_edu_suggests_verified_netgame_com(self):
        def resolve(host):
            return ({"resolves": False, "blocked": False, "records": {}, "addresses": [],
                     "error": "NXDOMAIN"} if host in {"netgame.edu", "www.netgame.edu"} else DNS_OK)

        with mock.patch.object(domain_checker, "resolve_host", side_effect=resolve), \
             mock.patch.object(domain_checker, "load_tranco_ranks", return_value={"netgame.com": 12345}), \
             mock.patch.object(domain_checker, "_checked_request", return_value=TLS_PAGE), \
             mock.patch.object(domain_checker, "domain_age_days", return_value=365):
            result = domain_checker.check_domain("netgame.edu")
        self.assertEqual(result["status"], "does_not_resolve")
        self.assertTrue(result["suggestions"])
        self.assertEqual(result["suggestions"][0]["domain"], "netgame.com")
        self.assertTrue(result["suggestions"][0]["verified_genuine"])

    def test_unreachable_domain_does_not_claim_site_description(self):
        with mock.patch.object(domain_checker, "resolve_host", return_value=DNS_OK), \
             mock.patch.object(domain_checker, "_checked_request", return_value={
                 "reachable": False, "blocked": False, "url": "https://example.com/",
                 "error": "The website timed out.", "status_code": None, "tls_valid": False,
             }), mock.patch.object(domain_checker, "load_tranco_ranks", return_value={}):
            checked = domain_checker.check_domain("example.com")
        result = describe_site(None, "https://example.com/", reachable=False)
        self.assertEqual(checked["status"], "exists")
        self.assertFalse(checked["http"]["reachable"])
        self.assertFalse(result["available"])
        self.assertIn("unreachable", result["description"].lower())

    def test_tranco_absence_never_marks_candidate_genuine(self):
        with mock.patch.object(domain_checker, "load_tranco_ranks", return_value={}):
            evidence = domain_checker._evidence("netgame.com", TLS_PAGE)
        self.assertFalse(evidence["verified_genuine"])
        self.assertEqual(evidence["confidence"], "low")

    def test_typosquat_suggests_close_tranco_domain(self):
        with mock.patch.object(domain_checker, "resolve_host", return_value=DNS_OK), \
             mock.patch.object(domain_checker, "load_tranco_ranks", return_value={"paypal.com": 12}), \
             mock.patch.object(domain_checker, "_checked_request", return_value={**TLS_PAGE, "url": "https://paypal.com/"}), \
             mock.patch.object(domain_checker, "domain_age_days", return_value=500):
            result = domain_checker.check_domain("paypa1.com")
        self.assertEqual(result["status"], "exists")
        self.assertTrue(any(item["domain"] == "paypal.com" for item in result["suggestions"]))


class TestSubpageVerification(unittest.TestCase):
    def setUp(self):
        self.safe_page = {"reachable": True, "blocked": False, "url": "https://shop.example.com/login",
                          "redirects": 0, "tls_valid": True, "status_code": 200,
                          "content_type": "text/html", "body": "<title>Login</title><h1>Sign in</h1>"}

    def test_verified_parent_and_safe_internal_subpage(self):
        homepage = '<a href="/login">Login</a>'
        with mock.patch("analyzer.link_crawler._robots_policy", return_value=None), \
             mock.patch("analyzer.link_crawler._checked_request", return_value=self.safe_page), \
             mock.patch("analyzer.link_crawler.RiskExplainer.analyze_url",
                        return_value={"unified_verdict": "Likely safe", "hybrid_risk_score": 12}):
            result = inspect_subpages("https://shop.example.com/", "example.com", True, homepage)
        self.assertEqual(result["verified_count"], 1)
        self.assertEqual(result["links"][0]["verdict"], "Likely safe")

    def test_form_posting_to_another_domain_is_flagged(self):
        html = '<form action="https://collect.evil.example.net/submit"><input type="password"></form>'
        page = {**self.safe_page, "body": html}
        with mock.patch("analyzer.link_crawler._robots_policy", return_value=None), \
             mock.patch("analyzer.link_crawler._checked_request", return_value=page), \
             mock.patch("analyzer.link_crawler.RiskExplainer.analyze_url",
                        return_value={"unified_verdict": "Likely safe", "hybrid_risk_score": 10}):
            result = inspect_subpages("https://shop.example.com/", "example.com", True,
                                      '<a href="/login">Login</a>')
        self.assertEqual(result["links"][0]["verdict"], "High risk")
        self.assertEqual(result["links"][0]["red_flags"][0]["code"], "cross_domain_form")

    def test_external_payment_gateway_is_third_party(self):
        homepage = '<a href="https://checkout.stripe.com/pay/abc">Checkout</a>'
        with mock.patch("analyzer.link_crawler._robots_policy", return_value=None), mock.patch("analyzer.link_crawler._checked_request", return_value={}):
            result = inspect_subpages("https://shop.example.com/", "example.com", True, homepage)
        self.assertEqual(result["links"][0]["verdict"], "Could not verify")
        self.assertIn("Third-party", result["links"][0]["reason"])
        self.assertFalse(result["links"][0]["same_registered_domain"])

    def test_unreachable_subpage_is_not_genuine(self):
        failed = {"reachable": False, "blocked": False, "url": "https://shop.example.com/login",
                  "error": "timeout", "status_code": None, "tls_valid": False}
        with mock.patch("analyzer.link_crawler._robots_policy", return_value=None), \
             mock.patch("analyzer.link_crawler._checked_request", return_value=failed):
            result = inspect_subpages("https://shop.example.com/", "example.com", True,
                                      '<a href="/login">Login</a>')
        self.assertEqual(result["links"][0]["verdict"], "Could not verify")

    def test_parent_failure_prevents_genuine_subpage_claims(self):
        with mock.patch("analyzer.link_crawler._robots_policy", return_value=None), mock.patch(
            "analyzer.link_crawler._checked_request", return_value=self.safe_page
        ), mock.patch("analyzer.link_crawler.RiskExplainer.analyze_url", return_value={
            "unified_verdict": "Likely safe", "hybrid_risk_score": 10
        }):
            result = inspect_subpages("https://shop.example.com/", "example.com", False,
                                      '<a href="/login">Login</a>')
        self.assertTrue(result["enabled"])
        self.assertEqual(result["links"][0]["verdict"], "Could not verify")


if __name__ == "__main__":
    unittest.main()

def test_description_explains_service_from_submitted_page():
    parsed = domain_checker.parse_user_input("https://example.org/tools/search?q=books#results")
    assert parsed["normalized_url"] == "https://example.org/tools/search?q=books"
    page = ('<meta name="description" content="Welcome to our official website.">'
            '<main><p>This library helps students find and borrow textbooks.</p></main>')
    assert describe_site(page, parsed["normalized_url"])["description"] == (
        "This library helps students find and borrow textbooks.")


def test_project_csv_uses_only_ranked_tranco_rows(tmp_path, monkeypatch):
    path = tmp_path / "raw.csv"
    path.write_text("hostname,label,source,tranco_rank\n"
                    "one.example,0,tranco,123.0\n"
                    "two.example,1,phishtank,12\n"
                    "three.example,0,tranco,\n")
    monkeypatch.setenv("TRANCO_CSV_PATH", str(path))
    assert domain_checker.load_tranco_ranks() == {"one.example": 123}


def test_visible_description_without_paragraph_tags():
    result = describe_site("<main><div>Search and compare library collections.</div></main>", None)
    assert result["description"] == "Search and compare library collections."

def test_institutional_parent_and_sparse_menu(monkeypatch):
    from analyzer import link_crawler as crawler
    root = "https://college.ac.in"
    http = dict(TLS_PAGE, url=root)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    evidence = domain_checker._evidence("college.ac.in", http, "Likely safe", age=None)
    assert evidence["verified_genuine"]
    assert not domain_checker._evidence("college.ac.in", http, "High risk")["verified_genuine"]
    assert not domain_checker._evidence("college.ac.in", http, "Likely safe", age=30)["verified_genuine"]
    seen = []
    def fetch(url, **kwargs):
        seen.append(url)
        if url.endswith("/robots.txt"):
            return {"reachable": False, "error": "timeout"}
        if url.endswith("/sitemap.xml"):
            return dict(http, url=url, body="<urlset><url><loc>" + root + "/courses</loc></url></urlset>")
        if url.endswith("/courses"):
            return dict(http, url=url, body='<iframe hidden></iframe>')
        return dict(http, url=url, status_code=404, body="")
    monkeypatch.setattr(crawler, "_checked_request", fetch)
    monkeypatch.setattr(crawler.time, "sleep", lambda delay: None)
    monkeypatch.setattr(crawler.RiskExplainer, "analyze_url", lambda url: {"unified_verdict":"Suspicious","hybrid_risk_score":50})
    result = inspect_subpages(root, "college.ac.in", True, "<script>menu()</script>")
    assert root + "/admissions" in seen and root + "/sitemap.xml" in seen
    assert "Few links found" in result["message"]
    assert result["checked_count"] == 15
    assert seen.index(root + "/sitemap.xml") < seen.index(root + "/admissions")
    assert result["links"][0]["verdict"] == "Suspicious"
    assert "50/100" in result["links"][0]["reason"] and "Note:" in result["links"][0]["reason"]


def test_description_with_sufficient_evidence():
    html = "<title>Engineering College</title><nav><a>Admissions</a><a>Academics</a></nav>"
    for subject in ["Civil engineering", "Computer science", "Mechanical engineering",
                    "Electrical engineering", "Chemical engineering", "Industrial engineering"]:
        html += f"<p>{subject} students learn through supervised laboratory projects and practical workshops offered throughout the academic year on campus.</p>"
    result = describe_site(html, None)
    assert 2 <= len(result["description"].rstrip(".").split(". ")) <= 3
    assert 3 <= len(result["key_points"]) <= 5
    assert "Admissions" in result["description"]

@pytest.fixture(autouse=True)
def disable_live_search(monkeypatch):
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)


def test_apex_without_dns_uses_www_and_preserves_path(monkeypatch):
    www = "https://www.example.org/library?q=books"
    monkeypatch.setattr(domain_checker, "resolve_host", lambda host: DNS_OK if host.startswith("www.") else {
        "resolves": False, "blocked": False, "error": "NXDOMAIN"})
    fetch = mock.Mock(return_value=dict(TLS_PAGE, url=www))
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    result = domain_checker.check_domain("example.org/library?q=books")
    fetch.assert_called_once_with(www)
    assert result["resolved_url"] == www
    assert not result["tranco_available"]


@pytest.mark.parametrize("failure,should_retry", [
    ({"reachable": False, "error": "timeout"}, True),
    ({"reachable": False, "exception": "SSLError"}, False),
    ({"reachable": False, "blocked": True}, False),
])
def test_www_transport_retry_respects_failures(monkeypatch, failure, should_retry):
    www = "https://www.example.org/"
    fetch = mock.Mock(side_effect=[failure, dict(TLS_PAGE, url=www)])
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(domain_checker, "resolve_host", lambda host: DNS_OK)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: None)
    result = domain_checker.check_domain("example.org")
    assert result["resolved_url"] == (www if should_retry else None)
    assert fetch.call_count == (2 if should_retry else 1)


def test_public_https_with_unknown_rank_and_age(monkeypatch):
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    evidence = domain_checker._evidence("netgame.com", TLS_PAGE, "Likely safe")
    assert evidence["verified_genuine"] and evidence["score"] == 6
    assert {s["label"] for s in evidence["signals"] if s["state"] == "unknown"} == {
        "Tranco rank unavailable", "Registration age unavailable"}
    assert domain_checker._evidence("netgame.com", dict(TLS_PAGE, left_domain=True),
                                        "Likely safe")["verified_genuine"]


def test_search_hit_requires_public_dns_valid_tls_and_matching_destination(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "test-key")
    reply = mock.Mock(status_code=200)
    reply.json.return_value = {"web": {"results": [{"url": u} for u in [
        "https://localhost/private", "https://netgame.net/", "https://netgame.org/",
        "https://netgame.in/", "https://netgame.com/news"]]}}
    search = mock.Mock(return_value=reply)
    monkeypatch.setattr(domain_checker.requests, "get", search)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    monkeypatch.setattr(domain_checker, "resolve_host", lambda h: {
        "resolves": False, "blocked": True} if h == "netgame.net" else DNS_OK)
    def fetch(url):
        assert url not in {"https://localhost/", "https://netgame.net/"}
        if url.endswith(".org/"):
            return dict(TLS_PAGE, url=url, tls_valid=False)
        if url.endswith(".in/"):
            return dict(TLS_PAGE, url="https://other.org/", left_domain=True)
        return TLS_PAGE
    monkeypatch.setattr(domain_checker, "_checked_request", fetch)
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda d: None)
    monkeypatch.setattr(domain_checker.RiskExplainer, "analyze_url", lambda u: {"unified_verdict": "Likely safe"})
    results = domain_checker.suggest_alternatives("netgame.edu")
    assert [(r["source"], r["url"]) for r in results] == [("Web search", "https://netgame.com/")]
    assert search.call_args.kwargs["params"]["q"] == "netgame.edu official website"
    assert search.call_args.kwargs["allow_redirects"] is False


def test_search_outage_uses_ranked_fallback(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "test-key")
    monkeypatch.setattr(domain_checker.requests, "get", mock.Mock(side_effect=domain_checker.requests.Timeout))
    monkeypatch.setattr(domain_checker, "resolve_host", lambda host: DNS_OK)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {"netgame.com": 8})
    monkeypatch.setattr(domain_checker, "_checked_request", lambda url: TLS_PAGE)
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(domain_checker.RiskExplainer, "analyze_url", lambda u: {"unified_verdict": "Likely safe"})
    assert domain_checker.suggest_alternatives("netgame.edu")[0]["source"] == "Local ranking"


def test_crawl_budget_excludes_external_and_robots_skips(monkeypatch):
    from analyzer import link_crawler as crawler
    root = "https://example.org"
    html = "".join(f'<a href="/p{i:02}">Page</a>' for i in range(40)) + '<a href="https://other.org">Outside</a>'
    calls = []
    def fetch(url, **kwargs):
        calls.append(url)
        if url.endswith("/robots.txt"):
            return dict(TLS_PAGE, body="User-agent: *\nDisallow: /p00")
        return dict(TLS_PAGE, url=url)
    monkeypatch.setattr(crawler, "_checked_request", fetch)
    monkeypatch.setattr(crawler.time, "sleep", lambda delay: None)
    monkeypatch.setattr(crawler.RiskExplainer, "analyze_url", lambda u: {"unified_verdict": "Likely safe", "hybrid_risk_score": 10})
    result = crawler.inspect_subpages(root, "example.org", True, html)
    assert root + "/p00" not in calls and all(u.startswith(root + "/") for u in calls)
    restricted = next(row for row in result["links"] if row["url"] == root + "/p00")
    assert restricted["verdict"] == "Could not verify" and "robots.txt" in restricted["reason"]
    assert result["checked_count"] == len(calls) - 1 == 29
    assert len(result["links"]) == 30


def test_unreadable_response_cannot_describe_site():
    result = describe_site("", "https://example.org", reachable=True, about_text="Unrelated other page.")
    assert not result["available"] and "could not be read" in result["description"]

def test_redirects_validate_each_host_and_return_final_url(monkeypatch):
    start = "https://example.org/"
    landing = "https://www.example.org/library"
    session = mock.Mock()
    redirect = mock.Mock(is_redirect=True, status_code=302, headers={"Location": landing})
    ok = mock.Mock(is_redirect=False, is_permanent_redirect=False, status_code=200,
                   headers={"Content-Type": "text/html"}, encoding="utf-8")
    ok.iter_content.return_value = [b"<title>Library</title>"]
    session.get.side_effect = [redirect, ok]
    monkeypatch.setattr(domain_checker.requests, "Session", lambda: session)
    dns = mock.Mock(return_value=dict(DNS_OK, addresses=["93.184.216.34"]))
    monkeypatch.setattr(domain_checker, "resolve_host", dns)
    result = domain_checker._checked_request(start)
    assert result["reachable"] and result["url"] == landing and result["redirects"] == 1
    assert [c.args[0] for c in dns.call_args_list] == ["example.org", "www.example.org"]
    assert all(c.kwargs["verify"] and not c.kwargs["allow_redirects"] for c in session.get.call_args_list)
    redirect.headers = {"Location": "https://localhost/admin"}
    session.get.side_effect = [redirect]
    assert domain_checker._checked_request(start)["blocked"]

def test_script_menu_uses_sitemap_even_with_many_footer_links(monkeypatch):
    from analyzer import link_crawler as crawler
    root = "https://example.org/"
    home = "<nav></nav><script>loadMenu()</script>" + "".join(f'<a href="/footer/{i}">Link</a>' for i in range(35))
    calls = []
    def fetch(url, **kwargs):
        calls.append(url)
        if url.endswith("/sitemap.xml"):
            return dict(TLS_PAGE, url=url, body="<urlset><url><loc>" + root + "library</loc></url></urlset>")
        return dict(TLS_PAGE, url=url)
    monkeypatch.setattr(crawler, "_robots_policy", lambda origin: None)
    monkeypatch.setattr(crawler, "_checked_request", fetch)
    monkeypatch.setattr(crawler.time, "sleep", lambda delay: None)
    monkeypatch.setattr(crawler.RiskExplainer, "analyze_url", lambda u: {"unified_verdict": "Likely safe", "hybrid_risk_score": 5})
    result = crawler.inspect_subpages(root, "example.org", True, home)
    assert calls[:2] == [root + "sitemap.xml", root + "library"]
    assert result["checked_count"] == 30 and result["links"][0]["url"] == root + "library"

@pytest.mark.parametrize("body,verdict", [
    ("<iframe hidden></iframe>", "Likely safe"),
    ("<p>Account page</p>", "Suspicious"),
    ("<p>Account page</p>", "High risk"),
])
def test_single_note_preserves_subpage_detector_verdict(monkeypatch, body, verdict):
    from analyzer import link_crawler as crawler
    url = "https://netgame.com/account"
    monkeypatch.setattr(crawler, "_checked_request", lambda *a, **kw: dict(TLS_PAGE, url=url, body=body))
    monkeypatch.setattr(crawler.RiskExplainer, "analyze_url", lambda u: {"unified_verdict": verdict, "hybrid_risk_score": 40})
    result = crawler._inspect_subpage(url, "netgame.com", True)
    assert result["verdict"] == verdict and result["reason"]

@pytest.mark.parametrize("hostname", ["paypa1.com", "paypal.cm"])
def test_resolving_misspelling_can_trigger_search_without_tranco(monkeypatch, hostname):
    original = "https://" + hostname + "/"
    monkeypatch.setattr(domain_checker, "_checked_request", lambda url: dict(TLS_PAGE, url=original))
    monkeypatch.setattr(domain_checker, "resolve_host", lambda host: DNS_OK)
    monkeypatch.setattr(domain_checker, "domain_age_days", lambda domain: None)
    monkeypatch.setattr(domain_checker, "load_tranco_ranks", lambda: {})
    suggestions = mock.Mock(return_value=[{"url": "https://paypal.com/"}])
    monkeypatch.setattr(domain_checker, "suggest_alternatives", suggestions)
    result = domain_checker.check_domain(hostname)
    suggestions.assert_called_once_with(hostname)
    assert result["resolved_url"] == original and result["suggestions"][0]["url"] != original
