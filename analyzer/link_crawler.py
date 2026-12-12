"""Depth-one, SSRF-safe internal subpage inspection for reachable parent sites."""
from __future__ import annotations

import ipaddress
import re
import time
from xml.etree import ElementTree as ET
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup

from analyzer.domain_checker import USER_AGENT, _checked_request, is_ssrf_risk
from analyzer.verdict import UNVERIFIED, page_verdict, unavailable_reason
from models.explainer import RiskExplainer

KEY_PAGES = ("login", "signin", "sign-in", "signup", "register", "account", "payment",
             "checkout", "pay", "billing", "cart", "contact", "about", "support")
# Match assignments and navigation calls. Equality checks and arrow functions do not navigate.
JS_REDIRECT = re.compile(
    r"(?<![\w$.])(?:(?:window|document)\s*\.\s*)?location\s*"
    r"(?:(?:\.\s*href\s*)?=(?![=>])|\.\s*(?:replace|assign)\s*\()"
)
MAX_LINKS = 30


def registered_domain(hostname: str) -> str | None:
    """Use the same public-suffix-aware parser as the URL feature extractor."""
    try:
        from analyzer.domain_checker import _EXTRACTOR
        ext = _EXTRACTOR((hostname or "").lower().rstrip("."))
        return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else None
    except Exception:
        return None


def _web_link(base: str, href: str) -> str | None:
    """Ignore malformed markup without losing the other links on the page."""
    try:
        absolute = urldefrag(urljoin(base, href)).url
        parsed = urlparse(absolute)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            return absolute
    except ValueError:
        pass
    return None


def _priority(url: str, anchor: str) -> tuple[int, str]:
    text = f"{url} {anchor}".lower()
    rank = next((index for index, term in enumerate(KEY_PAGES) if term in text), len(KEY_PAGES))
    return rank, url


def _robots_policy(origin: str) -> RobotFileParser | bool | None:
    """Read robots.txt safely; None means allowed by absence, False means fail closed."""
    robots_url = urljoin(origin, "/robots.txt")
    fetched = _checked_request(robots_url, max_redirects=0, max_bytes=128 * 1024)
    if not fetched.get("reachable") or fetched.get("status_code") != 200 or not fetched.get("body"):
        return None
    parser = RobotFileParser()
    parser.set_url(robots_url)
    parser.parse(fetched["body"].splitlines())
    return parser


def _red_flags(soup: BeautifulSoup, page_url: str) -> list[dict]:
    flags: list[dict] = []
    page_host = (urlparse(page_url).hostname or "").lower()
    page_registered = registered_domain(page_host)
    for form in soup.find_all("form"):
        action = _web_link(page_url, form.get("action") or page_url) or ""
        form_host = (urlparse(action).hostname or "").lower()
        form_registered = registered_domain(form_host)
        fields = " ".join([form.get("id", ""), form.get("name", ""), form.get_text(" ", strip=True)[:250]]).lower()
        has_password = form.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
        sensitive = has_password or any(term in fields for term in ("login", "sign in", "password", "payment", "checkout"))
        same_site = form_host == page_host or (page_registered and form_registered == page_registered)
        if sensitive and form_host and not same_site:
            flags.append({"code": "cross_domain_form", "severity": "high",
                          "detail": f"A credential or payment form submits to another domain ({form_host})."})
    for frame in soup.find_all("iframe"):
        style = (frame.get("style") or "").replace(" ", "").lower()
        hidden = (frame.has_attr("hidden") or frame.get("aria-hidden") == "true" or
                  "display:none" in style or "visibility:hidden" in style or
                  frame.get("width") == "0" or frame.get("height") == "0")
        if hidden:
            flags.append({"code": "hidden_iframe", "severity": "medium",
                          "detail": "The page contains an iframe hidden from the user."})
            break
    for script in soup.find_all("script"):
        source = script.get_text(" ", strip=True)
        if JS_REDIRECT.search(source):
            flags.append({"code": "javascript_redirect", "severity": "medium",
                          "detail": "Inline JavaScript contains a client-side location redirect."})
            break
    if soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}):
        flags.append({"code": "meta_refresh", "severity": "medium",
                      "detail": "The page contains a meta refresh redirect."})
    mismatch_found = False
    for anchor in soup.find_all("a", href=True):
        target = _web_link(page_url, anchor["href"])
        if not target:
            continue
        host = (urlparse(target).hostname or "").lower()
        try:
            ipaddress.ip_address(host.strip("[]"))
            flags.append({"code": "ip_based_link", "severity": "high",
                          "detail": "A page link points directly to an IP address."})
            break
        except ValueError:
            pass
        text = anchor.get_text(" ", strip=True).lower()
        match = re.search(r"(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})", text)
        if match and host and not mismatch_found and registered_domain(match.group(1)) != registered_domain(host):
            flags.append({"code": "anchor_href_mismatch", "severity": "medium",
                          "detail": "A link's visible domain text does not match its destination host."})
            mismatch_found = True
    return flags


def _inspect_subpage(url: str, parent_domain: str, parent_genuine: bool) -> dict:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    same = bool(parent_domain and registered_domain(host) == parent_domain)
    row = {"url": url, "final_url": None, "same_registered_domain": same,
           "https": parsed.scheme == "https", "tls_valid": None, "http_status": None,
           "reachable": False, "verdict": UNVERIFIED, "red_flags": [], "ml_verdict": None, "risk_score": None}
    if not same:
        return {**row, "reason": f"Third-party link to {host}. External pages are outside the crawl."}
    if is_ssrf_risk(host):
        return {**row, "reason": "A private or local destination was blocked."}

    # Do not follow subpage redirects past robots rules or the depth-one boundary.
    fetched = _checked_request(url, max_redirects=0)
    status = fetched.get("status_code")
    final_url = fetched.get("location") or fetched.get("url") or url
    row.update(final_url=final_url, http_status=status, reachable=bool(fetched.get("reachable")),
               tls_valid=fetched.get("tls_valid"),
               same_registered_domain=registered_domain(urlparse(final_url).hostname) == parent_domain)
    try:
        prediction = RiskExplainer.analyze_url(final_url)
    except Exception:
        prediction = {}
    row.update(ml_verdict=prediction.get("unified_verdict"), risk_score=prediction.get("hybrid_risk_score"))
    error = unavailable_reason(fetched)
    if error:
        row["verdict"], row["reason"] = page_verdict(prediction, [], unavailable=error)
        return row

    soup = BeautifulSoup(fetched["body"], "html.parser")
    flags = _red_flags(soup, final_url)
    gap = ""
    if not row["same_registered_domain"]:
        gap = "The destination is outside the parent domain."
    elif not row["https"] or not row["tls_valid"]:
        gap = "The page did not provide verified HTTPS."
    elif not parent_genuine:
        gap = "The parent site did not pass verification."
    verdict, reason = page_verdict(prediction, flags, verification_gap=gap)
    row.update(verdict=verdict, reason=reason, red_flags=flags)
    if row["same_registered_domain"] and status == 200 and "about" in parsed.path.lower():
        row["about_text"] = " ".join(p.get_text(" ", strip=True) for p in soup.select("p")[:8])[:2500]
    return row


def inspect_subpages(parent_url: str, parent_registered_domain: str | None,
                     parent_genuine: bool, homepage_html: str | None = None) -> dict:
    """Crawl up to 30 depth-one links, honoring robots.txt and not following scripts."""
    origin = urljoin(parent_url, "/")
    if homepage_html is None:
        fetched = _checked_request(parent_url)
        error = unavailable_reason(fetched)
        if error:
            return {"enabled": False, "message": error,
                    "checked_count": 0, "verified_count": 0, "flagged_count": 0, "total_count": 0, "links": []}
        homepage_html = fetched.get("body", "")
    soup = BeautifulSoup(homepage_html or "", "html.parser")
    robots = _robots_policy(origin)
    if robots is False:
        return {"enabled": False, "message": "robots.txt could not be safely checked; subpage crawling was stopped.",
                "checked_count": 0, "verified_count": 0, "flagged_count": 0, "total_count": 0, "links": []}
    internal: dict[str, str] = {}
    external: dict[str, str] = {}
    for anchor in soup.find_all("a", href=True):
        text = anchor.get_text(" ", strip=True)
        href = anchor.get("href", "").strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        absolute = _web_link(parent_url, href)
        if not absolute or absolute == parent_url:
            continue
        parsed = urlparse(absolute)
        try:
            if parsed.username is not None or parsed.port not in (None, 80, 443):
                continue
        except ValueError:
            continue
        host = parsed.hostname.lower()
        if is_ssrf_risk(host):
            continue
        registered = registered_domain(host)
        if registered == parent_registered_domain:
            internal.setdefault(absolute, text)
        else:
            external.setdefault(absolute, text)
    policies = {origin: robots}
    def allowed(url):
        try:
            parsed = urlparse(url)
            if (parsed.scheme not in {"https", "http"} or not parent_registered_domain or
                    registered_domain(parsed.hostname) != parent_registered_domain or
                    parsed.username is not None or parsed.port not in (None, 80, 443)):
                return False
            site = urljoin(url, "/")
            if site not in policies:
                policies[site] = _robots_policy(site)
            policy = policies[site]
            return policy is None or (policy is not False and policy.can_fetch(USER_AGENT, url))
        except ValueError:
            return False

    # Only homepage links are observations. Sitemap and conventional paths must
    # respond successfully before being listed. Never follow their redirects.
    candidates = list(sorted(internal, key=lambda u: _priority(u, internal[u])))
    # Footer links alone can fill the budget even when the actual menu needs JavaScript.
    script_menu = soup.find("script") is not None and not soup.select_one('nav a[href], [role="navigation"] a[href], .menu a[href]')
    if parent_registered_domain and (len(internal) < 5 or script_menu):
        mapped = []
        maps = [urljoin(origin, "/sitemap.xml")]
        for sitemap in maps:
            if not allowed(sitemap):
                continue
            time.sleep(0.12)
            response = _checked_request(sitemap, max_redirects=0, max_bytes=131072)
            xml = response.get("body", "")
            if response.get("status_code") != 200 or "<!DOCTYPE" in xml.upper():
                continue
            try:
                root = ET.fromstring(xml)
            except ET.ParseError:
                continue
            for loc in root.findall(".//{*}loc"):
                target = _web_link(sitemap, (loc.text or "").strip()) if loc.text else None
                if not target or target == parent_url or registered_domain(urlparse(target).hostname) != parent_registered_domain:
                    continue
                if root.tag.split("}")[-1] == "sitemapindex":
                    if len(maps) < 3 and target not in maps:
                        maps.append(target)
                elif len(mapped) < MAX_LINKS and target not in mapped:
                    mapped.append(target)
        candidates = mapped + candidates if script_menu else candidates + mapped
        candidates.extend(urljoin(origin, "/" + path) for path in (
            "login signin signup register account payment checkout contact about admissions "
            "academics placements departments support").split())
    else:
        # About text is useful for the summary but its request shares the same inspection budget.
        candidates.append(urljoin(origin, "/about"))
    results = []
    checked_count = 0
    about_text = ""
    for url in list(dict.fromkeys(candidates))[:MAX_LINKS]:
        if not allowed(url):
            if url in internal:
                results.append({"url": url, "verdict": UNVERIFIED, "same_registered_domain": True,
                                "reason": "The site's robots.txt disallows inspection of this page."})
            continue
        time.sleep(0.12)
        checked_count += 1
        row = _inspect_subpage(url, parent_registered_domain, parent_genuine)
        if url not in internal and not 200 <= (row.get("http_status") or 0) < 400:
            continue
        text = row.pop("about_text", "")
        about_text = about_text or text
        if url not in internal and any(r.get("final_url") == row.get("final_url") for r in results):
            continue
        results.append(row)
    internal_found = len(results)
    slots = max(0, MAX_LINKS - len(results))
    for url, _text in sorted(external.items(), key=lambda pair: _priority(pair[0], pair[1]))[:slots]:
        results.append({"url": url, "final_url": None, "same_registered_domain": False,
                        "https": url.startswith("https://"), "tls_valid": None, "http_status": None,
                        "reachable": None, "verdict": UNVERIFIED,
                        "reason": f"Third-party link to {urlparse(url).hostname}. External pages are outside the crawl.",
                        "red_flags": [], "ml_verdict": None, "risk_score": None})
    for row in results:
        row["domain"] = registered_domain(urlparse(row.get("final_url") or row["url"]).hostname)
    verified = sum(result["verdict"] == "Likely safe" for result in results)
    flagged = sum(row["verdict"] in {"Suspicious", "High risk"} for row in results)
    return {"enabled": True,
            "about_text": about_text,
            "message": (("Few links found; the site may build its menu with JavaScript. " if internal_found < 5 else "")
                        + f"Checked {checked_count} internal addresses. {verified} passed, {flagged} flagged."),
            "checked_count": checked_count, "verified_count": verified, "flagged_count": flagged, "total_count": len(results),
            "links": results}

