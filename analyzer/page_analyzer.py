"""
Isolated Webpage Analysis Engine (Optional Extension)
Performs safe, restricted, and isolated inspection of live webpage signals without executing client-side scripts.

Safety Protections:
- Hard 2.5s network timeout
- SSRF prevention (blocks private/loopback/metadata addresses)
- Enforced maximum redirect cap (3 hops)
- Maximum byte read limit (500 KB)
- No JavaScript execution, cookie sandbox, no rendering engine
- Graceful degradation when host is offline or unreachable
"""

import ipaddress
import re
import socket
from typing import Dict, Any, List, Optional
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

from features.extractor import is_official_domain

MAX_REDIRECTS = 3

PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

SAFE_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko; SecurityAuditEngine/1.0)",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5"
}

def _ip_is_blocked(ip: "ipaddress._BaseAddress") -> bool:
    """True for anything that is not a normal public address (loopback, private, link-local, CGNAT,
    multicast, unspecified, reserved, IPv4-mapped IPv6 of those, ...)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip in net for net in PRIVATE_NETWORKS):
        return True
    return not ip.is_global


def is_ssrf_risk(hostname: str) -> bool:
    """Blocks localhost names and IP literals that are not public addresses."""
    clean_host = hostname.strip().strip("[]").lower().rstrip(".")
    if clean_host.count(":") <= 1:          # plain host or host:port (an IPv6 literal has several colons)
        clean_host = clean_host.split(":")[0]
    if clean_host in ("localhost", "metadata.google.internal", "metadata") or clean_host.endswith((".localhost", ".internal", ".local")):
        return True
    try:
        return _ip_is_blocked(ipaddress.ip_address(clean_host))
    except ValueError:
        return False                         # a named domain: checked after DNS resolution


def resolves_to_blocked_address(hostname: str) -> Optional[bool]:
    """Resolves the name and reports whether ANY answer is a non-public address.
    Returns None if the name cannot be resolved."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return None
    for info in infos:
        try:
            if _ip_is_blocked(ipaddress.ip_address(info[4][0])):
                return True
        except ValueError:
            return True
    return False


def _blocked_result(message: str) -> Dict[str, Any]:
    return {"status": "blocked", "message": message, "findings": []}


def _fetch_with_safe_redirects(url: str):
    """GET with every hop validated (scheme, literal IP, DNS answers) before it is requested.
    Returns (response, hops). Raises ValueError with a user-facing message when a hop is not allowed.

    Residual risk: DNS can change between our lookup and the connection (rebinding). Run this service
    without access to internal networks if that matters for your deployment."""
    session = requests.Session()
    session.trust_env = False                # ignore proxy env vars for the sandbox fetch
    hops: List[str] = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only http and https addresses can be inspected.")
        host = (parsed.hostname or "").lower()
        if not host or is_ssrf_risk(host):
            raise ValueError("Sandbox policy: requests to internal or loopback network targets are prohibited.")
        blocked = resolves_to_blocked_address(host)
        if blocked:
            raise ValueError("Sandbox policy: that name resolves to an internal network address.")
        response = session.get(current, headers=SAFE_HEADERS, timeout=2.5, allow_redirects=False,
                               stream=True, verify=True)
        if response.is_redirect and response.headers.get("Location"):
            hops.append(current)
            response.close()
            current = urljoin(current, response.headers["Location"])
            continue
        return response, hops
    raise ValueError("Too many redirects (more than %d)." % MAX_REDIRECTS)


def inspect_page_details(soup: BeautifulSoup, final_url: str, http_status: int, redirect_hops: int) -> dict:
    """Inspect the checked destination. A routine login or redirect carries no risk points."""
    host = urlparse(final_url).hostname or ""
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    passwords = soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
    findings = []
    # A title mentioning a product is common in articles and documentation.
    # Look for a service claiming another brand's identity on a credential page.
    brands = ("paypal", "apple", "microsoft", "google", "netflix", "amazon", "chase",
              "bank of america", "wells fargo", "steam", "coinbase")
    official = is_official_domain(host)
    for brand in brands if passwords else ():
        token = brand.replace(" ", "")
        if (re.search(r"\b" + re.escape(brand) + r"\b", title, re.I)
                and is_official_domain(host) != token and token not in host.split(".")):
            findings.append({"code": "brand_login_mismatch", "severity": "CRITICAL",
                             "title": "Brand and sign-in domain differ",
                             "detail": f"The password page names {brand.title()} in its title but is hosted on {host}."})
            break
    return {"status": "success", "message": "Page inspection completed.",
            "http_status": http_status, "final_url": final_url, "page_title": title or "(none)",
            "redirect_hops": redirect_hops, "has_password_input": bool(passwords), "findings": findings}


def inspect_live_page_isolated(url_str: str) -> Dict[str, Any]:
    """
    Safely inspects HTML document from target URL in an isolated sandbox.
    Returns findings including title-to-domain match, login inputs, and redirect chains.
    """
    url = url_str.strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.netloc.split(":")[0].lower()
    except Exception:
        return {
            "status": "error",
            "message": "Malformed URL prevented live sandbox fetch.",
            "findings": []
        }

    if is_ssrf_risk(hostname):
        return _blocked_result("Sandbox Policy: Requests to internal/loopback network targets are strictly prohibited.")

    try:
        try:
            response, hops = _fetch_with_safe_redirects(url)
        except ValueError as exc:
            return _blocked_result(str(exc))

        try:
            status = response.status_code
            if not 200 <= status < 300:
                return {"status": "unavailable", "message": f"HTTP {status}.", "findings": []}
            media_type = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
            if media_type not in {"text/html", "application/xhtml+xml"}:
                return {"status": "unavailable", "message": "The response was not HTML.", "findings": []}
            html = response.raw.read(500 * 1024, decode_content=True)
        finally:
            response.close()
        # Import here because the crawler uses the network policy defined above.
        from analyzer.link_crawler import _red_flags
        soup = BeautifulSoup(html, "html.parser")
        result = inspect_page_details(soup, response.url, status, len(hops))
        for flag in _red_flags(soup, response.url):
            result["findings"].append({**flag, "severity": flag["severity"].upper(),
                                       "title": flag["code"].replace("_", " ").capitalize()})
        return result

    except requests.exceptions.Timeout:
        return {
            "status": "unavailable",
            "message": "Live inspection unavailable: Target server timed out (>2.5s) in sandbox.",
            "findings": []
        }
    except requests.exceptions.ConnectionError:
        return {
            "status": "unavailable",
            "message": "Live inspection unavailable: DNS resolution failed or target host refused connection.",
            "findings": []
        }
    except Exception as e:
        return {
            "status": "unavailable",
            "message": f"Live inspection unavailable: {str(e)[:80]}.",
            "findings": []
        }
