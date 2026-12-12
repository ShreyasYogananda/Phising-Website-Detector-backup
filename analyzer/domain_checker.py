"""DNS/HTTPS existence checks and evidence-ranked alternative suggestions.

This module only contacts the hostname explicitly submitted by a user or a
candidate derived from that hostname. Every request is checked for SSRF before
the connection and each redirect is revalidated. A Tranco rank is evidence of
popularity, not proof that a page is safe.
"""
from __future__ import annotations

import concurrent.futures
import csv
from itertools import chain
import ipaddress
import os
import re
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import dns.exception
import dns.resolver
import requests
import tldextract

from features.extractor import URLExtractor
from models.explainer import RiskExplainer
from analyzer.page_analyzer import _ip_is_blocked, is_ssrf_risk

MAX_REDIRECTS = 3
MAX_BODY_BYTES = 512 * 1024
REQUEST_TIMEOUT = (2.5, 4.0)
USER_AGENT = "PhishGuardResearch/3.0 (+safe link verification; no scripts)"
COMMON_SUFFIXES = ("com", "org", "net", "in", "co", "io", "edu", "gov", "co.in", "ac.in")
TRUSTED_AGE_DAYS = 90
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
_TRANC0_CACHE: tuple[str, dict[str, int]] | None = None
_TRANC0_STEMS: dict[str, list[str]] | None = None
_TRANC0_STEMS_KEY: dict[str, int] | None = None
_TRANC0_LOCK = threading.Lock()
_WHOIS_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="whois-check")


def parse_user_input(value: str) -> dict[str, Any]:
    """Normalize a URL or bare hostname, rejecting malformed or unsafe targets."""
    raw = (value or "").strip()
    if not raw or len(raw) > 2048 or re.search(r"[\x00-\x1f\x7f]", raw):
        return {"valid": False, "message": "Enter a valid URL or domain (up to 2048 characters)."}
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
    except ValueError:
        return {"valid": False, "message": "The address contains an invalid hostname."}
    if parsed.scheme.lower() not in {"http", "https"}:
        return {"valid": False, "message": "Only http and https addresses can be checked."}
    if parsed.username is not None or parsed.password is not None:
        return {"valid": False, "message": "Addresses containing embedded credentials cannot be checked."}
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return {"valid": False, "message": "The address does not contain a hostname."}
    try:
        host = host.encode("idna").decode("ascii")
        port = parsed.port
    except (UnicodeError, ValueError):
        return {"valid": False, "message": "The hostname or port is malformed."}
    if port not in (None, 80, 443):
        return {"valid": False, "message": "Only standard HTTP and HTTPS ports can be checked."}
    if is_ssrf_risk(host):
        # A blocked target cannot be verified. Stop before DNS or page inspection.
        return {"valid": True, "hostname": host, "registered_domain": None,
                "normalized_url": raw, "blocked": True,
                "message": "Network checks were blocked for a local or non-public target."}
    try:
        ipaddress.ip_address(host)
        ip_literal = True
    except ValueError:
        ip_literal = False
    ext = _EXTRACTOR(host)
    registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else None
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    origin = urlunparse((parsed.scheme, authority, parsed.path or "/", parsed.params, parsed.query, ""))
    return {"valid": True, "hostname": host, "registered_domain": registered,
            "normalized_url": origin, "blocked": False, "ip_literal": ip_literal}


def resolve_host(hostname: str) -> dict[str, Any]:
    """Resolve common DNS record types and reject any private answer."""
    if is_ssrf_risk(hostname):
        return {"resolves": False, "blocked": True, "records": {}, "addresses": [],
                "error": "Local and non-public hosts are not looked up."}
    try:
        literal = ipaddress.ip_address(hostname)
        return {"resolves": True, "blocked": False, "records": {},
                "addresses": [str(literal)], "error": None, "ip_literal": True}
    except ValueError:
        pass
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 1.2
    resolver.lifetime = 2.5
    records: dict[str, list[str]] = {}
    addresses: set[str] = set()
    errors: list[str] = []
    for record_type in ("A", "AAAA", "CNAME", "NS"):
        try:
            answers = resolver.resolve(hostname, record_type, lifetime=2.5, search=False)
            records[record_type] = [answer.to_text().rstrip(".") for answer in answers]
            if record_type in {"A", "AAAA"}:
                addresses.update(records[record_type])
        except dns.resolver.NXDOMAIN:
            return {"resolves": False, "blocked": False, "records": {}, "addresses": [],
                    "error": "NXDOMAIN"}
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, OSError) as exc:
            errors.append(type(exc).__name__)
    if not records and not addresses:
        return {"resolves": False, "blocked": False, "records": {}, "addresses": [],
                "error": ", ".join(sorted(set(errors))) or "No DNS records found."}
    for address in addresses:
        try:
            if _ip_is_blocked(ipaddress.ip_address(address)):
                return {"resolves": False, "blocked": True, "records": records,
                        "addresses": sorted(addresses),
                        "error": "The hostname resolves to a non-public address."}
        except ValueError:
            return {"resolves": False, "blocked": True, "records": records,
                    "addresses": sorted(addresses), "error": "DNS returned an invalid address."}
    return {"resolves": True, "blocked": False, "records": records,
            "addresses": sorted(addresses), "error": None}


class _PinnedTLSAdapter(requests.adapters.HTTPAdapter):
    """Connect to the approved IP while checking the certificate for the DNS name."""
    def __init__(self, hostname):
        self.hostname = hostname
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **kwargs):
        super().init_poolmanager(connections, maxsize, block,
                                 assert_hostname=self.hostname, server_hostname=self.hostname, **kwargs)


def _checked_request(url: str, max_redirects: int = MAX_REDIRECTS,
                    max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any]:
    """Fetch a small HTTP response, validating scheme, DNS and every redirect."""
    current = url
    initial_site = _EXTRACTOR(urlparse(url).hostname or "").top_domain_under_public_suffix
    left_domain = False
    session = requests.Session()
    session.trust_env = False
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"}
    try:
        for hop in range(max_redirects + 1):
            parsed = urlparse(current)
            host = (parsed.hostname or "").lower()
            if (parsed.scheme not in {"http", "https"} or not host or is_ssrf_risk(host)
                    or parsed.username is not None or parsed.port not in (None, 80, 443)):
                return {"reachable": False, "blocked": True, "error": "Unsafe URL or redirect was blocked.",
                        "url": current, "redirects": hop, "tls_valid": False, "status_code": None,
                        "content_type": "", "body": ""}
            left_domain |= _EXTRACTOR(host).top_domain_under_public_suffix != initial_site
            dns_result = resolve_host(host)
            if not dns_result["resolves"]:
                return {"reachable": False, "blocked": dns_result["blocked"],
                        "error": dns_result["error"] or "Hostname does not resolve.", "url": current,
                        "redirects": hop, "tls_valid": False, "status_code": None,
                        "content_type": "", "body": ""}
            try:
                addresses = dns_result["addresses"]
                if not addresses:
                    raise requests.ConnectionError("No public address available")
                address = addresses[0]
                authority = f"[{address}]" if ":" in address else address
                if parsed.port:
                    authority += f":{parsed.port}"
                pinned = parsed._replace(netloc=authority).geturl()
                if parsed.scheme == "https":
                    session.mount("https://", _PinnedTLSAdapter(host))
                response = session.get(pinned, headers={**headers, "Host": parsed.netloc}, timeout=REQUEST_TIMEOUT,
                                       allow_redirects=False, stream=True, verify=True)
            except requests.exceptions.SSLError as exc:
                return {"reachable": False, "blocked": False, "error": "TLS certificate validation failed.",
                        "url": current, "redirects": hop, "tls_valid": False, "status_code": None,
                        "content_type": "", "body": "", "exception": type(exc).__name__}
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()
                if max_redirects == 0 and location:
                    return {"reachable": True, "url": current, "location": urljoin(current, location),
                            "status_code": response.status_code, "redirects": 1, "tls_valid": parsed.scheme == "https",
                            "content_type": "", "body": ""}
                if not location or hop >= max_redirects:
                    return {"reachable": False, "blocked": False, "error": "Too many or malformed redirects.",
                            "url": current, "redirects": hop + 1, "tls_valid": parsed.scheme == "https",
                            "status_code": None, "content_type": "", "body": ""}
                destination = urljoin(current, location)
                if parsed.scheme == "https" and urlparse(destination).scheme == "http":
                    return {"reachable": False, "blocked": True, "error": "HTTPS downgrade redirect blocked.",
                            "url": current, "status_code": response.status_code, "tls_valid": False}
                current = destination
                continue
            content_type = response.headers.get("Content-Type", "")
            body = bytearray()
            if content_type.lower().startswith("text/") or "xml" in content_type.lower() or not content_type:
                try:
                    for chunk in response.iter_content(chunk_size=16 * 1024):
                        if not chunk:
                            continue
                        body.extend(chunk[:max_bytes - len(body)])
                        if len(body) >= max_bytes:
                            break
                finally:
                    response.close()
            else:
                response.close()
            return {"reachable": True, "left_domain": left_domain, "blocked": False, "error": None, "url": current,
                    "redirects": hop, "tls_valid": parsed.scheme == "https",
                    "status_code": response.status_code, "content_type": content_type,
                    "body": bytes(body).decode(response.encoding or "utf-8", errors="replace")}
        return {"reachable": False, "blocked": False, "error": "Too many redirects.", "url": current,
                "redirects": max_redirects, "tls_valid": False, "status_code": None,
                "content_type": "", "body": ""}
    except (ValueError, UnicodeError):
        return {"reachable": False, "blocked": True, "error": "Malformed URL or redirect.",
                "url": current, "status_code": None, "tls_valid": False}
    except requests.exceptions.Timeout:
        return {"reachable": False, "blocked": False, "error": "The website timed out.",
                "url": current, "redirects": hop, "tls_valid": False, "status_code": None,
                "content_type": "", "body": ""}
    except requests.exceptions.RequestException as exc:
        return {"reachable": False, "blocked": False, "error": "The website could not be reached.",
                "url": current, "redirects": hop, "tls_valid": False, "status_code": None,
                "content_type": "", "body": "", "exception": type(exc).__name__}
    finally:
        session.close()


def _tranco_path() -> Path:
    configured = os.environ.get("TRANCO_CSV_PATH")
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / "data" / "tranco.csv"


def load_tranco_ranks() -> dict[str, int]:
    """Load a local Tranco CSV with rank,domain columns; do not download data."""
    global _TRANC0_CACHE, _TRANC0_STEMS
    path = _tranco_path()
    try:
        stamp = str(path.resolve()) + (f":{path.stat().st_mtime_ns}" if path.exists() else ":missing")
    except OSError:
        stamp = str(path) + ":unavailable"
    with _TRANC0_LOCK:
        if _TRANC0_CACHE and _TRANC0_CACHE[0] == stamp:
            return _TRANC0_CACHE[1]
        _TRANC0_STEMS = None
        ranks: dict[str, int] = {}
        if path.exists():
            try:
                with path.open("r", encoding="utf-8-sig", newline="") as handle:
                    reader = csv.reader(handle)
                    header = next(reader, [])
                    project_csv = {"hostname", "label", "source", "tranco_rank"}.issubset(header)
                    for row in reader if project_csv else chain([header], reader):
                        if project_csv:
                            fields = dict(zip(header, row))
                            if fields.get("label") != "0" or fields.get("source", "").lower() != "tranco":
                                continue
                            row = [fields.get("tranco_rank", ""), fields.get("hostname", "")]
                        if len(row) < 2:
                            continue
                        try:
                            rank = int(row[0].strip().removesuffix(".0"))
                        except ValueError:
                            continue
                        domain = row[1].strip().lower().rstrip(".")
                        if domain and rank > 0:
                            ranks[domain] = rank
            except OSError:
                ranks = {}
        _TRANC0_CACHE = (stamp, ranks)
        return ranks


def domain_age_days(domain: str) -> int | None:
    """Return age in days from WHOIS when available; timeout/failure is unknown."""
    try:
        import whois
    except ImportError:
        return None
    future = _WHOIS_POOL.submit(whois.whois, domain)
    try:
        record = future.result(timeout=2.5)
    except Exception:
        future.cancel()
        return None
    created = getattr(record, "creation_date", None)
    if isinstance(created, list):
        created = min((date for date in created if date), default=None)
    if not created:
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days)


INSTITUTIONAL = (".ac.in", ".edu", ".edu.in", ".gov.in", ".gov", ".ac.uk", ".edu.au")


def _evidence(domain, http, hybrid=None, *, age=None):
    """Six points indicate strong evidence. Unknown observations contribute zero."""
    host = urlparse(http.get("url") or "").hostname or ""
    destination = _EXTRACTOR(host).top_domain_under_public_suffix
    same = bool(domain and destination == domain and not http.get("left_domain"))
    # Trust must be established for the landing site, including its own age and rank.
    assessed_domain = destination or domain
    rank = load_tranco_ranks().get(assessed_domain)
    status = http.get("status_code")
    ok = 200 <= (status or 0) < 300
    tls = http.get("tls_valid") and bool(destination)
    institutional = bool(assessed_domain and assessed_domain.endswith(INSTITUTIONAL))
    try:
        ipaddress.ip_address(host or domain)
        literal = True
    except ValueError:
        literal = False
    invalid_tls = http.get("exception") == "SSLError" or http.get("tls_failed")
    veto = bool(literal or http.get("blocked") or invalid_tls
                or hybrid == "High risk" or (age is not None and age < TRUSTED_AGE_DAYS))
    signals = []
    def add(label, observed, weight):
        state = "unknown" if observed is None else ("pass" if observed else "fail")
        signals.append({"label": label, "state": state, "points": weight if observed else 0})
    add("Valid TLS on the destination domain", False if invalid_tls else tls if status else None, 3)
    add(f"HTTP response {status or 'unavailable'}", ok if status else None, 1)
    add("Domain hostname rather than IP", not literal, 0)
    add(f"Tranco rank {rank or 'unavailable'}", True if rank else None, 3)
    add(f"Registration age: {age} days" if age is not None else "Registration age unavailable",
        age >= TRUSTED_AGE_DAYS if age is not None else None, 2)
    add("Institutional suffix", institutional, 2)
    add("URL score below the warning threshold", hybrid == "Likely safe" if hybrid else None, 2)
    score = sum(signal["points"] for signal in signals)
    verified = bool(score >= 6 and tls and ok and not veto and hybrid == "Likely safe")
    return {"verified_genuine": verified, "confidence": "high" if verified else
            "medium" if score >= 5 and not veto else "low", "score": score, "hard_negative": veto,
            "tranco_rank": rank, "domain_age_days": age, "same_registered_domain": same,
            "assessed_domain": assessed_domain,
            "signals": signals, "reasons": [s["state"] + ": " + s["label"] for s in signals],
            "note": "Confidence reflects observed evidence and does not guarantee ownership or safety."}


def _candidate_names(hostname: str) -> list[str]:
    ext = _EXTRACTOR(hostname)
    stem = ext.domain or hostname
    variants = [stem]
    no_hyphen = stem.replace("-", "")
    if no_hyphen and no_hyphen != stem:
        variants.append(no_hyphen)
    candidates: list[str] = []
    for variant in variants:
        for suffix in COMMON_SUFFIXES:
            candidate = f"{variant}.{suffix}"
            if candidate != hostname and candidate not in candidates:
                candidates.append(candidate)
    # Try both apex and common www host forms for the highest-priority suffixes.
    www_variants = [f"www.{stem}.{suffix}" for stem in variants for suffix in COMMON_SUFFIXES[:4]]
    candidates = candidates[:4] + [candidate for candidate in www_variants
                                    if candidate != hostname and candidate not in candidates[:4]] + candidates[4:]

    # Use the local Tranco list as the reference set for near-miss brand names.
    ranks = load_tranco_ranks()
    fuzzy_candidates: list[str] = []
    if ranks:
        stems = _tranco_stems()
        try:
            from rapidfuzz import process
            from rapidfuzz.distance import Levenshtein
            matches = process.extract(stem, list(stems), scorer=Levenshtein.distance,
                                      limit=10, score_cutoff=2)
            near_stems = [name for name, distance, _ in matches if name != stem and distance <= 2]
        except ImportError:
            near_stems = [name for name in stems if name != stem and _edit_distance(stem, name) <= 2]
            near_stems.sort(key=lambda name: _edit_distance(stem, name))
            near_stems = near_stems[:10]
        for close_stem in near_stems:
            fuzzy_candidates.extend(sorted(stems[close_stem], key=lambda d: ranks[d])[:2])
    prioritized = candidates[:4] + [c for c in fuzzy_candidates if c not in candidates[:4]] + candidates[4:]
    return prioritized[:16]


def _tranco_stems() -> dict[str, list[str]]:
    """Build a cached index of registered labels from the local Tranco list."""
    global _TRANC0_STEMS, _TRANC0_STEMS_KEY
    ranks = load_tranco_ranks()
    if _TRANC0_STEMS is None or ranks is not _TRANC0_STEMS_KEY:
        stems: dict[str, list[str]] = {}
        for domain in ranks:
            parsed = _EXTRACTOR(domain)
            if parsed.domain:
                stems.setdefault(parsed.domain, []).append(domain)
        _TRANC0_STEMS = stems
        _TRANC0_STEMS_KEY = ranks
    return _TRANC0_STEMS


def _edit_distance(left: str, right: str) -> int:
    """Small fallback Levenshtein implementation for optional-dependency setups."""
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        for column, right_char in enumerate(right, start=1):
            current.append(min(current[-1] + 1, previous[column] + 1,
                               previous[column - 1] + (left_char != right_char)))
        previous = current
    return previous[-1]


def _search_candidates(hostname: str) -> list[str]:
    """Send only the hostname to the configured provider. Treat hits as untrusted input."""
    key = os.environ.get("BRAVE_SEARCH_API_KEY")
    if not key:
        return []
    try:
        response = requests.get("https://api.search.brave.com/res/v1/web/search",
                                params={"q": hostname + " official website", "count": 5},
                                headers={"X-Subscription-Token": key, "Accept": "application/json"},
                                timeout=REQUEST_TIMEOUT, allow_redirects=False)
        if response.status_code != 200:
            return []
        hits = response.json()["web"]["results"]
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return []
    if not isinstance(hits, list):
        return []
    stem = _EXTRACTOR(hostname).domain
    candidates = []
    for hit in hits[:5]:
        url = hit.get("url") if isinstance(hit, dict) else None
        if not isinstance(url, str) or not url.lower().startswith("https://"):
            continue
        parsed = parse_user_input(url)
        if not parsed["valid"] or parsed["blocked"] or not parsed["registered_domain"]:
            continue
        candidate = parsed["hostname"]
        # An article mentioning the typo on an unrelated site is not an alternative.
        if _edit_distance(stem, _EXTRACTOR(candidate).domain) <= 2 and candidate not in candidates:
            candidates.append(candidate)
    return candidates


def suggest_alternatives(hostname: str) -> list[dict[str, Any]]:
    """Prefer verified search results, then verify candidates from the local ranking."""
    suggestions = []
    original = _EXTRACTOR(hostname).top_domain_under_public_suffix or hostname
    seen_domains = {original}
    ranks = load_tranco_ranks()
    for source in ("Web search", "Local ranking"):
        candidates = _search_candidates(hostname) if source == "Web search" else _candidate_names(hostname)
        for candidate in candidates:
            registered = _EXTRACTOR(candidate).top_domain_under_public_suffix
            if not registered or registered in seen_domains or (source == "Local ranking" and registered not in ranks):
                continue
            dns_result = resolve_host(candidate)
            if not dns_result["resolves"] or dns_result["blocked"]:
                continue
            http = _checked_request(f"https://{candidate}/")
            if not (http.get("reachable") and http.get("tls_valid") and not http.get("left_domain")
                    and 200 <= (http.get("status_code") or 0) < 300
                    and _EXTRACTOR(urlparse(http["url"]).hostname).top_domain_under_public_suffix == registered):
                continue
            hybrid = RiskExplainer.analyze_url(http["url"])["unified_verdict"]
            evidence = _evidence(registered, http, hybrid, age=domain_age_days(registered))
            if hybrid != "Likely safe" or not evidence["verified_genuine"]:
                continue
            seen_domains.add(registered)
            suggestions.append({"url": http["url"], "domain": registered, "rank": evidence["tranco_rank"],
                                "confidence": evidence["confidence"], "verified_genuine": True,
                                "source": source, "reason": "; ".join(evidence["reasons"]), "note": evidence["note"]})
        if suggestions:
            break
    suggestions.sort(key=lambda item: item["rank"] or float("inf"))
    return suggestions[:5]


def _transport_failed(response: dict) -> bool:
    """Certificate failures and blocked redirects must never trigger a fallback."""
    return (not response.get("reachable") and not response.get("blocked")
            and response.get("exception") != "SSLError" and not response.get("redirects"))


def check_domain(value: str) -> dict[str, Any]:
    """Check DNS and HTTP(S) before a caller decides whether to run the ML model."""
    parsed = parse_user_input(value)
    if not parsed["valid"]:
        return {"status": "invalid", "exists": False, "message": parsed["message"],
                "hostname": None, "registered_domain": None, "dns": None, "http": None,
                "legitimacy": None, "suggestions": []}
    if parsed.get("blocked"):
        return {"status": "blocked", "exists": True, "message": parsed["message"],
                "hostname": parsed["hostname"], "registered_domain": None, "dns": None,
                "http": None, "legitimacy": None, "suggestions": []}
    host = parsed["hostname"]
    registered = parsed["registered_domain"]
    if parsed.get("ip_literal"):
        dns_result = {"resolves": True, "blocked": False, "records": {},
                      "addresses": [host], "error": None, "ip_literal": True}
    else:
        dns_result = resolve_host(host)
    address = parsed["normalized_url"]
    bare_apex = not re.match(r"^https?://", value.strip(), re.I) and host == registered
    parts = urlparse(address)
    www_url = parts._replace(netloc="www." + parts.netloc).geturl() if bare_apex else None
    missing = {"NXDOMAIN", "No DNS records found."}
    if (www_url and not dns_result["resolves"] and not dns_result["blocked"]
            and dns_result.get("error") in missing):
        www_dns = resolve_host("www." + host)
        if www_dns["resolves"] and not www_dns["blocked"]:
            address, dns_result = www_url, www_dns
        www_url = None
    if dns_result.get("blocked"):
        return {"status": "blocked", "exists": False, "message": dns_result.get("error") or "DNS destination blocked.",
                "hostname": host, "registered_domain": registered, "dns": dns_result,
                "http": None, "legitimacy": None, "suggestions": []}
    if not dns_result["resolves"]:
        transient_dns_failure = dns_result.get("error") not in missing
        suggestions = [] if transient_dns_failure else suggest_alternatives(host)
        if suggestions:
            suggestion_message = "Suggestions passed public DNS, HTTPS, detector and available reputation checks."
        elif transient_dns_failure:
            suggestion_message = "No alternatives were checked because the DNS resolver did not return a reliable answer. Try again later."
        elif not load_tranco_ranks():
            suggestion_message = "No verified alternative is available. Configure TRANCO_CSV_PATH or add data/tranco.csv to enable popularity checks."
        else:
            suggestion_message = "No candidate passed the DNS, HTTPS/TLS, popularity, and available domain-age checks."
        status = "dns_unavailable" if transient_dns_failure else "does_not_resolve"
        message = (f"DNS lookup for {host} could not be completed, so phishing prediction was skipped."
                   if transient_dns_failure else
                   f"{host} does not resolve in DNS, so phishing prediction was skipped.")
        return {"status": status, "exists": False,
                "message": message,
                "hostname": host, "registered_domain": registered, "dns": dns_result,
                "http": None, "legitimacy": None, "suggestions": suggestions,
                "suggestions_message": suggestion_message, "tranco_available": bool(load_tranco_ranks())}
    http = _checked_request(address)
    # A bare apex can have a www-only site. Preserve the supplied path and query.
    missing_apex = http.get("status_code") in {404, 410} and not http.get("redirects")
    if www_url and (_transport_failed(http) or missing_apex):
        candidate = _checked_request(www_url)
        if (not missing_apex and not _transport_failed(candidate)) or 200 <= (candidate.get("status_code") or 0) < 300:
            http = candidate
    # Retain HTTP-only reachability for bare input after HTTPS transport failures.
    if bare_apex and _transport_failed(http):
        fallback = _checked_request(urlparse(address)._replace(scheme="http").geturl())
        if fallback.get("reachable"):
            http = fallback
    landing_host = urlparse(http["url"]).hostname if http.get("reachable") else None
    landing_domain = _EXTRACTOR(landing_host or "").top_domain_under_public_suffix
    age = domain_age_days(landing_domain) if landing_domain and http.get("tls_valid") else None
    evidence = _evidence(registered, http, age=age)
    # If the submitted domain exists, also look for a close Tranco-listed domain
    # only when the label is a likely typo. The suggestion is still gated by all checks.
    suggestions = []
    stem = _EXTRACTOR(host).domain or ""
    ranks = load_tranco_ranks()
    near_tranco_brand = False
    if stem and ranks and registered not in ranks:
        known_stems = _tranco_stems().keys()
        try:
            from rapidfuzz import process
            from rapidfuzz.distance import Levenshtein
            matches = process.extract(stem, known_stems, scorer=Levenshtein.distance,
                                      limit=8, score_cutoff=2)
            near_tranco_brand = bool(matches)
        except ImportError:
            near_tranco_brand = any(_edit_distance(stem, name) <= 2 for name in known_stems)
    brand_typo = False
    if registered and registered not in ranks:
        brands = URLExtractor.find_impersonated_brands(host, "")
        brand_typo = bool(brands["typosquat"] or stem in brands["host"])
    if not http.get("blocked") and (near_tranco_brand or brand_typo):
        suggestions = suggest_alternatives(host)
    if http.get("reachable"):
        message = f"{landing_host} responded with HTTP {http['status_code']}."
    else:
        message = f"{registered or host} resolves in DNS, but the website could not be reached: {http.get('error')}."
    return {"status": "exists", "exists": True, "message": message, "hostname": host,
            "registered_domain": registered, "dns": dns_result, "http": http,
            "legitimacy": evidence, "suggestions": suggestions, "normalized_url": address,
            "resolved_url": http.get("url") if http.get("reachable") else None,
            "tranco_available": bool(ranks)}

