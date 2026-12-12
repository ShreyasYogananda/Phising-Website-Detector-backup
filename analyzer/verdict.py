"""One policy for the final verdict on a submitted URL or an internal link."""

from models.explainer import FLAG_THRESHOLD, HIGH_THRESHOLD


UNVERIFIED = "Could not verify"


def unavailable_reason(http: dict) -> str:
    """Error pages, access challenges and files are not evidence about the requested HTML."""
    if http.get("blocked") or not http.get("reachable"):
        return http.get("error") or "The page could not be reached."
    status = http.get("status_code")
    if not status:
        return "The server did not return an HTTP status."
    if 300 <= status < 400:
        return f"HTTP {status} redirected the request. The destination was not inspected."
    if not 200 <= status < 300:
        return f"The server returned HTTP {status}. The requested page could not be inspected."
    media_type = (http.get("content_type") or "").partition(";")[0].strip().lower()
    if media_type not in {"text/html", "application/xhtml+xml"}:
        return f"Expected HTML but received {media_type or 'an unknown content type'}."
    if not (http.get("body") or "").strip():
        return f"HTTP {status} returned an empty page."
    return ""


def _url_reason(prediction: dict) -> str:
    """Report the detector cutoff and the strongest available URL evidence."""
    score = prediction.get("hybrid_risk_score")
    threshold = HIGH_THRESHOLD if prediction["unified_verdict"] == "High risk" else FLAG_THRESHOLD
    reason = (f"The URL detector scored this address {score}/100, reaching the {threshold}-point threshold."
              if score is not None else "The URL detector flagged this address.")
    signals = [s for s in prediction.get("signals_summary", [])
               if s.get("severity") in {"CRITICAL", "HIGH", "MEDIUM"} and s.get("title")]
    if signals:
        strongest = max(signals, key=lambda s: (s["severity"] == "CRITICAL", s.get("points", 0)))
        reason += " " + strongest["title"].rstrip(".") + "."
    return reason


def page_verdict(prediction: dict, flags: list[dict], *, unavailable: str = "",
                 verification_gap: str = "") -> tuple[str, str]:
    """Separate unavailable content from actual URL and page evidence.

    A verification gap prevents a positive result but cannot clear a warning.
    Repeated instances of the same indicator count once.
    """
    model = prediction.get("unified_verdict")
    if unavailable:
        if model == "High risk":
            unavailable += " " + _url_reason(prediction) + " Avoid entering credentials."
        return UNVERIFIED, unavailable

    distinct = {f["code"]: f for f in flags}
    high = [f["detail"] for f in distinct.values() if f["severity"] in {"high", "critical"}]
    medium = [f["detail"] for f in distinct.values() if f["severity"] == "medium"]
    reasons = []
    if model in {"High risk", "Suspicious"}:
        reasons.append(_url_reason(prediction))
    reasons.extend(high)

    if high or model == "High risk":
        verdict = "High risk"
    elif model == "Suspicious" or len(medium) >= 2:
        verdict = "Suspicious"
    elif model != "Likely safe" or verification_gap:
        verdict = UNVERIFIED
        reasons.append(verification_gap or "The URL detector was unavailable.")
    else:
        verdict = "Likely safe"
        reasons.append("The HTTPS page passed the URL and content checks.")

    if len(medium) == 1:
        reasons.append("Note: " + medium[0])
    elif medium:
        reasons.append(f"{len(medium)} distinct page warnings were found.")
        reasons.extend(medium)
    return verdict, " ".join(reasons)
