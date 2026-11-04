"""Pure response analysis; no networking in this module."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    title: str
    recommendation: str
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def audit_response(url: str, headers: dict[str, str], cookies: list[str] | None = None) -> dict[str, Any]:
    h = {k.lower(): v for k, v in headers.items()}
    findings: list[Finding] = []

    def check(id: str, severity: str, title: str, ok: bool, recommendation: str) -> None:
        findings.append(Finding(id, severity, title, recommendation, ok))

    https = url.lower().startswith("https://")
    check("https", "high", "HTTPS in use", https, "Serve the site over HTTPS.")
    check("hsts", "medium", "HTTP Strict Transport Security", not https or bool(h.get("strict-transport-security")), "Set Strict-Transport-Security on HTTPS responses after validating rollout readiness.")
    check("csp", "medium", "Content Security Policy", bool(h.get("content-security-policy")), "Deploy a restrictive Content-Security-Policy appropriate for the application.")
    check("nosniff", "medium", "MIME sniffing protection", h.get("x-content-type-options", "").lower().strip() == "nosniff", "Set X-Content-Type-Options: nosniff.")
    check("referrer", "low", "Referrer policy", bool(h.get("referrer-policy")), "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin.")
    check("permissions", "low", "Permissions policy", bool(h.get("permissions-policy")), "Define Permissions-Policy to limit unused browser features.")
    check("frame", "medium", "Framing protection", bool(h.get("x-frame-options")) or "frame-ancestors" in h.get("content-security-policy", "").lower(), "Use CSP frame-ancestors (or X-Frame-Options for older browsers).")
    check("cache", "info", "Cache-control header", bool(h.get("cache-control")), "Review Cache-Control based on whether the response contains sensitive data.")

    for i, raw in enumerate(cookies or [], start=1):
        # Cookie values are never included in findings or reports.
        # Attribute matching is case-insensitive and works with nonstandard cookie values.
        attributes = raw.split(";", 1)[1].lower() if ";" in raw else ""
        parts = [part.strip() for part in attributes.split(";")]
        has_secure = any(part == "secure" for part in parts)
        has_httponly = any(part == "httponly" for part in parts)
        has_samesite = any(part.startswith("samesite=") for part in parts)
        prefix = f"cookie-{i}"
        check(f"{prefix}-secure", "medium", f"Cookie {i}: Secure flag", has_secure, "Set Secure for cookies sent over HTTPS.")
        check(f"{prefix}-httponly", "medium", f"Cookie {i}: HttpOnly flag", has_httponly, "Set HttpOnly for cookies not needed by JavaScript.")
        check(f"{prefix}-samesite", "low", f"Cookie {i}: SameSite attribute", has_samesite, "Set SameSite=Lax or Strict where appropriate.")

    # Score is a configuration heuristic, not a security guarantee.
    weighted = {"high": 15, "medium": 10, "low": 5, "info": 0}
    scored = [f for f in findings if weighted[f.severity] > 0 and not (f.id == "hsts" and not https)]
    possible = sum(weighted[f.severity] for f in scored)
    earned = sum(weighted[f.severity] for f in scored if f.passed)
    score = round(100 * earned / possible) if possible else 100
    return {"url": url, "score": score, "passed": sum(f.passed for f in findings), "total": len(findings), "findings": [f.to_dict() for f in findings]}
