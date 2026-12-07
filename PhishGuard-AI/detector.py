"""
PhishGuard AI - Safe Rule-Based URL Detection Engine
-----------------------------------------------------
Performs static, lexical (text-only) analysis of submitted URLs.
SECURITY: This module NEVER makes network requests, NEVER resolves DNS,
and NEVER visits or executes submitted URLs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit


DETECTION_METHOD_NAME = "Rule-Based Heuristic Engine (Static Lexical Analysis)"

LIMITATIONS_SUMMARY = (
    "Prototype Limitation: PhishGuard AI analyzes only the text and structure of a URL "
    "without visiting the website, inspecting HTML/JavaScript, or checking live SSL/DNS records. "
    "A Low risk score does NOT guarantee that a website is safe—sophisticated phishing sites "
    "can use clean-looking HTTPS domains, and legitimate services can occasionally trigger heuristic warnings."
)

# Risk thresholds
LOW_MAX = 29
MEDIUM_MAX = 59

# Suspicious keywords commonly abused in phishing URLs (grouped by intent)
SUSPICIOUS_KEYWORDS: dict[str, int] = {
    "login": 10,
    "signin": 10,
    "sign-in": 10,
    "verify": 12,
    "verification": 12,
    "account": 8,
    "update": 8,
    "secure": 8,
    "security": 8,
    "banking": 12,
    "bank": 8,
    "confirm": 10,
    "password": 14,
    "credential": 14,
    "wallet": 12,
    "billing": 10,
    "invoice": 8,
    "suspend": 14,
    "suspended": 14,
    "unlock": 12,
    "recover": 10,
    "webscr": 16,
    "ebayisapi": 16,
    "paypal": 12,
    "microsoft": 10,
    "appleid": 14,
    "support": 6,
    "auth": 8,
    "authenticate": 10,
    "urgent": 12,
    "limited": 10,
}

# TLDs frequently seen in disposable/phishing campaigns (heuristic signal only)
UNUSUAL_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
    "work", "buzz", "rest", "icu", "cam", "monster", "cfd", "sbs",
}

# Common URL shorteners that obscure the true destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}

# Synthetic / safe demonstration examples for hackathon demos
SAMPLE_DEMO_URLS: list[dict[str, str]] = [
    {
        "label": "High Risk Demo — IP Host + HTTP + Phishing Keywords",
        "url": "http://192.0.2.45/paypal/webscr/login-verify-account.php?urgent=confirm",
        "note": "Demonstration example (RFC 5737 documentation IP). Not verified threat intelligence.",
    },
    {
        "label": "High Risk Demo — Punycode + Multi-Subdomain + '@' Trick",
        "url": "http://accounts.google.com@xn--pple-43d.login.verify-session.tk/auth/update-password?token=a9f8e7d6c5b4a392817",
        "note": "Demonstration example showing homograph Punycode, '@' userinfo, and risky TLD.",
    },
    {
        "label": "Medium Risk Demo — Long URL + Suspicious Keywords + Hyphens",
        "url": "https://secure-account-update-portal.support-helpdesk.example.com/signin/verify-billing-details?ref=session_check_9981273645",
        "note": "Demonstration example showing how HTTPS alone does not prevent suspicious lexical patterns.",
    },
    {
        "label": "Medium Risk Demo — Plain HTTP + URL Shortener Pattern",
        "url": "http://bit.ly/verify-wallet-access",
        "note": "Demonstration example combining unencrypted HTTP, a shortener domain, and sensitive keywords.",
    },
    {
        "label": "Low Signal Demo — Standard HTTPS Documentation URL",
        "url": "https://docs.python.org/3/library/urllib.parse.html",
        "note": "Demonstration example only. Low risk score is NOT a guarantee of safety.",
    },
]


@dataclass
class DetectionReason:
    """Represents one transparent finding from the rule-based engine."""

    rule_id: str
    title: str
    severity: str  # "Low", "Medium", "High"
    points: int
    explanation: str
    evidence: str


@dataclass
class ScanResult:
    """Complete result returned by the rule-based URL analyzer."""

    url: str
    defanged_url: str
    is_valid: bool
    error_message: str | None = None
    risk_score: int = 0
    risk_level: str = "Low"
    detection_method: str = DETECTION_METHOD_NAME
    reasons: list[DetectionReason] = field(default_factory=list)
    parsed_info: dict[str, Any] = field(default_factory=dict)
    limitations: str = LIMITATIONS_SUMMARY


def defang_url(url: str) -> str:
    """
    Convert a URL into a non-clickable 'defanged' representation for safe display
    and reporting (e.g., hxxps://example[.]com/path).
    """
    if not url:
        return ""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    # Replace dots in the host section only if possible
    parts = urlsplit(url)
    if parts.netloc:
        safe_netloc = parts.netloc.replace(".", "[.]")
        defanged = defanged.replace(parts.netloc, safe_netloc, 1)
    return defanged


def shannon_entropy(text: str) -> float:
    """Compute Shannon character entropy to detect randomized/obfuscated strings."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def validate_url(raw_url: str) -> tuple[bool, str, str | None]:
    """
    Strictly validate and sanitize user URL input without making any network requests.

    Returns:
        (is_valid, normalized_url, error_message)
    """
    if not isinstance(raw_url, str):
        return False, "", "URL input must be text."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "Please enter a URL to scan."

    if len(cleaned) > 2048:
        return False, "", "URL exceeds maximum allowed input length (2048 characters)."

    if any(ch.isspace() for ch in cleaned):
        return False, "", "URL cannot contain spaces or newline characters."

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return False, "", "URL contains invalid control characters."

    lowered = cleaned.lower()
    blocked_schemes = ("javascript:", "data:", "vbscript:", "file:", "about:", "blob:")
    if lowered.startswith(blocked_schemes):
        return (
            False,
            "",
            "Blocked unsafe URL scheme. Only standard http:// or https:// web URLs are accepted.",
        )

    if "://" not in cleaned:
        return (
            False,
            "",
            "Please include the protocol scheme (http:// or https://), e.g., https://example.com.",
        )

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        return False, "", f"Malformed URL syntax: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return False, "", f"Unsupported scheme '{scheme}'. Only http and https URLs are supported."

    if not parsed.netloc or not parsed.hostname:
        return False, "", "URL is missing a valid domain name or IP host."

    # Validate port if specified
    try:
        _ = parsed.port
    except ValueError:
        return False, "", "URL contains an invalid port number."

    hostname = parsed.hostname
    # Basic structural sanity check if not an IP literal
    if not _is_ip_address(hostname):
        if "." not in hostname and hostname.lower() != "localhost":
            return False, "", "Hostname must include a valid domain and TLD (e.g., example.com)."
        if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
            return False, "", "Hostname contains invalid dot placement."

    return True, cleaned, None


def _is_ip_address(hostname: str) -> tuple[bool, str]:
    """
    Detect standard IPv4/IPv6 addresses as well as obfuscated integer/hex IPv4 forms.
    Returns (is_ip, description).
    """
    if not hostname:
        return False, ""

    stripped = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(stripped)
        return True, f"IPv{ip_obj.version} literal ({stripped})"
    except ValueError:
        pass

    # Check single decimal integer IP (e.g., 3232235777) or hex IP (0x7f000001)
    if re.fullmatch(r"(0x[0-9a-fA-F]+|\d{7,10})", stripped):
        try:
            val = int(stripped, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return True, f"Obfuscated numeric IPv4 ({stripped})"
        except ValueError:
            pass

    # Check octal/hex dotted notation like 0177.0.0.1 or 0x7f.0.0.1
    parts = stripped.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|0[0-7]*|\d+)", p) for p in parts):
        try:
            octets = [int(p, 0) for p in parts]
            if all(0 <= o <= 255 for o in octets):
                return True, f"Obfuscated dotted IPv4 ({stripped})"
        except ValueError:
            pass

    return False, ""


def _classify_score(score: int) -> str:
    if score <= LOW_MAX:
        return "Low"
    if score <= MEDIUM_MAX:
        return "Medium"
    return "High"


def analyze_url(raw_url: str) -> ScanResult:
    """
    Validate and statically analyze a URL using transparent heuristic rules.
    Never opens or fetches the URL.
    """
    is_valid, normalized_url, err = validate_url(raw_url)
    if not is_valid:
        return ScanResult(
            url=raw_url.strip() if isinstance(raw_url, str) else "",
            defanged_url=defang_url(raw_url.strip()) if isinstance(raw_url, str) else "",
            is_valid=False,
            error_message=err,
        )

    parsed = urlsplit(normalized_url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc
    path = parsed.path or ""
    query = parsed.query or ""
    full_lower = normalized_url.lower()

    is_ip, ip_desc = _is_ip_address(hostname)
    host_labels = [lbl for lbl in hostname.split(".") if lbl] if not is_ip else []
    subdomain_count = max(0, len(host_labels) - 2) if len(host_labels) >= 2 else 0
    tld = host_labels[-1] if len(host_labels) >= 2 else ""

    reasons: list[DetectionReason] = []

    # 1. HTTP instead of HTTPS
    if scheme == "http":
        reasons.append(
            DetectionReason(
                rule_id="INSECURE_HTTP",
                title="Unencrypted HTTP Protocol",
                severity="Medium",
                points=15,
                explanation=(
                    "The URL uses plain HTTP instead of HTTPS. Sensitive data such as passwords "
                    "or session tokens is not encrypted in transit, and phishing sites often skip TLS."
                ),
                evidence="scheme = 'http://'",
            )
        )

    # 2. IP address instead of domain name
    if is_ip:
        reasons.append(
            DetectionReason(
                rule_id="IP_HOST",
                title="IP Address Used Instead of Domain Name",
                severity="High",
                points=28,
                explanation=(
                    "Legitimate public websites almost always use registered domain names. "
                    "Using a raw or obfuscated IP address is a common tactic to evade domain-based filters."
                ),
                evidence=ip_desc,
            )
        )

    # 3. Suspicious '@' symbol
    if "@" in netloc or "@" in path:
        reasons.append(
            DetectionReason(
                rule_id="AT_SYMBOL",
                title="Suspicious '@' Symbol in URL",
                severity="High",
                points=25,
                explanation=(
                    "Browsers treat text before '@' in the authority section as a username and "
                    "actually navigate to the domain after '@', deceiving users about the real destination."
                ),
                evidence=f"Found '@' inside '{netloc or path}'",
            )
        )

    # 4. Punycode / IDN homograph indicator
    has_punycode = any(lbl.startswith("xn--") for lbl in host_labels) or "xn--" in hostname
    has_non_ascii_host = any(ord(ch) > 127 for ch in hostname)
    if has_punycode or has_non_ascii_host:
        reasons.append(
            DetectionReason(
                rule_id="PUNYCODE_IDN",
                title="Punycode / Internationalized Domain (Homograph Risk)",
                severity="High",
                points=24,
                explanation=(
                    "Punycode ('xn--') or non-ASCII characters in a domain can be used in IDN homograph "
                    "attacks where visually similar characters impersonate trusted brands."
                ),
                evidence=f"Hostname '{hostname}'",
            )
        )

    # 5. Multiple subdomains
    if not is_ip and subdomain_count >= 2:
        pts = 12 if subdomain_count == 2 else 20
        sev = "Medium" if subdomain_count == 2 else "High"
        reasons.append(
            DetectionReason(
                rule_id="MULTIPLE_SUBDOMAINS",
                title="Excessive Subdomain Nesting",
                severity=sev,
                points=pts,
                explanation=(
                    "Attackers often chain multiple subdomains (e.g., 'login.paypal.verify.example.com') "
                    "so the trusted brand appears on the left while the real domain sits on the far right."
                ),
                evidence=f"{subdomain_count} subdomain levels in '{hostname}'",
            )
        )

    # 6. Excessively long URL
    url_len = len(normalized_url)
    if url_len >= 75:
        pts = 10 if url_len < 120 else 18
        sev = "Low" if url_len < 120 else "Medium"
        reasons.append(
            DetectionReason(
                rule_id="LONG_URL",
                title="Excessively Long URL",
                severity=sev,
                points=pts,
                explanation=(
                    "Very long URLs can hide the true domain, pack obfuscated tracking tokens, "
                    "or push suspicious parameters off the edge of a browser address bar."
                ),
                evidence=f"Length = {url_len} characters",
            )
        )

    # 7. Suspicious keywords
    matched_keywords: list[tuple[str, int]] = []
    # Search across host, path, and query using word-aware matching
    searchable = f"{hostname} {path.lower()} {query.lower()}"
    for kw, weight in SUSPICIOUS_KEYWORDS.items():
        if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", searchable) or kw in searchable:
            matched_keywords.append((kw, weight))

    if matched_keywords:
        # Cap keyword contribution so keywords alone don't over-dominate
        matched_keywords.sort(key=lambda item: item[1], reverse=True)
        top_words = [kw for kw, _ in matched_keywords[:6]]
        kw_points = min(28, sum(w for _, w in matched_keywords[:3]) + max(0, len(matched_keywords) - 3) * 2)
        sev = "High" if kw_points >= 20 else "Medium"
        reasons.append(
            DetectionReason(
                rule_id="SUSPICIOUS_KEYWORDS",
                title="Phishing-Related Keywords Detected",
                severity=sev,
                points=kw_points,
                explanation=(
                    "The URL contains credential, urgency, or brand-related terms commonly used "
                    "to lure victims into entering passwords or financial details."
                ),
                evidence="Matched terms: " + ", ".join(top_words),
            )
        )

    # 8. Unusual domain structures (hyphens, risky TLDs, shorteners, non-standard ports, // redirects, entropy)
    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        reasons.append(
            DetectionReason(
                rule_id="EXCESSIVE_HYPHENS",
                title="Unusual Hyphenated Domain Structure",
                severity="Medium",
                points=12,
                explanation=(
                    "Domains with many hyphens (e.g., 'secure-account-verify-portal') are frequently "
                    "auto-generated or crafted to mimic legitimate service names."
                ),
                evidence=f"{hyphen_count} hyphens in '{hostname}'",
            )
        )

    if tld in UNUSUAL_TLDS:
        reasons.append(
            DetectionReason(
                rule_id="UNUSUAL_TLD",
                title="High-Abuse or Unusual Top-Level Domain (TLD)",
                severity="Medium",
                points=14,
                explanation=(
                    f"The '.{tld}' TLD is inexpensive or free to register and frequently observed "
                    "in short-lived phishing campaigns (though legitimate sites can also use it)."
                ),
                evidence=f"TLD = '.{tld}'",
            )
        )

    if hostname in URL_SHORTENERS:
        reasons.append(
            DetectionReason(
                rule_id="URL_SHORTENER",
                title="URL Shortener Obfuscates Destination",
                severity="Medium",
                points=15,
                explanation=(
                    "URL shorteners hide the final landing domain until followed. Attackers use them "
                    "to bypass static URL inspection and disguise malicious links."
                ),
                evidence=f"Shortener domain '{hostname}'",
            )
        )

    if parsed.port and parsed.port not in (80, 443):
        reasons.append(
            DetectionReason(
                rule_id="UNUSUAL_PORT",
                title="Non-Standard Network Port",
                severity="Medium",
                points=12,
                explanation=(
                    "Standard websites run on ports 80 (HTTP) or 443 (HTTPS). Explicit non-standard "
                    "ports can indicate compromised servers or makeshift phishing hosts."
                ),
                evidence=f"Port :{parsed.port}",
            )
        )

    if "//" in path:
        reasons.append(
            DetectionReason(
                rule_id="PATH_DOUBLE_SLASH",
                title="Suspicious '//' Redirect Pattern in Path",
                severity="Low",
                points=8,
                explanation=(
                    "A double slash inside the URL path can indicate an open-redirect parameter "
                    "used to bounce visitors from a trusted domain to an external phishing page."
                ),
                evidence=f"Path contains '//': '{path[:60]}'",
            )
        )

    host_entropy = shannon_entropy(hostname.replace(".", ""))
    if not is_ip and len(hostname) >= 18 and host_entropy >= 3.9:
        reasons.append(
            DetectionReason(
                rule_id="HIGH_ENTROPY_HOST",
                title="High Randomness (Entropy) in Domain Name",
                severity="Low",
                points=8,
                explanation=(
                    "High character randomness in a hostname can indicate algorithmically generated "
                    "domains (DGA) or disposable phishing infrastructure."
                ),
                evidence=f"Hostname entropy = {host_entropy:.2f} bits/char",
            )
        )

    raw_score = sum(r.points for r in reasons)
    risk_score = min(100, raw_score)
    risk_level = _classify_score(risk_score)

    parsed_info = {
        "scheme": scheme,
        "hostname": hostname,
        "port": parsed.port,
        "path": path or "/",
        "query_length": len(query),
        "url_length": url_len,
        "subdomain_count": subdomain_count,
        "tld": f".{tld}" if tld else "N/A (IP/Local)",
        "is_ip": is_ip,
        "has_at_symbol": "@" in full_lower,
        "has_punycode": has_punycode or has_non_ascii_host,
        "hyphen_count": hyphen_count,
        "host_entropy": round(host_entropy, 2),
    }

    return ScanResult(
        url=normalized_url,
        defanged_url=defang_url(normalized_url),
        is_valid=True,
        error_message=None,
        risk_score=risk_score,
        risk_level=risk_level,
        detection_method=DETECTION_METHOD_NAME,
        reasons=reasons,
        parsed_info=parsed_info,
        limitations=LIMITATIONS_SUMMARY,
    )
