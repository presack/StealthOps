"""AbuseIPDB enrichment adapter."""

from __future__ import annotations

from typing import Any

import re

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, short_http_error

# https://www.abuseipdb.com/categories
CATEGORIES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force",
    6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam",
    12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection", 17: "Spoofing",
    18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH",
    23: "IoT Targeted",
}
MAX_REPORTS = 100          # newest reports kept in the payload
MAX_COMMENTS = 25          # distinct comments kept
COMMENT_CHARS = 500


def _category_names(values: Any) -> list[str]:
    names = []
    for value in values if isinstance(values, list) else []:
        try:
            names.append(CATEGORIES.get(int(value), f"category {value}"))
        except (TypeError, ValueError):
            continue
    return names


# IPv6 needs a hex letter or "::" so clock times (19:42:22) never match.
_IP_RE = re.compile(r"(?:(?<![\w:])::ffff:)?\b(?:\d{1,3}\.){3}\d{1,3}\b"
                    r"|(?<![\w:])(?=[0-9a-f:]*(?:[a-f]|::))(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
# Full timestamps first: ISO / "YYYY-MM-DD HH:MM:SS" with fraction, zone or "UTC"; bare clock times too.
_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ,]+\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?)?"
    r"(?:\s*(?:Z|UTC|GMT|[+-]\d{2}:?\d{2}|[A-Z]{3,4}\b))?|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s*(?:UTC|GMT|Z)\b)?")
# Reporter tools quoted without a scheme ("github.com/sefinek/UFW-AbuseIPDB-Reporter").
_BARE_TOOL_RE = re.compile(r"(?i)\b(?:www\.)?(?:github\.com|gitlab\.com|abuseipdb\.com|crowdsec\.net)/[^\s)\]>\"',]+")
# Reporter host names in known formats ("Blocked by UFW on hub [22/tcp]").
_REPORTER_HOST_RE = re.compile(r"(?i)\b((?:blocked|dropped|banned|rejected)\b[^\[\n]{0,40}?\bon) [A-Za-z0-9][\w.-]{0,62}(?= \[)")
_URL_RE = re.compile(r"(?i)\bhttps?://[^\s)\]>\"']+")
_NUM_RE = re.compile(r"\b\d+\b")
# Reporter tooling that signs its comments; not information about the IP.
REPORTER_TOOL_MARKERS = ("abuseipdb", "fail2ban", "crowdsec", "sefinek", "ufw-abuseipdb", "abuseipdb-reporter")


def comment_pattern(text: str) -> str:
    """Comment with the parts that vary per report replaced, for grouping:
    IPs, timestamps, numbers (ports, counts, TTLs) and reporter-tool URLs."""
    def tool_or(other: str):  # noqa: ANN202
        return lambda m: "<reporter-tool>" if any(k in m.group(0).lower() for k in REPORTER_TOOL_MARKERS) else other

    pattern = _URL_RE.sub(tool_or("<url>"), text)
    pattern = _BARE_TOOL_RE.sub(lambda m: tool_or(m.group(0))(m), pattern)
    pattern = _TIMESTAMP_RE.sub("<time>", pattern)
    pattern = _IP_RE.sub("<ip>", pattern)
    pattern = _REPORTER_HOST_RE.sub(r"\1 <host>", pattern)
    pattern = _NUM_RE.sub("<n>", pattern)
    return " ".join(pattern.split())


def _clean_comment(text: Any) -> str:
    comment = " ".join(str(text or "").split())
    return comment[:COMMENT_CHARS] + ("..." if len(comment) > COMMENT_CHARS else "")


def _digest_reports(reports: Any) -> dict[str, Any]:
    """Reports (newest first), category counts and distinct comments.

    Comments are free text written by anonymous reporters: useful context
    (attack paths, usernames tried, payload URLs), but untrusted.
    """
    rows = [r for r in reports if isinstance(r, dict)] if isinstance(reports, list) else []
    rows.sort(key=lambda r: str(r.get("reportedAt") or ""), reverse=True)
    category_counts: dict[str, int] = {}
    countries: dict[str, int] = {}
    kept: list[dict[str, Any]] = []
    comments: list[dict[str, Any]] = []
    seen_comments: dict[str, dict[str, Any]] = {}
    for row in rows:
        cats = _category_names(row.get("categories"))
        for name in cats:
            category_counts[name] = category_counts.get(name, 0) + 1
        country = row.get("reporterCountryCode")
        if country:
            countries[country] = countries.get(country, 0) + 1
        comment = _clean_comment(row.get("comment"))
        if len(kept) < MAX_REPORTS:
            kept.append({"reported_at": row.get("reportedAt"), "categories": cats, "comment": comment or None,
                         "reporter_country": country})
        if comment:
            pattern = comment_pattern(comment)
            key = pattern.lower()
            if key in seen_comments:
                seen_comments[key]["times_reported"] += 1
                seen_comments[key]["first_reported_at"] = row.get("reportedAt")
            elif len(comments) < MAX_COMMENTS:
                # `comment` is the newest real example; `pattern` is what was grouped.
                entry = {"comment": comment, "pattern": pattern, "categories": cats,
                         "last_reported_at": row.get("reportedAt"), "first_reported_at": row.get("reportedAt"),
                         "times_reported": 1}
                seen_comments[key] = entry
                comments.append(entry)
    return {
        "reports_returned": len(rows),
        "reports": kept,
        "report_comments": sorted(comments, key=lambda c: -c["times_reported"]),
        "category_counts": dict(sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        # AbuseIPDB's verbose check returns only the newest reports (about 100),
        # so counts describe those, not total_reports.
        "category_counts_basis": f"newest {len(rows)} reports returned by the API",
        "reporter_countries": dict(sorted(countries.items(), key=lambda kv: (-kv[1], kv[0]))[:15]),
    }


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type != "ip":
        return {"source": "abuseipdb", "target_type": target_type, "error": "abuseipdb_check_requires_ip_target"}
    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": normalized, "maxAgeInDays": 90, "verbose": ""},
        headers={"accept": "application/json", "Key": key},
        timeout=ENRICHMENT_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        return {"source": "abuseipdb", "target_type": target_type, "error": short_http_error(response)}
    data = response.json().get("data", {})
    score = int(data.get("abuseConfidenceScore", 0) or 0)
    risk_level = "high" if score >= 70 else ("medium" if score >= 20 else "low")
    digest = _digest_reports(data.get("reports"))
    return {
        "source": "abuseipdb",
        "target_type": target_type,
        "ip_address": data.get("ipAddress"),
        "country_code": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "is_whitelisted": data.get("isWhitelisted"),
        "abuse_confidence_score": score,
        "total_reports": data.get("totalReports"),
        "last_reported_at": data.get("lastReportedAt"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "hostnames": data.get("hostnames") if isinstance(data.get("hostnames"), list) else [],
        "is_tor": data.get("isTor"),
        "report_window_days": 90,
        "risk_level": risk_level,
        **digest,
    }


def summary(payload: dict[str, Any]) -> str:
    score = payload.get("abuse_confidence_score")
    risk = payload.get("risk_level", "low")
    text = f"abuseipdb score={score} risk={risk}"
    cats = list((payload.get("category_counts") or {}).items())[:3]
    if cats:
        text += " top=" + ", ".join(f"{name} x{count}" for name, count in cats)
    return text
