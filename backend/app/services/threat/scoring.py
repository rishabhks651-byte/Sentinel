from __future__ import annotations

from typing import Any

SEVERITY_WEIGHTS = {
    "low": 5,
    "medium": 20,
    "high": 40,
    "critical": 55,
}

INDICATOR_SCORES: dict[str, int] = {
    "dns_no_resolution": 30,
    "dns_many_ips": 15,
    "http_error_status": 25,
    "tls_invalid": 35,
    "excessive_redirects": 10,
    "no_resolution": 30,
    "many_ips": 15,
    "many_subdomains": 5,
    "private_ip": 40,
    "invalid_ip": 35,
    "ssrf_blocked": 40,
    "abuseipdb_score": 30,
    "tor_node": 20,
    "virustotal_malicious": 45,
    "virustotal_suspicious": 25,
    "urlhaus_malicious": 50,
    "unknown_hash_format": 15,
}


def calculate_risk_score(risk_indicators: list[dict[str, Any]]) -> int:
    if not risk_indicators:
        return 0

    base_score = 0
    seen_types: set[str] = set()

    for indicator in risk_indicators:
        i_type = indicator.get("type", "")
        severity = indicator.get("severity", "low")

        if i_type in seen_types:
            continue
        seen_types.add(i_type)

        score = INDICATOR_SCORES.get(i_type, SEVERITY_WEIGHTS.get(severity, 5))
        base_score += score

    effective = base_score
    num_unique = len(seen_types)
    if num_unique >= 4:
        effective = int(base_score * 1.3)
    elif num_unique >= 2:
        effective = int(base_score * 1.15)

    return min(effective, 100)


def calculate_confidence(
    provider_results: dict[str, Any],
    normalized_evidence: list[dict[str, Any]] | None = None,
) -> str:
    if not provider_results:
        return "low"

    total = 0
    successes = 0
    errors = 0
    unavailable = 0

    for name, result in provider_results.items():
        if isinstance(result, dict):
            status = result.get("status", "error")
        else:
            status = getattr(result, "status", "error")

        total += 1
        if status == "success":
            successes += 1
        elif status in ("error", "timeout", "rate_limited"):
            errors += 1
        elif status == "unavailable":
            unavailable += 1

    if total == 0:
        return "low"

    success_rate = successes / total

    # Base confidence from provider success rate
    if errors > 0 and successes == 0:
        base = "low"
    elif success_rate >= 0.75 and errors == 0:
        base = "high"
    elif success_rate >= 0.5:
        base = "medium"
    elif success_rate > 0:
        base = "low"
    else:
        base = "low"

    # Boost confidence from normalized evidence if available
    if normalized_evidence and base != "low":
        high_conf_evidence = sum(
            1 for e in normalized_evidence if e.get("confidence", 0) >= 0.7
        )
        if high_conf_evidence >= 2:
            return "high"
        medium_conf_evidence = sum(
            1 for e in normalized_evidence if e.get("confidence", 0) >= 0.4
        )
        if medium_conf_evidence >= 2:
            if base == "low":
                return "medium"

    return base


def compute_risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "none"
