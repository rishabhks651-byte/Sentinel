from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from app.services.threat.providers import ProviderResult, ProviderStatus


@dataclass
class NormalizedEvidence:
    evidence_type: str
    value: Any
    source: str
    confidence: float
    severity: str  # low | medium | high | critical
    explanation: str
    observed_at: Optional[str] = None
    dedup_key: str = ""


def normalize_results(
    provider_results: dict[str, ProviderResult],
) -> list[NormalizedEvidence]:
    evidence: list[NormalizedEvidence] = []

    for name, result in provider_results.items():
        if result.status == ProviderStatus.UNAVAILABLE:
            evidence.append(NormalizedEvidence(
                evidence_type="provider_unavailable",
                value=True,
                source=name,
                confidence=0.0,
                severity="low",
                explanation=f"{name} is unavailable (no API key configured)",
            ))
            continue

        if result.status in (ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.RATE_LIMITED):
            evidence.append(NormalizedEvidence(
                evidence_type="provider_error",
                value=True,
                source=name,
                confidence=0.0,
                severity="low",
                explanation=f"{name} returned error: {result.error or result.status.value}",
            ))
            continue

        if result.status == ProviderStatus.NO_DATA:
            evidence.append(NormalizedEvidence(
                evidence_type="no_data",
                value=False,
                source=name,
                confidence=0.0,
                severity="low",
                explanation=f"{name}: no data found for this indicator",
            ))
            continue

        data = result.data

        if name == "virustotal":
            malicious = data.get("malicious", 0)
            suspicious = data.get("suspicious", 0)
            if malicious > 0:
                evidence.append(NormalizedEvidence(
                    evidence_type="malicious_detection",
                    value=True,
                    source=name,
                    confidence=result.confidence_contribution,
                    severity="critical" if malicious >= 5 else "high",
                    explanation=f"Detected as malicious by {malicious} security vendor(s)",
                    observed_at=result.observed_at,
                    dedup_key=f"vt_malicious_{malicious}",
                ))
            if suspicious > 0:
                evidence.append(NormalizedEvidence(
                    evidence_type="suspicious_detection",
                    value=True,
                    source=name,
                    confidence=result.confidence_contribution,
                    severity="medium",
                    explanation=f"Flagged as suspicious by {suspicious} vendor(s)",
                    observed_at=result.observed_at,
                    dedup_key=f"vt_suspicious_{suspicious}",
                ))
            if malicious == 0 and suspicious == 0:
                evidence.append(NormalizedEvidence(
                    evidence_type="no_detection",
                    value=True,
                    source=name,
                    confidence=result.confidence_contribution,
                    severity="low",
                    explanation="No malicious detections reported by VirusTotal",
                    observed_at=result.observed_at,
                ))

        elif name == "abuseipdb":
            score = data.get("abuse_confidence_score", 0)
            reports = data.get("total_reports", 0)
            if score > 0:
                severity = "critical" if score >= 75 else "high" if score >= 50 else "medium"
                evidence.append(NormalizedEvidence(
                    evidence_type="abuse_reputation",
                    value=score,
                    source=name,
                    confidence=result.confidence_contribution,
                    severity=severity,
                    explanation=f"AbuseIPDB confidence score: {score}% ({reports} report(s))",
                    observed_at=result.observed_at,
                    dedup_key=f"abuseipdb_{score}",
                ))
            if data.get("is_tor"):
                evidence.append(NormalizedEvidence(
                    evidence_type="tor_exit_node",
                    value=True,
                    source=name,
                    confidence=0.7,
                    severity="medium",
                    explanation="IP is a known Tor exit node",
                ))

        elif name == "urlhaus":
            if data.get("found"):
                threat = data.get("threat", "unknown")
                tags = data.get("tags", [])
                url_status = data.get("url_status", "unknown")
                evidence.append(NormalizedEvidence(
                    evidence_type="malicious_url",
                    value=True,
                    source=name,
                    confidence=result.confidence_contribution,
                    severity="critical" if url_status == "online" else "high",
                    explanation=f"URLhaus reported as {threat} (status: {url_status}, tags: {', '.join(tags[:5])})",
                    observed_at=result.observed_at,
                    dedup_key=f"urlhaus_{data.get('urlhaus_id', '')}",
                ))

        elif name in ("dns",):
            risk_flags = data.get("risk_flags", [])
            for flag in risk_flags:
                if flag == "no_resolution":
                    evidence.append(NormalizedEvidence(
                        evidence_type="dns_no_resolution",
                        value=True,
                        source=name,
                        confidence=0.7,
                        severity="high",
                        explanation="Domain does not resolve to any IP address",
                        dedup_key="dns_no_resolution",
                    ))
                elif flag == "many_ips":
                    count = data.get("ip_count", 0)
                    evidence.append(NormalizedEvidence(
                        evidence_type="dns_many_ips",
                        value=True,
                        source=name,
                        confidence=0.5,
                        severity="medium",
                        explanation=f"Domain resolves to {count} IP addresses (unusually high)",
                        dedup_key="dns_many_ips",
                    ))

        elif name == "tls":
            tls_valid = data.get("tls_valid")
            if tls_valid is False:
                evidence.append(NormalizedEvidence(
                    evidence_type="tls_invalid",
                    value=False,
                    source=name,
                    confidence=0.8,
                    severity="high",
                    explanation="TLS certificate validation failed",
                    dedup_key="tls_invalid",
                ))

        elif name == "http_observation":
            status_code = data.get("status_code")
            if status_code and status_code >= 400:
                severity = "high" if status_code >= 500 else "medium"
                evidence.append(NormalizedEvidence(
                    evidence_type="http_error",
                    value=status_code,
                    source=name,
                    confidence=0.6,
                    severity=severity,
                    explanation=f"HTTP {status_code} response from {data.get('final_url', 'unknown')}",
                    dedup_key=f"http_{status_code}",
                ))
            redirects = data.get("redirect_chain", [])
            if len(redirects) > 2:
                evidence.append(NormalizedEvidence(
                    evidence_type="excessive_redirects",
                    value=len(redirects),
                    source=name,
                    confidence=0.5,
                    severity="medium",
                    explanation=f"URL redirected {len(redirects)} times",
                    dedup_key="excessive_redirects",
                ))

        elif name == "rdap":
            reg_date = data.get("registration_date")
            expiry = data.get("expiry_date")
            if reg_date:
                evidence.append(NormalizedEvidence(
                    evidence_type="domain_registration",
                    value=reg_date,
                    source=name,
                    confidence=0.4,
                    severity="low",
                    explanation=f"Domain registered: {reg_date}",
                    observed_at=result.observed_at,
                ))
            if expiry:
                evidence.append(NormalizedEvidence(
                    evidence_type="domain_expiry",
                    value=expiry,
                    source=name,
                    confidence=0.4,
                    severity="low",
                    explanation=f"Domain expires: {expiry}",
                    observed_at=result.observed_at,
                ))

    return evidence


def deduplicate_evidence(items: list[NormalizedEvidence]) -> list[NormalizedEvidence]:
    seen_keys: set[str] = set()
    result: list[NormalizedEvidence] = []
    for item in items:
        key = item.dedup_key or f"{item.evidence_type}:{item.source}:{item.value}"
        if key not in seen_keys:
            seen_keys.add(key)
            result.append(item)
    return result


def detect_conflicts(evidence: list[NormalizedEvidence]) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    malicious_sources: list[str] = []
    benign_sources: list[str] = []
    error_sources: list[str] = []

    for item in evidence:
        if item.evidence_type in (
            "malicious_detection", "suspicious_detection",
            "abuse_reputation", "malicious_url",
            "dns_no_resolution", "tls_invalid",
        ):
            if item.value:
                malicious_sources.append(item.source)
        elif item.evidence_type in ("no_detection",):
            benign_sources.append(item.source)
        elif item.evidence_type in ("provider_error", "provider_unavailable"):
            error_sources.append(item.source)

    if malicious_sources and benign_sources:
        conflicts.append({
            "type": "provider_disagreement",
            "malicious_sources": list(set(malicious_sources)),
            "benign_sources": list(set(benign_sources)),
            "description": f"Providers disagree: {', '.join(set(malicious_sources))} report malicious, "
                          f"while {', '.join(set(benign_sources))} report no threat",
        })

    return conflicts
