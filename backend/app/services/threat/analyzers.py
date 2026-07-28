from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from app.services.threat.network import validate_no_ssrf
from app.services.threat.orchestrator import run_providers, providers_check_agreement
from app.services.threat.evidence import (
    normalize_results,
    deduplicate_evidence,
    detect_conflicts,
)


@dataclass
class AnalysisResult:
    normalized_input: str
    summary: str
    evidence: dict[str, Any]
    provider_results: dict[str, Any]
    sources_checked: list[str]
    risk_indicators: list[dict[str, Any]] = field(default_factory=list)
    normalized_evidence: list[dict[str, Any]] = field(default_factory=list)
    provider_agreement: dict[str, Any] = field(default_factory=dict)
    conflicts: list[dict[str, Any]] = field(default_factory=list)


class BaseAnalyzer(ABC):
    @abstractmethod
    async def analyze(self, input_value: str) -> AnalysisResult:
        ...


class URLAnalyzer(BaseAnalyzer):
    async def analyze(self, input_value: str) -> AnalysisResult:
        url = input_value if input_value.startswith(("http://", "https://")) else f"https://{input_value}"
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        normalized = url

        ssrf_error = validate_no_ssrf(hostname)

        if ssrf_error:
            evidence: dict[str, Any] = {
                "hostname": hostname,
                "scheme": parsed.scheme,
                "path": parsed.path or "/",
                "ssrf_blocked": True,
                "ssrf_reason": ssrf_error,
            }
            return AnalysisResult(
                normalized_input=normalized,
                summary=f"SSRF blocked: {ssrf_error}",
                evidence=evidence,
                provider_results={},
                sources_checked=[],
                risk_indicators=[{
                    "type": "ssrf_blocked",
                    "severity": "high",
                    "description": ssrf_error,
                }],
            )

        provider_results = await run_providers("url", url, target_for_providers=hostname)
        agreement = providers_check_agreement(provider_results)

        raw_evidence = normalize_results(provider_results)
        raw_evidence = deduplicate_evidence(raw_evidence)
        conflicts = detect_conflicts(raw_evidence)

        risk_indicators = []
        sources = []
        for ev in raw_evidence:
            if ev.evidence_type == "malicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "suspicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_suspicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "malicious_url" and ev.value:
                risk_indicators.append({
                    "type": "urlhaus_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "dns_no_resolution":
                risk_indicators.append({
                    "type": "dns_no_resolution",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "dns_many_ips":
                risk_indicators.append({
                    "type": "dns_many_ips",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "tls_invalid":
                risk_indicators.append({
                    "type": "tls_invalid",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "http_error":
                risk_indicators.append({
                    "type": "http_error_status",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "excessive_redirects":
                risk_indicators.append({
                    "type": "excessive_redirects",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })

        evidence_dict: dict[str, Any] = {
            "hostname": hostname,
            "scheme": parsed.scheme,
            "path": parsed.path or "/",
            "has_query": bool(parsed.query),
            "has_fragment": bool(parsed.fragment),
            "ssrf_blocked": False,
        }

        provider_results_dict: dict[str, Any] = {}
        for name, pr in provider_results.items():
            provider_results_dict[name] = {
                "source": pr.source,
                "status": pr.status.value,
                "data": pr.data,
                "error": pr.error,
            }

        parts = [f"Target: {normalized}"]
        if risk_indicators:
            parts.append(f"Found {len(risk_indicators)} risk indicator(s)")
        else:
            parts.append("No immediate risk indicators detected")
        if agreement.get("agreement") == "conflict":
            parts.append("Provider results conflict")
        summary = " | ".join(parts)

        return AnalysisResult(
            normalized_input=normalized,
            summary=summary,
            evidence=evidence_dict,
            provider_results=provider_results_dict,
            sources_checked=list(provider_results.keys()),
            risk_indicators=risk_indicators,
            normalized_evidence=[
                {
                    "type": e.evidence_type,
                    "value": e.value,
                    "source": e.source,
                    "confidence": e.confidence,
                    "severity": e.severity,
                    "explanation": e.explanation,
                }
                for e in raw_evidence
            ],
            provider_agreement=agreement,
            conflicts=conflicts,
        )


class DomainAnalyzer(BaseAnalyzer):
    async def analyze(self, input_value: str) -> AnalysisResult:
        domain = input_value.strip().lower()
        domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0]
        normalized = domain

        provider_results = await run_providers("domain", domain)
        agreement = providers_check_agreement(provider_results)

        raw_evidence = normalize_results(provider_results)
        raw_evidence = deduplicate_evidence(raw_evidence)
        conflicts = detect_conflicts(raw_evidence)

        risk_indicators = []
        for ev in raw_evidence:
            if ev.evidence_type == "malicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "suspicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_suspicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "malicious_url" and ev.value:
                risk_indicators.append({
                    "type": "urlhaus_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "dns_no_resolution":
                risk_indicators.append({
                    "type": "no_resolution",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "dns_many_ips":
                risk_indicators.append({
                    "type": "many_ips",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "tls_invalid":
                risk_indicators.append({
                    "type": "tls_invalid",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })

        label_count = len(domain.split("."))
        if label_count > 4:
            risk_indicators.append({
                "type": "many_subdomains",
                "severity": "low",
                "description": f"Domain has {label_count} labels",
            })

        evidence_dict: dict[str, Any] = {
            "domain": domain,
            "labels": domain.split("."),
            "tld": domain.split(".")[-1] if "." in domain else None,
        }

        provider_results_dict: dict[str, Any] = {}
        for name, pr in provider_results.items():
            provider_results_dict[name] = {
                "source": pr.source,
                "status": pr.status.value,
                "data": pr.data,
                "error": pr.error,
            }

        parts = [f"Domain: {normalized}"]
        if risk_indicators:
            parts.append(f"Found {len(risk_indicators)} risk indicator(s)")
        else:
            parts.append("No immediate risk indicators detected")
        if agreement.get("agreement") == "conflict":
            parts.append("Provider results conflict")
        summary = " | ".join(parts)

        return AnalysisResult(
            normalized_input=normalized,
            summary=summary,
            evidence=evidence_dict,
            provider_results=provider_results_dict,
            sources_checked=list(provider_results.keys()),
            risk_indicators=risk_indicators,
            normalized_evidence=[
                {
                    "type": e.evidence_type,
                    "value": e.value,
                    "source": e.source,
                    "confidence": e.confidence,
                    "severity": e.severity,
                    "explanation": e.explanation,
                }
                for e in raw_evidence
            ],
            provider_agreement=agreement,
            conflicts=conflicts,
        )


class IPAnalyzer(BaseAnalyzer):
    async def analyze(self, input_value: str) -> AnalysisResult:
        ip_str = input_value.strip()
        normalized = ip_str

        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_multicast:
                evidence: dict[str, Any] = {
                    "ip": str(ip),
                    "version": ip.version,
                    "is_private": ip.is_private,
                    "is_loopback": ip.is_loopback,
                    "is_multicast": ip.is_multicast,
                    "is_global": ip.is_global,
                    "ssrf_blocked": True,
                }
                return AnalysisResult(
                    normalized_input=normalized,
                    summary="Blocked IP type: private/reserved",
                    evidence=evidence,
                    provider_results={},
                    sources_checked=[],
                    risk_indicators=[{
                        "type": "private_ip",
                        "severity": "high",
                        "description": f"Blocked IP type: private/reserved",
                    }],
                )
            evidence = {
                "ip": str(ip),
                "version": ip.version,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_multicast": ip.is_multicast,
                "is_global": ip.is_global,
            }
        except ValueError:
            return AnalysisResult(
                normalized_input=normalized,
                summary="Invalid IP address format",
                evidence={"ip": ip_str, "error": "Invalid IP address"},
                provider_results={},
                sources_checked=[],
                risk_indicators=[{
                    "type": "invalid_ip",
                    "severity": "high",
                    "description": "Input is not a valid IP address",
                }],
            )

        provider_results = await run_providers("ip", ip_str)
        agreement = providers_check_agreement(provider_results)

        raw_evidence = normalize_results(provider_results)
        raw_evidence = deduplicate_evidence(raw_evidence)
        conflicts = detect_conflicts(raw_evidence)

        risk_indicators = []
        for ev in raw_evidence:
            if ev.evidence_type == "abuse_reputation":
                risk_indicators.append({
                    "type": "abuseipdb_score",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "tor_exit_node":
                risk_indicators.append({
                    "type": "tor_node",
                    "severity": ev.severity,
                    "description": ev.explanation,
                })
            elif ev.evidence_type == "malicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })

        provider_results_dict: dict[str, Any] = {}
        for name, pr in provider_results.items():
            provider_results_dict[name] = {
                "source": pr.source,
                "status": pr.status.value,
                "data": pr.data,
                "error": pr.error,
            }

        parts = [f"IP: {normalized}"]
        if risk_indicators:
            parts.append(f"Found {len(risk_indicators)} risk indicator(s)")
        else:
            parts.append("No abuse reports found")
        summary = " | ".join(parts)

        return AnalysisResult(
            normalized_input=normalized,
            summary=summary,
            evidence=evidence,
            provider_results=provider_results_dict,
            sources_checked=list(provider_results.keys()),
            risk_indicators=risk_indicators,
            normalized_evidence=[
                {
                    "type": e.evidence_type,
                    "value": e.value,
                    "source": e.source,
                    "confidence": e.confidence,
                    "severity": e.severity,
                    "explanation": e.explanation,
                }
                for e in raw_evidence
            ],
            provider_agreement=agreement,
            conflicts=conflicts,
        )


class HashAnalyzer(BaseAnalyzer):
    async def analyze(self, input_value: str) -> AnalysisResult:
        hash_val = input_value.strip()
        normalized = hash_val

        hash_type = self._detect_hash_type(hash_val)
        evidence = {"hash": hash_val, "detected_type": hash_type}

        if not hash_type:
            return AnalysisResult(
                normalized_input=normalized,
                summary="Unrecognized hash format",
                evidence=evidence,
                provider_results={},
                sources_checked=[],
                risk_indicators=[{
                    "type": "unknown_hash_format",
                    "severity": "medium",
                    "description": "Hash does not match MD5, SHA1, or SHA256 format",
                }],
            )

        provider_results = await run_providers("hash", hash_val)
        agreement = providers_check_agreement(provider_results)

        raw_evidence = normalize_results(provider_results)
        raw_evidence = deduplicate_evidence(raw_evidence)
        conflicts = detect_conflicts(raw_evidence)

        risk_indicators = []
        for ev in raw_evidence:
            if ev.evidence_type == "malicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "suspicious_detection" and ev.value:
                risk_indicators.append({
                    "type": "virustotal_suspicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })
            elif ev.evidence_type == "malicious_url" and ev.value:
                risk_indicators.append({
                    "type": "urlhaus_malicious",
                    "severity": ev.severity,
                    "description": ev.explanation,
                    "source": ev.source,
                })

        provider_results_dict: dict[str, Any] = {}
        for name, pr in provider_results.items():
            provider_results_dict[name] = {
                "source": pr.source,
                "status": pr.status.value,
                "data": pr.data,
                "error": pr.error,
            }

        parts = [f"Hash ({hash_type}): {normalized[:16]}..."]
        if risk_indicators:
            parts.append(f"Found {len(risk_indicators)} risk indicator(s)")
        else:
            parts.append("No vendor detections")
        if agreement.get("agreement") == "conflict":
            parts.append("Provider results conflict")
        summary = " | ".join(parts)

        return AnalysisResult(
            normalized_input=normalized,
            summary=summary,
            evidence=evidence,
            provider_results=provider_results_dict,
            sources_checked=list(provider_results.keys()),
            risk_indicators=risk_indicators,
            normalized_evidence=[
                {
                    "type": e.evidence_type,
                    "value": e.value,
                    "source": e.source,
                    "confidence": e.confidence,
                    "severity": e.severity,
                    "explanation": e.explanation,
                }
                for e in raw_evidence
            ],
            provider_agreement=agreement,
            conflicts=conflicts,
        )

    def _detect_hash_type(self, hash_val: str) -> Optional[str]:
        if re.match(r"^[a-fA-F0-9]{32}$", hash_val):
            return "MD5"
        if re.match(r"^[a-fA-F0-9]{40}$", hash_val):
            return "SHA1"
        if re.match(r"^[a-fA-F0-9]{64}$", hash_val):
            return "SHA256"
        return None


def get_analyzer(input_type: str) -> BaseAnalyzer:
    mapping = {
        "url": URLAnalyzer(),
        "domain": DomainAnalyzer(),
        "ip": IPAnalyzer(),
        "hash": HashAnalyzer(),
    }
    analyzer = mapping.get(input_type)
    if not analyzer:
        raise ValueError(f"Unsupported input type: {input_type}")
    return analyzer
