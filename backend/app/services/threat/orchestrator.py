from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Optional

from app.core.config import settings
from app.services.threat.providers import (
    IntelligenceProvider,
    ProviderResult,
    ProviderStatus,
    DNSAnalysisProvider,
    TLSAnalysisProvider,
    HTTPObservationProvider,
    VirusTotalProvider,
    AbuseIPDBProvider,
    URLhausProvider,
    RDAPProvider,
)

logger = logging.getLogger(__name__)

# Provider health registry (in-memory)
_provider_health: dict[str, dict[str, Any]] = {}


def get_provider_health() -> dict[str, dict[str, Any]]:
    return dict(_provider_health)


def get_providers_for_type(input_type: str) -> list[IntelligenceProvider]:
    mapping: dict[str, list[IntelligenceProvider]] = {
        "url": [
            DNSAnalysisProvider(),
            HTTPObservationProvider(),
            VirusTotalProvider(),
            URLhausProvider(),
        ],
        "domain": [
            DNSAnalysisProvider(),
            TLSAnalysisProvider(),
            VirusTotalProvider(),
            URLhausProvider(),
            RDAPProvider(),
        ],
        "ip": [
            AbuseIPDBProvider(),
            VirusTotalProvider(),
            RDAPProvider(),
        ],
        "hash": [
            VirusTotalProvider(),
            URLhausProvider(),
        ],
    }
    return mapping.get(input_type, [])


def _can_run(provider: IntelligenceProvider) -> tuple[bool, Optional[str]]:
    health = _provider_health.get(provider.name, {})
    consecutive_failures = health.get("consecutive_failures", 0)
    cooldown_until = health.get("cooldown_until", 0.0)

    if provider.requires_credentials:
        api_key = getattr(settings, f"{provider.name.upper()}_API_KEY", None)
        exists = api_key and getattr(api_key, "get_secret_value", lambda: None)()
        if not exists:
            return False, "no_api_key"

    if consecutive_failures >= settings.PROVIDER_HEALTH_FAILURE_THRESHOLD:
        if time.monotonic() < cooldown_until:
            remaining = int(cooldown_until - time.monotonic())
            return False, f"cooldown ({remaining}s remaining)"

    return True, None


def _record_success(provider_name: str) -> None:
    health = _provider_health.setdefault(provider_name, {})
    health["consecutive_failures"] = 0
    health["last_success"] = time.monotonic()
    health["last_success_at"] = time.time()
    health["total_success"] = health.get("total_success", 0) + 1


def _record_failure(provider_name: str) -> None:
    health = _provider_health.setdefault(provider_name, {})
    health["consecutive_failures"] = health.get("consecutive_failures", 0) + 1
    health["last_failure"] = time.monotonic()
    health["last_failure_at"] = time.time()
    health["total_failures"] = health.get("total_failures", 0) + 1

    if health["consecutive_failures"] >= settings.PROVIDER_HEALTH_FAILURE_THRESHOLD:
        health["cooldown_until"] = time.monotonic() + settings.PROVIDER_COOLDOWN_SECONDS
        logger.warning(
            "Provider cooldown activated",
            extra={
                "provider": provider_name,
                "cooldown_seconds": settings.PROVIDER_COOLDOWN_SECONDS,
                "consecutive_failures": health["consecutive_failures"],
            },
        )


async def run_providers(
    input_type: str,
    target: str,
    target_for_providers: Optional[str] = None,
) -> dict[str, ProviderResult]:
    providers = get_providers_for_type(input_type)
    semaphore = asyncio.Semaphore(settings.ANALYSIS_MAX_CONCURRENCY)

    async def _run_one(provider: IntelligenceProvider) -> tuple[str, ProviderResult]:
        can_run, reason = _can_run(provider)
        if not can_run:
            status = ProviderStatus.UNAVAILABLE if reason == "no_api_key" else ProviderStatus.ERROR
            return provider.name, ProviderResult(
                source=provider.name, status=status,
                data={"reason": reason} if reason else {},
                error=reason,
            )

        prov_target = target_for_providers if target_for_providers else target
        async with semaphore:
            try:
                result = await provider.check(prov_target)
                if result.status == ProviderStatus.SUCCESS or result.status == ProviderStatus.NO_DATA:
                    _record_success(provider.name)
                else:
                    _record_failure(provider.name)
                return provider.name, result
            except Exception as e:
                _record_failure(provider.name)
                return provider.name, ProviderResult(
                    source=provider.name,
                    status=ProviderStatus.ERROR,
                    error=str(e)[:200],
                )

    tasks = [_run_one(p) for p in providers]
    results = await asyncio.gather(*tasks)
    return dict(results)


def providers_check_agreement(results: dict[str, ProviderResult]) -> dict[str, Any]:
    malicious_count = 0
    benign_count = 0
    error_count = 0
    total = len(results)

    for name, result in results.items():
        if result.status in (ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.RATE_LIMITED):
            error_count += 1
            continue
        if result.status == ProviderStatus.UNAVAILABLE:
            continue

        data = result.data
        if name == "virustotal":
            if data.get("malicious", 0) > 0 or data.get("suspicious", 0) > 0:
                malicious_count += 1
            else:
                benign_count += 1
        elif name == "abuseipdb":
            if data.get("abuse_confidence_score", 0) >= 50:
                malicious_count += 1
            else:
                benign_count += 1
        elif name == "urlhaus":
            if data.get("found") and data.get("url_status") == "online":
                malicious_count += 1
            else:
                benign_count += 1
        elif name in ("dns", "tls", "http_observation", "rdap"):
            risk_flags = data.get("risk_flags", [])
            if risk_flags:
                malicious_count += 1
            else:
                benign_count += 1

    responded = malicious_count + benign_count
    if responded == 0:
        return {"agreement": "unknown", "malicious_sources": 0, "benign_sources": 0, "total_responded": 0}

    if malicious_count > 0 and benign_count == 0:
        agreement = "agree_malicious"
    elif benign_count > 0 and malicious_count == 0:
        agreement = "agree_benign"
    elif malicious_count > 0 and benign_count > 0:
        agreement = "conflict"
    else:
        agreement = "unknown"

    return {
        "agreement": agreement,
        "malicious_sources": malicious_count,
        "benign_sources": benign_count,
        "total_responded": responded,
        "total_providers": total,
        "total_errors": error_count,
    }
