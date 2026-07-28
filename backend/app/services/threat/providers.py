from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional
from urllib.parse import quote

import aiohttp

from app.core.config import settings
from app.services.threat.network import (
    DNSResult,
    HTTPObservation,
    resolve_dns,
    observe_http,
    get_aiohttp_session,
)

logger = logging.getLogger(__name__)


class ProviderStatus(Enum):
    SUCCESS = "success"
    NO_DATA = "no_data"
    UNAVAILABLE = "unavailable"
    RATE_LIMITED = "rate_limited"
    AUTHENTICATION_ERROR = "authentication_error"
    TIMEOUT = "timeout"
    INVALID_REQUEST = "invalid_request"
    ERROR = "error"


@dataclass
class ProviderResult:
    source: str
    status: ProviderStatus
    data: dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    confidence_contribution: float = 0.0
    rate_limit_remaining: Optional[int] = None
    rate_limit_reset: Optional[int] = None


class IntelligenceProvider(ABC):
    @abstractmethod
    async def check(self, target: str) -> ProviderResult:
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    def version(self) -> str:
        return "1.0"

    @property
    def supported_types(self) -> list[str]:
        return []

    @property
    def requires_credentials(self) -> bool:
        return False

    @property
    def request_timeout(self) -> int:
        return settings.PROVIDER_REQUEST_TIMEOUT


def http_status_to_status(status: Optional[int], error_text: str = "") -> ProviderStatus:
    if status == 401 or status == 403:
        return ProviderStatus.AUTHENTICATION_ERROR
    if status == 429:
        return ProviderStatus.RATE_LIMITED
    if status == 404:
        return ProviderStatus.NO_DATA
    if status is not None and status >= 500:
        return ProviderStatus.ERROR
    if status is None and "timeout" in error_text.lower():
        return ProviderStatus.TIMEOUT
    return ProviderStatus.ERROR


# ---------------------------------------------------------------------------
# DNS Analysis
# ---------------------------------------------------------------------------

class DNSAnalysisProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "dns"

    @property
    def supported_types(self) -> list[str]:
        return ["url", "domain"]

    async def check(self, target: str) -> ProviderResult:
        dns = await resolve_dns(target)
        if dns.error:
            return ProviderResult(
                source=self.name,
                status=ProviderStatus.ERROR,
                error=dns.error,
            )
        data: dict[str, Any] = {}
        if dns.a_records:
            data["a_records"] = dns.a_records
        if dns.aaaa_records:
            data["aaaa_records"] = dns.aaaa_records
        if dns.cname_records:
            data["cname_records"] = dns.cname_records
        if dns.txt_records:
            data["txt_records"] = dns.txt_records[:10]
        if dns.mx_records:
            data["mx_records"] = dns.mx_records
        if dns.ns_records:
            data["ns_records"] = dns.ns_records

        ip_count = len(dns.a_records) + len(dns.aaaa_records)
        data["ip_count"] = ip_count
        data["has_ipv6"] = len(dns.aaaa_records) > 0

        risk_flags = []
        if ip_count == 0:
            risk_flags.append("no_resolution")
        if ip_count > 10:
            risk_flags.append("many_ips")
        if dns.txt_records and any("v=spf" in t.lower() for t in dns.txt_records if t):
            risk_flags.append("has_spf")

        data["risk_flags"] = risk_flags
        return ProviderResult(
            source=self.name, status=ProviderStatus.SUCCESS, data=data,
            confidence_contribution=0.5,
        )


# ---------------------------------------------------------------------------
# TLS / HTTP Observation
# ---------------------------------------------------------------------------

class TLSAnalysisProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "tls"

    @property
    def supported_types(self) -> list[str]:
        return ["url", "domain"]

    async def check(self, target: str) -> ProviderResult:
        url = f"https://{target}"
        obs = await observe_http(url)
        data: dict[str, Any] = {
            "status_code": obs.status_code,
            "tls_version": obs.tls_version,
            "tls_valid": obs.tls_valid,
            "tls_issuer": obs.tls_issuer,
        }
        if obs.redirect_chain:
            data["redirect_chain"] = obs.redirect_chain
        if obs.final_url:
            data["final_url"] = obs.final_url
        if obs.error:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=obs.error, data=data,
            )
        return ProviderResult(
            source=self.name, status=ProviderStatus.SUCCESS, data=data,
            confidence_contribution=0.3,
        )


# ---------------------------------------------------------------------------
# HTTP Observation
# ---------------------------------------------------------------------------

class HTTPObservationProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "http_observation"

    @property
    def supported_types(self) -> list[str]:
        return ["url", "domain"]

    async def check(self, target: str) -> ProviderResult:
        url = target if target.startswith(("http://", "https://")) else f"https://{target}"
        obs = await observe_http(url)
        data: dict[str, Any] = {
            "status_code": obs.status_code,
            "final_url": obs.final_url,
            "redirect_chain": obs.redirect_chain,
        }
        if obs.tls_version:
            data["tls_version"] = obs.tls_version
        if obs.tls_valid is not None:
            data["tls_valid"] = obs.tls_valid
        if obs.tls_issuer:
            data["tls_issuer"] = obs.tls_issuer

        if obs.error:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=obs.error, data=data,
            )
        return ProviderResult(
            source=self.name, status=ProviderStatus.SUCCESS, data=data,
            confidence_contribution=0.3,
        )


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

class VirusTotalProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "virustotal"

    @property
    def supported_types(self) -> list[str]:
        return ["url", "domain", "ip", "hash"]

    @property
    def requires_credentials(self) -> bool:
        return True

    async def check(self, target: str) -> ProviderResult:
        api_key = settings.VIRUSTOTAL_API_KEY
        if not api_key or not api_key.get_secret_value():
            return ProviderResult(
                source=self.name, status=ProviderStatus.UNAVAILABLE,
                data={"reason": "no_api_key"},
            )

        session = await get_aiohttp_session()
        headers = {"x-apikey": api_key.get_secret_value()}

        try:
            vt_type = self._classify(target)
            url = f"https://www.virustotal.com/api/v3/{vt_type}/{self._encode(target)}"
            async with session.get(url, headers=headers) as resp:
                status = http_status_to_status(resp.status)
                if status != ProviderStatus.SUCCESS and status != ProviderStatus.NO_DATA:
                    err_msg = ""
                    try:
                        body = await resp.json()
                        err_msg = body.get("error", {}).get("message", f"HTTP {resp.status}")
                    except Exception:
                        err_msg = f"HTTP {resp.status}"
                    return ProviderResult(
                        source=self.name, status=status, error=err_msg,
                    )

                if resp.status == 404:
                    return ProviderResult(
                        source=self.name, status=ProviderStatus.NO_DATA,
                        data={"found": False},
                    )

                body = await resp.json()
                attrs = body.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total_votes = attrs.get("total_votes", {})
                reputation = attrs.get("reputation", 0)

                confidence = 0.0
                total_engines = malicious + suspicious + stats.get("harmless", 0) + stats.get("undetected", 0)
                if total_engines > 0:
                    detection_ratio = (malicious + suspicious) / total_engines
                    confidence = min(detection_ratio * 2, 0.95)

                return ProviderResult(
                    source=self.name,
                    status=ProviderStatus.SUCCESS,
                    data={
                        "found": True,
                        "malicious": malicious,
                        "suspicious": suspicious,
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "total_votes": total_votes,
                        "reputation": reputation,
                        "last_analysis_date": attrs.get("last_analysis_date"),
                    },
                    confidence_contribution=confidence,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError) as e:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=str(e)[:200],
            )

    def _classify(self, target: str) -> str:
        if re.match(r"^[a-fA-F0-9]{32}$", target):
            return "files"
        if re.match(r"^[a-fA-F0-9]{64}$", target):
            return "files"
        if re.match(r"^[a-fA-F0-9]{40}$", target):
            return "files"
        if ":" in target or re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target):
            return "ip_addresses"
        return "domains"

    def _encode(self, target: str) -> str:
        if self._classify(target) == "files":
            if re.match(r"^[a-fA-F0-9]{32,64}$", target):
                return target.lower()
            return hashlib.sha256(target.encode()).hexdigest()
        return quote(target, safe="")


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

class AbuseIPDBProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "abuseipdb"

    @property
    def supported_types(self) -> list[str]:
        return ["ip"]

    @property
    def requires_credentials(self) -> bool:
        return True

    async def check(self, target: str) -> ProviderResult:
        api_key = settings.ABUSEIPDB_API_KEY
        if not api_key or not api_key.get_secret_value():
            return ProviderResult(
                source=self.name, status=ProviderStatus.UNAVAILABLE,
                data={"reason": "no_api_key"},
            )

        session = await get_aiohttp_session()
        headers = {"Key": api_key.get_secret_value(), "Accept": "application/json"}
        url = "https://api.abuseipdb.com/api/v2/check"
        params = {"ipAddress": target, "maxAgeInDays": "90"}

        try:
            async with session.get(url, headers=headers, params=params) as resp:
                status = http_status_to_status(resp.status)
                if status != ProviderStatus.SUCCESS and status != ProviderStatus.NO_DATA:
                    err_msg = ""
                    try:
                        body = await resp.json()
                        err_msg = body.get("errors", [{}])[0].get("detail", f"HTTP {resp.status}")
                    except Exception:
                        err_msg = f"HTTP {resp.status}"
                    return ProviderResult(
                        source=self.name, status=status, error=err_msg,
                    )

                body = await resp.json()
                data = body.get("data", {})
                score = data.get("abuseConfidenceScore", 0)
                confidence = min(score / 100, 0.95) if score else 0.0

                return ProviderResult(
                    source=self.name,
                    status=ProviderStatus.SUCCESS,
                    data={
                        "found": score > 0,
                        "abuse_confidence_score": score,
                        "total_reports": data.get("totalReports", 0),
                        "last_reported_at": data.get("lastReportedAt"),
                        "country_code": data.get("countryCode"),
                        "domain": data.get("domain"),
                        "isp": data.get("isp"),
                        "usage_type": data.get("usageType"),
                        "is_whitelisted": data.get("isWhitelisted", False),
                        "is_tor": data.get("isTor", False),
                    },
                    confidence_contribution=confidence,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError) as e:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=str(e)[:200],
            )


# ---------------------------------------------------------------------------
# URLhaus
# ---------------------------------------------------------------------------

class URLhausProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "urlhaus"

    @property
    def supported_types(self) -> list[str]:
        return ["url", "domain", "hash"]

    @property
    def requires_credentials(self) -> bool:
        return False

    async def check(self, target: str) -> ProviderResult:
        session = await get_aiohttp_session()
        try:
            vt_type = self._classify(target)
            if vt_type == "url":
                payload = {"url": target}
            elif vt_type == "hash":
                payload = {"sha256": target}
            else:
                payload = {"host": target}

            async with session.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data=payload,
                timeout=aiohttp.ClientTimeout(total=self.request_timeout),
            ) as resp:
                body = await resp.json()
                query_status = body.get("query_status", "")

                if query_status == "no_results":
                    return ProviderResult(
                        source=self.name, status=ProviderStatus.NO_DATA,
                        data={"found": False},
                    )
                if query_status == "invalid_url":
                    return ProviderResult(
                        source=self.name, status=ProviderStatus.INVALID_REQUEST,
                        error="Invalid URL format",
                    )
                if query_status != "ok":
                    return ProviderResult(
                        source=self.name, status=ProviderStatus.ERROR,
                        error=f"Query status: {query_status}",
                    )

                return ProviderResult(
                    source=self.name,
                    status=ProviderStatus.SUCCESS,
                    data={
                        "found": True,
                        "urlhaus_id": body.get("id"),
                        "urlhaus_url": body.get("url"),
                        "urlhaus_host": body.get("host"),
                        "threat": body.get("threat"),
                        "tags": body.get("tags", []),
                        "date_added": body.get("date_added"),
                        "payloads": body.get("payloads", []),
                        "url_status": body.get("url_status"),
                        "last_online": body.get("last_online"),
                        "reporter": body.get("reporter"),
                    },
                    confidence_contribution=0.8 if body.get("url_status") == "online" else 0.6,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError) as e:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=str(e)[:200],
            )

    def _classify(self, target: str) -> str:
        if target.startswith(("http://", "https://")):
            return "url"
        if re.match(r"^[a-fA-F0-9]{64}$", target):
            return "hash"
        return "host"


# ---------------------------------------------------------------------------
# RDAP (Registration Data Access Protocol)
# ---------------------------------------------------------------------------

class RDAPProvider(IntelligenceProvider):
    @property
    def name(self) -> str:
        return "rdap"

    @property
    def supported_types(self) -> list[str]:
        return ["domain", "ip"]

    @property
    def requires_credentials(self) -> bool:
        return False

    async def check(self, target: str) -> ProviderResult:
        session = await get_aiohttp_session()
        try:
            rdap_type = "domain" if self._is_domain(target) else "ip"
            url = f"https://rdap-bootstrap.arin.net/bootstrap/{rdap_type}/{target}"
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=self.request_timeout),
                headers={"Accept": "application/rdap+json"},
            ) as resp:
                status = http_status_to_status(resp.status)
                if status != ProviderStatus.SUCCESS and status != ProviderStatus.NO_DATA:
                    return ProviderResult(
                        source=self.name, status=status,
                        error=f"HTTP {resp.status}",
                    )

                body = await resp.json()

                events = body.get("events", [])
                registration_date = None
                expiry_date = None
                for e in events:
                    if e.get("eventAction") == "registration":
                        registration_date = e.get("eventDate")
                    if e.get("eventAction") == "expiration":
                        expiry_date = e.get("eventDate")

                entities = body.get("entities", [])
                registrant_name = None
                registrant_org = None
                for entity in entities:
                    if entity.get("roles") and "registrant" in entity.get("roles", []):
                        vcards = entity.get("vcardArray", [])
                        if len(vcards) > 1:
                            for item in vcards[1]:
                                if item[0] == "fn":
                                    registrant_name = item[3]
                                if item[0] == "org":
                                    registrant_org = item[3]

                nameservers = [n.get("ldhName", "") for n in body.get("nameservers", []) if n.get("ldhName")]

                return ProviderResult(
                    source=self.name,
                    status=ProviderStatus.SUCCESS,
                    data={
                        "handle": body.get("handle"),
                        "registration_date": registration_date,
                        "expiry_date": expiry_date,
                        "nameservers": nameservers,
                        "registrant_name": registrant_name,
                        "registrant_organization": registrant_org,
                        "dnssec": body.get("secureDNS", {}).get("delegationSigned"),
                        "status": body.get("status", []),
                        "rdap_conformance": body.get("rdapConformance", []),
                    },
                    confidence_contribution=0.4,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, json.JSONDecodeError) as e:
            return ProviderResult(
                source=self.name, status=ProviderStatus.ERROR,
                error=str(e)[:200],
            )

    def _is_domain(self, target: str) -> bool:
        return "." in target and not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target)
