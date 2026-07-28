from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

import aiohttp

from app.core.config import settings

PRIVATE_IP_RANGES = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

CLOUD_METADATA_ENDPOINTS = [
    "169.254.169.254",
    "fd00:ec2::254",
    "100.100.100.200",
]


def is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in PRIVATE_IP_RANGES)
    except ValueError:
        return False


def is_cloud_metadata_ip(ip_str: str) -> bool:
    return ip_str in CLOUD_METADATA_ENDPOINTS


def is_safe_hostname(hostname: str) -> bool:
    parsed = urlparse(f"http://{hostname}")
    if parsed.port and parsed.port not in (80, 443):
        return False
    return True


async def resolve_hostname(hostname: str, timeout: int = 5) -> list[str]:
    loop = asyncio.get_event_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, family=socket.AF_UNSPEC),
            timeout=timeout,
        )
        ips = list(dict.fromkeys(info[4][0] for info in infos))
        return ips
    except (socket.gaierror, asyncio.TimeoutError, OSError):
        return []


def validate_no_ssrf(hostname: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(hostname)
        if is_private_ip(hostname) or is_cloud_metadata_ip(hostname):
            return "Internal or metadata IP addresses are not allowed"
        return None
    except ValueError:
        pass

    if not is_safe_hostname(hostname):
        return "Invalid hostname"
    return None


async def resolve_and_check_ssrf(hostname: str) -> tuple[Optional[str], list[str]]:
    ips = await resolve_hostname(hostname, settings.ANALYSIS_DNS_TIMEOUT)
    if not ips:
        return "Could not resolve hostname", []

    for ip in ips:
        if is_private_ip(ip) or is_cloud_metadata_ip(ip):
            return f"Hostname resolves to blocked IP: {ip}", ips
    return None, ips


@dataclass
class DNSResult:
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    ns_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    error: Optional[str] = None


async def resolve_dns(hostname: str) -> DNSResult:
    result = DNSResult()
    loop = asyncio.get_event_loop()

    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, family=socket.AF_UNSPEC),
            timeout=settings.ANALYSIS_DNS_TIMEOUT,
        )
        seen = set()
        for info in infos:
            ip = info[4][0]
            if ip not in seen:
                seen.add(ip)
                if info[0] == socket.AF_INET:
                    result.a_records.append(ip)
                elif info[0] == socket.AF_INET6:
                    result.aaaa_records.append(ip)
    except (socket.gaierror, asyncio.TimeoutError, OSError) as e:
        result.error = str(e)

    return result


@dataclass
class HTTPObservation:
    status_code: Optional[int] = None
    headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    tls_version: Optional[str] = None
    tls_valid: Optional[bool] = None
    tls_issuer: Optional[str] = None
    error: Optional[str] = None
    final_url: Optional[str] = None


async def observe_http(url: str) -> HTTPObservation:
    result = HTTPObservation()
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    ssrf_error = validate_no_ssrf(hostname)
    if ssrf_error:
        result.error = ssrf_error
        return result

    error, ips = await resolve_and_check_ssrf(hostname)
    if error:
        result.error = error
        return result

    timeout = aiohttp.ClientTimeout(
        total=settings.ANALYSIS_HTTP_TIMEOUT,
        connect=10,
    )

    connector = aiohttp.TCPConnector(
        force_close=True,
        enable_cleanup_closed=True,
    )

    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
        redirects: list[str] = []
        current_url = url
        try:
            for _ in range(settings.ANALYSIS_MAX_REDIRECTS + 1):
                parsed_current = urlparse(current_url)
                hostname_current = parsed_current.hostname or ""

                ssrf_error = validate_no_ssrf(hostname_current)
                if ssrf_error:
                    result.error = f"SSRF blocked after redirect: {ssrf_error}"
                    return result

                error, _ = await resolve_and_check_ssrf(hostname_current)
                if error:
                    result.error = f"SSRF blocked after redirect: {error}"
                    return result

                async with session.get(
                    current_url,
                    allow_redirects=False,
                    headers={"User-Agent": "Sentinel/1.0 Security Analyzer"},
                ) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        location = resp.headers.get("Location", "")
                        if not location:
                            break
                        redirects.append(current_url)
                        current_url = location
                        continue

                    result.status_code = resp.status
                    result.final_url = str(resp.url)
                    result.headers = dict(resp.headers)
                    result.redirect_chain = redirects

                    if resp.url.scheme == "https":
                        try:
                            transport = resp.connection.transport
                            if transport and hasattr(transport, "get_extra_info"):
                                ssl_obj = transport.get_extra_info("ssl_object")
                                if ssl_obj:
                                    version_num = ssl_obj.version()
                                    result.tls_version = version_num
                                    cert = ssl_obj.getpeercert()
                                    if cert:
                                        result.tls_valid = True
                                        issuer = dict(x[0] for x in cert.get("issuer", []))
                                        result.tls_issuer = issuer.get("organizationName", "Unknown")
                        except Exception:
                            result.tls_valid = False
                    break
            else:
                result.error = "Maximum redirects exceeded"

        except aiohttp.ClientError as e:
            result.error = str(e)
        except asyncio.TimeoutError:
            result.error = "Request timed out"
        except Exception as e:
            result.error = f"Unexpected error: {str(e)[:200]}"

    return result


aiohttp_client = None


async def get_aiohttp_session() -> aiohttp.ClientSession:
    global aiohttp_client
    if aiohttp_client is None or aiohttp_client.closed:
        connector = aiohttp.TCPConnector(force_close=True, enable_cleanup_closed=True)
        timeout = aiohttp.ClientTimeout(total=settings.ANALYSIS_HTTP_TIMEOUT)
        aiohttp_client = aiohttp.ClientSession(timeout=timeout, connector=connector)
    return aiohttp_client


async def close_aiohttp_session() -> None:
    global aiohttp_client
    if aiohttp_client and not aiohttp_client.closed:
        await aiohttp_client.close()
