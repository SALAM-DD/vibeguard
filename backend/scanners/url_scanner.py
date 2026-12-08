from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from urllib.parse import urljoin, urlparse

import httpx

from models import Vulnerability

MAX_REDIRECTS = 5
USER_AGENT = "VibeGuard-Scanner/0.1 (local security audit)"
BLOCKED_HOSTNAMES = {"metadata.google.internal", "metadata", "instance-data"}
METADATA_IPS = {"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
]


class UrlScanError(Exception):
    def __init__(self, message: str, hint: str | None = None, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.status_code = status_code


def _allow_private_targets() -> bool:
    return os.getenv("SCANNER_ALLOW_PRIVATE_TARGETS", "").strip().lower() in {"1", "true", "yes"}


def _ip_block_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if str(ip) in METADATA_IPS or ip.is_link_local:
        return "metadata"
    if ip.is_loopback:
        return None
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return "infrastructure"
    if ip.is_private and not _allow_private_targets():
        return "private"
    return None


async def _assert_safe_target(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise UrlScanError("Only http:// and https:// URLs can be scanned.")
    if not parsed.hostname:
        raise UrlScanError("That URL does not contain a valid hostname.")
    if parsed.username or parsed.password:
        raise UrlScanError("URLs with embedded credentials are not supported.")

    hostname = parsed.hostname.strip("[]").lower()
    if hostname in BLOCKED_HOSTNAMES:
        raise UrlScanError("That host is blocked by the scanner's network safety rules.")

    addresses: list[str] = []
    try:
        ip = ipaddress.ip_address(hostname)
        addresses.append(str(ip))
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(hostname, None)
        except socket.gaierror as exc:
            raise UrlScanError(
                f"Could not resolve the hostname {hostname!r}.",
                hint="Check for typos and make sure the site is publicly reachable.",
            ) from exc
        addresses = [info[4][0] for info in infos]

    reasons: set[str] = set()
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        reason = _ip_block_reason(ip)
        if reason:
            reasons.add(reason)

    if "metadata" in reasons:
        raise UrlScanError(
            "That host resolves to a cloud metadata or link-local address, which is always blocked.",
            status_code=403,
        )
    if "infrastructure" in reasons:
        raise UrlScanError(
            "That host resolves to an address the scanner will not fetch.",
            status_code=403,
        )
    if "private" in reasons:
        raise UrlScanError(
            "That URL points to a private network address, so the scan was blocked.",
            hint=(
                "Loopback is allowed for local testing. To scan other private networks, set "
                "SCANNER_ALLOW_PRIVATE_TARGETS=1 on the backend."
            ),
            status_code=403,
        )


def _vuln(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    cwe: str,
    owasp: str,
    evidence: str,
    explanation: str,
    remediation: str,
) -> Vulnerability:
    return Vulnerability(
        rule_id=rule_id,
        title=title,
        severity=severity,  # type: ignore[arg-type]
        category=category,
        cwe=cwe,
        owasp=owasp,
        line=None,
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
    )


def _normalize_url(url: str) -> str:
    cleaned = url.strip()
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    return cleaned


async def _fetch(client: httpx.AsyncClient, url: str) -> tuple[httpx.Response, str]:
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        await _assert_safe_target(current)
        try:
            response = await client.get(
                current,
                headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
                follow_redirects=False,
            )
        except httpx.ConnectTimeout as exc:
            raise UrlScanError(
                f"Connecting to {current} timed out.",
                hint="The site may be blocking automated requests or temporarily offline.",
                status_code=504,
            ) from exc
        except httpx.HTTPError as exc:
            raise UrlScanError(
                f"Could not reach {current}.",
                hint=f"{type(exc).__name__}: {exc}".strip(),
                status_code=502,
            ) from exc

        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if not location:
                break
            current = urljoin(current, location)
            continue
        return response, current

    raise UrlScanError("The URL redirected too many times.", status_code=502)


async def _check_env_file(
    client: httpx.AsyncClient, final_url: str
) -> tuple[Vulnerability | None, dict]:
    parsed = urlparse(final_url)
    env_url = f"{parsed.scheme}://{parsed.netloc}/.env"
    meta: dict = {"url": env_url, "status_code": None, "accessible": False}

    try:
        await _assert_safe_target(env_url)
        response = await client.get(
            env_url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain,application/octet-stream,*/*"},
            follow_redirects=False,
        )
    except (httpx.HTTPError, UrlScanError):
        return None, meta

    meta["status_code"] = response.status_code
    if response.status_code != 200:
        return None, meta

    content_type = response.headers.get("content-type", "").lower()
    text = response.text[:100_000]
    head = text.lstrip()[:200].lower()
    looks_html = "text/html" in content_type or head.startswith("<!doctype html") or head.startswith("<html")
    looks_like_env = bool(re.search(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", text))

    if not looks_like_env or looks_html:
        return None, meta

    meta["accessible"] = True
    finding = _vuln(
        "URL-ENV-EXPOSED",
        "Publicly accessible .env file",
        "critical",
        "Exposed secret",
        "CWE-538",
        "A05:2021",
        env_url,
        (
            "Your .env file can be downloaded by anyone on the internet. It usually contains "
            "database passwords, API keys, and signing secrets, so this is an immediate "
            "account-takeover risk."
        ),
        (
            "Remove or block dotfiles at the hosting layer, add .env to .gitignore, and rotate "
            "every secret that file contained. On Nginx, deny locations matching /\\..* On "
            "Vercel and Next.js, make sure you are not publishing the file as a static asset."
        ),
    )
    return finding, meta


def _header_findings(
    headers: httpx.Headers, final_url: str
) -> tuple[list[Vulnerability], dict]:
    findings: list[Vulnerability] = []
    is_https = final_url.lower().startswith("https://")
    csp = headers.get("content-security-policy")
    hsts = headers.get("strict-transport-security")
    xfo = headers.get("x-frame-options")
    missing: list[str] = []

    if not is_https:
        findings.append(
            _vuln(
                "URL-NO-HTTPS",
                "Site is served over plain HTTP",
                "high",
                "Transport security",
                "CWE-319",
                "A02:2021",
                final_url,
                (
                    "The page is not encrypted. Passwords, session cookies, and anything users "
                    "type can be read or changed by someone on the same network."
                ),
                (
                    "Redirect all HTTP traffic to HTTPS and enable automatic HTTPS on your host. "
                    "On Vercel this is the default; on Nginx use a 301 redirect and a valid "
                    "certificate."
                ),
            )
        )

    if not csp:
        missing.append("content-security-policy")
        findings.append(
            _vuln(
                "URL-CSP",
                "Missing Content-Security-Policy header",
                "high",
                "Browser hardening",
                "CWE-693",
                "A05:2021",
                "Content-Security-Policy: (not set)",
                (
                    "Without a Content-Security-Policy, the browser will execute almost any "
                    "script that ends up on the page. That turns a small HTML injection into a "
                    "full account compromise."
                ),
                (
                    "Add a Content-Security-Policy that defaults to 'self' and only allows the "
                    "external scripts, styles, and images you actually use."
                ),
            )
        )
    elif "unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower():
        findings.append(
            _vuln(
                "URL-CSP-WEAK",
                "Content-Security-Policy allows unsafe scripts",
                "medium",
                "Browser hardening",
                "CWE-693",
                "A05:2021",
                "Content-Security-Policy: " + csp[:180],
                (
                    "The policy exists, but 'unsafe-inline' or 'unsafe-eval' lets injected scripts "
                    "run anyway, so most of the XSS protection is lost."
                ),
                (
                    "Remove 'unsafe-inline' and 'unsafe-eval'. Use nonces or hashes for the few "
                    "inline scripts you need, and move inline event handlers into normal files."
                ),
            )
        )

    if is_https and not hsts:
        missing.append("strict-transport-security")
        findings.append(
            _vuln(
                "URL-HSTS",
                "Missing Strict-Transport-Security header",
                "medium",
                "Transport security",
                "CWE-319",
                "A02:2021",
                "Strict-Transport-Security: (not set)",
                (
                    "Without HSTS, a browser can be tricked into loading the HTTP version of your "
                    "site first, which makes downgrade and cookie-theft attacks possible."
                ),
                (
                    "Send Strict-Transport-Security: max-age=63072000; includeSubDomains; preload "
                    "on every HTTPS response."
                ),
            )
        )

    if not xfo and not (csp and "frame-ancestors" in csp.lower()):
        missing.append("x-frame-options")
        findings.append(
            _vuln(
                "URL-XFO",
                "Missing X-Frame-Options / frame-ancestors protection",
                "medium",
                "Clickjacking",
                "CWE-1021",
                "A05:2021",
                "X-Frame-Options: (not set)",
                (
                    "Other sites may be able to load your app in a hidden iframe and trick a "
                    "signed-in user into clicking buttons they did not mean to click."
                ),
                (
                    "Add X-Frame-Options: DENY (or SAMEORIGIN if you embed your own app) and the "
                    "CSP directive frame-ancestors 'none'."
                ),
            )
        )

    meta = {
        "https": is_https,
        "headers_checked": SECURITY_HEADERS,
        "missing_headers": missing,
        "has_csp": bool(csp),
        "has_hsts": bool(hsts),
        "has_x_frame_options": bool(xfo),
    }
    return findings, meta


async def scan_url(url: str) -> tuple[list[Vulnerability], str, dict]:
    normalized = _normalize_url(url)
    await _assert_safe_target(normalized)

    timeout = httpx.Timeout(15.0, connect=6.0, read=12.0)
    async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
        response, final_url = await _fetch(client, normalized)
        findings, header_meta = _header_findings(response.headers, final_url)
        env_finding, env_meta = await _check_env_file(client, final_url)
        if env_finding:
            findings.append(env_finding)

    severity_rank = {"critical": 0, "high": 1, "medium": 2}
    findings.sort(key=lambda item: severity_rank[item.severity])

    meta = {
        "requested_url": normalized,
        "status_code": response.status_code,
        **header_meta,
        "env_check": env_meta,
        "checks": ["https", "security-headers", "dotenv-exposure"],
    }
    return findings, final_url, meta
