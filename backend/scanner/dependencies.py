from __future__ import annotations

import asyncio
import difflib
import json
import os
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from models import Severity, Vulnerability

OSV_URL = "https://api.osv.dev/v1/query"
MAX_PACKAGES = 80
MAX_FINDINGS = 20
TIMEOUT = httpx.Timeout(12.0, connect=6.0, read=10.0)
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}

POPULAR_PACKAGES = {
    "npm": {
        "react",
        "react-dom",
        "next",
        "express",
        "axios",
        "lodash",
        "stripe",
        "openai",
        "zod",
        "typescript",
        "tailwindcss",
        "eslint",
        "prisma",
        "bcrypt",
        "jsonwebtoken",
        "dotenv",
        "mongoose",
        "socket.io",
        "webpack",
        "vite",
        "vue",
        "svelte",
        "@supabase/supabase-js",
        "@anthropic-ai/sdk",
    },
    "PyPI": {
        "requests",
        "flask",
        "django",
        "fastapi",
        "numpy",
        "pandas",
        "boto3",
        "sqlalchemy",
        "pydantic",
        "uvicorn",
        "httpx",
        "openai",
        "anthropic",
        "supabase",
        "sentry-sdk",
        "celery",
        "redis",
        "psycopg2-binary",
        "cryptography",
        "aiohttp",
    },
}


@dataclass(frozen=True)
class Dependency:
    name: str
    raw_spec: str | None
    version: str | None
    ecosystem: str
    manifest: str


def _offline() -> bool:
    return os.getenv("VIBEGUARD_OFFLINE", "").strip().lower() in {"1", "true", "yes"}


def _clean_name(name: str) -> str:
    return name.strip().strip("\"'")


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _minimum_version(spec: str | None) -> str | None:
    if not spec:
        return None
    text = spec.strip()
    if text in {"*", "latest", "x"}:
        return None
    text = text.lstrip("^~>=<v =").strip()
    for token in re.split(r"[,| ]+", text):
        match = re.match(r"(\d+(?:\.\d+){0,3})", token)
        if match:
            return match.group(1)
    return None


def parse_package_json(text: str, manifest: str) -> list[Dependency]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    dependencies: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = payload.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            if not isinstance(name, str) or not name.strip():
                continue
            raw_spec = str(spec).strip() if spec is not None else None
            dependencies.append(
                Dependency(
                    name=_clean_name(name),
                    raw_spec=raw_spec,
                    version=_minimum_version(raw_spec),
                    ecosystem="npm",
                    manifest=manifest,
                )
            )
    return dependencies


REQUIREMENT_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([<>=!~^]=?\s*[^;#\s]+(?:\s*,\s*[<>=!~^]=?\s*[^;#\s]+)*)?"
)


def parse_requirements(text: str, manifest: str) -> list[Dependency]:
    dependencies: list[Dependency] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        stripped = stripped.split(";", 1)[0].strip()
        match = REQUIREMENT_RE.match(stripped)
        if not match:
            continue
        name = match.group(1)
        spec = (match.group(2) or "").strip() or None
        dependencies.append(
            Dependency(
                name=_pypi_name(name),
                raw_spec=spec,
                version=_minimum_version(spec),
                ecosystem="PyPI",
                manifest=manifest,
            )
        )
    return dependencies


def parse_manifest_files(files: dict[str, str]) -> list[Dependency]:
    dependencies: list[Dependency] = []
    for path, content in files.items():
        lowered = path.lower()
        if lowered.endswith("package.json"):
            dependencies.extend(parse_package_json(content, path))
        elif lowered.endswith("requirements.txt") or re.search(r"requirements[-_.\w]*\.txt$", lowered):
            dependencies.extend(parse_requirements(content, path))
    unique: dict[tuple[str, str], Dependency] = {}
    for dependency in dependencies:
        unique.setdefault((dependency.ecosystem, dependency.name.lower()), dependency)
    return list(unique.values())[:MAX_PACKAGES]


def _severity_from_osv(payload: dict[str, Any]) -> Severity:
    database_specific = payload.get("database_specific") or {}
    raw = str(database_specific.get("severity") or "").upper()
    if raw in {"CRITICAL"}:
        return "critical"
    if raw in {"HIGH"}:
        return "high"
    if raw in {"MODERATE", "MEDIUM", "LOW"}:
        return "medium"
    for entry in payload.get("severity") or []:
        score = str(entry.get("score", ""))
        if score.startswith("CVSS:3"):
            vector = score.split("/")
            for part in vector:
                if part.startswith("S:"):
                    continue
            match = re.search(r"/(?:A|C|I):H", score)
            if match:
                return "high"
    return "medium"


def _fixed_versions(payload: dict[str, Any]) -> list[str]:
    fixed: list[str] = []
    for affected in payload.get("affected") or []:
        for range_entry in affected.get("ranges") or []:
            for event in range_entry.get("events") or []:
                value = event.get("fixed")
                if value and value not in fixed:
                    fixed.append(str(value))
    return fixed[:5]


def _advisory(payload: dict[str, Any]) -> dict[str, Any]:
    summary = str(payload.get("summary") or payload.get("details") or "").strip()
    return {
        "id": str(payload.get("id") or "OSV"),
        "summary": summary[:240] or "Known vulnerability",
        "severity": _severity_from_osv(payload),
        "fixed": _fixed_versions(payload),
        "aliases": (payload.get("aliases") or [])[:4],
    }


async def _osv_lookup(client: httpx.AsyncClient, dependency: Dependency) -> list[dict[str, Any]]:
    body: dict[str, Any] = {
        "package": {"name": dependency.name, "ecosystem": dependency.ecosystem}
    }
    if dependency.version:
        body["version"] = dependency.version
    response = await client.post(OSV_URL, json=body)
    if response.status_code != 200:
        return []
    return list((response.json() or {}).get("vulns") or [])[:5]


async def _registry_status(client: httpx.AsyncClient, dependency: Dependency) -> str | None:
    try:
        if dependency.ecosystem == "npm":
            response = await client.get(f"https://registry.npmjs.org/{quote(dependency.name, safe='@')}/latest")
        else:
            response = await client.get(f"https://pypi.org/simple/{quote(dependency.name)}/")
    except httpx.HTTPError:
        return None
    if response.status_code == 404:
        return "missing"
    if response.status_code < 400:
        return "exists"
    return None


def _suspected_typosquat(dependency: Dependency) -> str | None:
    ecosystem_popular = POPULAR_PACKAGES.get(dependency.ecosystem, set())
    lowered = dependency.name.lower()
    if lowered in ecosystem_popular:
        return None
    best: tuple[float, str] | None = None
    for popular in ecosystem_popular:
        if abs(len(popular) - len(lowered)) > 3:
            continue
        ratio = difflib.SequenceMatcher(None, lowered, popular).ratio()
        if ratio >= 0.84 and (best is None or ratio > best[0]):
            best = (ratio, popular)
    if best and best[1] != lowered:
        return best[1]
    return None


def _dependency_finding(
    rule_id: str,
    title: str,
    severity: Severity,
    category: str,
    evidence: str,
    explanation: str,
    remediation: str,
) -> Vulnerability:
    return Vulnerability(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        cwe="CWE-1104",
        owasp="A06:2021",
        line=None,
        evidence=evidence,
        explanation=explanation,
        remediation=remediation,
        source="osv+registry",
    )


async def audit_dependencies(files: dict[str, str]) -> tuple[list[Vulnerability], dict[str, Any]]:
    dependencies = parse_manifest_files(files)
    report: dict[str, Any] = {
        "manifests": sorted({dep.manifest for dep in dependencies}),
        "packages_checked": len(dependencies),
        "offline": _offline(),
        "vulnerable": [],
        "hallucinated": [],
        "possible_typosquats": [],
        "packages": [],
        "errors": [],
    }
    if not dependencies:
        return [], report

    if _offline():
        report["packages"] = [
            {
                "name": dep.name,
                "version": dep.version,
                "ecosystem": dep.ecosystem,
                "manifest": dep.manifest,
                "status": "unchecked",
            }
            for dep in dependencies
        ]
        return [], report

    findings: list[Vulnerability] = []
    semaphore = asyncio.Semaphore(6)

    async with httpx.AsyncClient(timeout=TIMEOUT, trust_env=False, follow_redirects=True) as client:

        async def inspect(dependency: Dependency) -> None:
            async with semaphore:
                try:
                    advisory_payloads, registry = await asyncio.gather(
                        _osv_lookup(client, dependency),
                        _registry_status(client, dependency),
                    )
                except httpx.HTTPError as exc:
                    report["errors"].append(f"{dependency.name}: {type(exc).__name__}")
                    report["packages"].append(
                        {
                            "name": dependency.name,
                            "version": dependency.version,
                            "ecosystem": dependency.ecosystem,
                            "manifest": dependency.manifest,
                            "status": "unknown",
                        }
                    )
                    return

            label = f"{dependency.name}@{dependency.raw_spec or dependency.version or 'unspecified'}"
            advisories = [_advisory(item) for item in advisory_payloads]
            severity: Severity | None = None
            if advisories:
                severity = min(
                    (item["severity"] for item in advisories), key=lambda value: SEVERITY_RANK[value]
                )
            status = "ok"
            if advisories:
                status = "vulnerable"
                ids = ", ".join(item["id"] for item in advisories[:3])
                fixed = sorted({version for item in advisories for version in item["fixed"]})
                fix_hint = f"Upgrade to {', '.join(fixed[:3])} or later." if fixed else "Upgrade to the latest patched release."
                findings.append(
                    _dependency_finding(
                        "DEP-ADVISORY",
                        f"Vulnerable dependency: {dependency.name}",
                        severity or "medium",
                        "Dependency risk",
                        label,
                        f"Known advisories: {ids}. {advisories[0]['summary']}",
                        fix_hint,
                    )
                )
                report["vulnerable"].append(
                    {
                        "name": dependency.name,
                        "version": dependency.raw_spec or dependency.version,
                        "ecosystem": dependency.ecosystem,
                        "advisories": advisories,
                        "manifest": dependency.manifest,
                    }
                )
            if registry == "missing":
                status = "missing"
                findings.append(
                    _dependency_finding(
                        "DEP-HALLUCINATED",
                        f"Package does not exist: {dependency.name}",
                        "high",
                        "Supply-chain risk",
                        f"{dependency.name} was not found on {dependency.ecosystem}",
                        (
                            "AI-generated install lines often invent package names. A missing package is "
                            "either a typo or a name an attacker can register later (slopsquatting)."
                        ),
                        (
                            "Remove the dependency or replace it with a real, maintained package. "
                            "Double-check the name against the official registry before committing."
                        ),
                    )
                )
                report["hallucinated"].append(
                    {
                        "name": dependency.name,
                        "version": dependency.raw_spec,
                        "ecosystem": dependency.ecosystem,
                        "manifest": dependency.manifest,
                    }
                )
            else:
                similar = _suspected_typosquat(dependency)
                if similar:
                    status = "typosquat"
                    findings.append(
                        _dependency_finding(
                            "DEP-TYPOSQUAT",
                            f"Possible typosquat: {dependency.name}",
                            "high",
                            "Supply-chain risk",
                            f"{dependency.name} looks like {similar}",
                            (
                                "The package name is one or two characters away from a popular package. "
                                "Typosquatted packages are used to run install-time scripts and steal tokens."
                            ),
                            (
                                f"Confirm you meant {similar}. Remove this package, audit its install "
                                "scripts, and rotate any credentials exposed during install."
                            ),
                        )
                    )
                    report["possible_typosquats"].append(
                        {
                            "name": dependency.name,
                            "similar_to": similar,
                            "ecosystem": dependency.ecosystem,
                            "manifest": dependency.manifest,
                        }
                    )

            report["packages"].append(
                {
                    "name": dependency.name,
                    "version": dependency.raw_spec or dependency.version,
                    "ecosystem": dependency.ecosystem,
                    "manifest": dependency.manifest,
                    "status": status,
                }
            )

        await asyncio.gather(*(inspect(dependency) for dependency in dependencies))

    report["packages"] = report["packages"][:200]
    findings.sort(key=lambda item: SEVERITY_RANK[item.severity])
    return findings[:MAX_FINDINGS], report
