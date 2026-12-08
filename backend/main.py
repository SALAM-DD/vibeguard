from __future__ import annotations

import hashlib
import hmac
import json
import os
import time

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware

import keystore
from mcp_manifest import build_manifest
from models import (
    CodeScanRequest,
    DependencyScanRequest,
    ProjectScanRequest,
    ScanResponse,
    UrlScanRequest,
)
from pipeline import (
    finalize_code_scan,
    finalize_dependency_scan,
    finalize_project_scan,
    finalize_url_scan,
)
from plans import (
    USAGE,
    Access,
    feature_error,
    invalid_key_error,
    pricing_catalog,
    quota_error,
    resolve_access,
    tier_limits,
)
from scanner import engine_status, evaluate, run_deterministic, scan_dependency_files, scan_project
from scanners.url_scanner import UrlScanError, scan_url

VERSION = "0.2.0"

app = FastAPI(
    title="VibeGuard API",
    description=(
        "Universal code and app vulnerability scanner for vibe coders, traditional "
        "developers, and autonomous AI agents."
    ),
    version=VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
)

origins = [
    origin.strip()
    for origin in os.getenv(
        "FRONTEND_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

HEURISTIC_LLM_META = {
    "simulated": True,
    "provider": None,
    "model": None,
    "reason": "LLM review is a Pro feature.",
    "hint": "Upgrade at /pricing to enable the architectural LLM review.",
    "additional_findings": 0,
}


def _api_key(request: Request) -> str | None:
    key = request.headers.get("x-api-key")
    if not key:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            key = auth[7:]
    key = (key or "").strip()
    return key or None


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _guard(
    request: Request, response: Response, feature: str
) -> tuple[Access, dict, int]:
    access = resolve_access(_api_key(request), _client_ip(request))
    if access.plan == "invalid":
        raise HTTPException(status_code=401, detail=invalid_key_error())
    limits = tier_limits(access.plan)
    if not limits["features"].get(feature):
        raise HTTPException(status_code=402, detail=feature_error(feature))
    allowed, remaining = USAGE.consume(access.identity, int(limits["scans_per_day"]))
    if not allowed:
        raise HTTPException(
            status_code=429, detail=quota_error(access, int(limits["scans_per_day"]))
        )
    response.headers["X-VibeGuard-Plan"] = access.plan
    response.headers["X-RateLimit-Remaining"] = (
        "unlimited" if remaining < 0 else str(remaining)
    )
    return access, limits, remaining


def _tag_result(
    result: ScanResponse, access: Access, limits: dict, remaining: int
) -> ScanResponse:
    result.meta["plan"] = access.public()
    result.meta["usage"] = {
        "via": access.via,
        "limit_today": limits["scans_per_day"],
        "remaining_today": remaining,
        "reset": "00:00 UTC",
    }
    return result


def _llm_review_enabled(limits: dict) -> bool:
    return bool(limits["features"].get("llm_review"))


@app.get("/")
async def root() -> dict:
    return {
        "service": "VibeGuard API",
        "version": VERSION,
        "docs": "/docs",
        "endpoints": {
            "scan_code": "POST /api/v1/scan/code",
            "scan_url": "POST /api/v1/scan/url",
            "scan_project": "POST /api/v1/scan/project",
            "scan_dependencies": "POST /api/v1/scan/dependencies",
            "mcp_manifest": "GET /api/v1/mcp/manifest",
            "health": "GET /api/v1/health",
            "pricing": "GET /api/v1/pricing",
            "license": "GET /api/v1/license",
        },
    }


@app.get("/api/v1/health")
async def health() -> dict:
    engines = engine_status()
    return {
        "status": "ok",
        "service": "vibeguard",
        "version": VERSION,
        "engine": "hybrid-v0.2",
        "engines": engines,
    }


@app.post("/api/v1/scan/code", response_model=ScanResponse)
async def scan_code_endpoint(
    payload: CodeScanRequest, request: Request, response: Response
) -> ScanResponse:
    access, limits, remaining = _guard(request, response, "code_scan")
    findings, meta = run_deterministic(payload.code, payload.language)
    if _llm_review_enabled(limits):
        review, extra, llm_meta = await evaluate(
            findings=findings,
            scan_type="code",
            code=payload.code,
            language=meta["language"],
        )
    else:
        review, extra, llm_meta = None, [], HEURISTIC_LLM_META
    result = finalize_code_scan(
        code=payload.code,
        language=meta["language"],
        developer_type=payload.developer_type,
        findings=[*findings, *extra],
        meta=meta,
        review=review,
        llm_meta=llm_meta,
    )
    return _tag_result(result, access, limits, remaining)


@app.post("/api/v1/scan/url", response_model=ScanResponse)
async def scan_url_endpoint(
    payload: UrlScanRequest, request: Request, response: Response
) -> ScanResponse:
    access, limits, remaining = _guard(request, response, "url_scan")
    try:
        findings, final_url, meta = await scan_url(payload.url)
    except UrlScanError as exc:
        detail = exc.message if not exc.hint else f"{exc.message} {exc.hint}"
        raise HTTPException(status_code=exc.status_code, detail=detail) from exc

    missing = ", ".join(meta.get("missing_headers") or []) or "none"
    present = [
        name
        for name, flag in (
            ("Content-Security-Policy", meta.get("has_csp")),
            ("Strict-Transport-Security", meta.get("has_hsts")),
            ("X-Frame-Options", meta.get("has_x_frame_options")),
        )
        if flag
    ]
    context_code = (
        f"URL: {final_url}\nStatus: {meta.get('status_code')}\nMissing headers: {missing}\n"
        f"Present headers: {', '.join(present) or 'none'}"
    )
    if _llm_review_enabled(limits):
        review, extra, llm_meta = await evaluate(
            findings=findings,
            scan_type="url",
            code=context_code,
            language="text",
        )
    else:
        review, extra, llm_meta = None, [], HEURISTIC_LLM_META
    result = finalize_url_scan(
        target=final_url,
        developer_type=payload.developer_type,
        findings=[*findings, *extra],
        meta=meta,
        review=review,
        llm_meta=llm_meta,
    )
    return _tag_result(result, access, limits, remaining)


@app.post("/api/v1/scan/project", response_model=ScanResponse)
async def scan_project_endpoint(
    payload: ProjectScanRequest, request: Request, response: Response
) -> ScanResponse:
    access, limits, remaining = _guard(request, response, "project_scan")
    outcome = await scan_project(payload.files, payload.project_name)
    dependency_summary = outcome.meta.get("dependency_summary") or {}
    project_summary = (
        f"{outcome.meta.get('files_scanned', 0)} files scanned, "
        f"languages: {', '.join(outcome.meta.get('languages') or []) or 'unknown'}. "
        f"Dependencies: {dependency_summary.get('packages_checked', 0)} checked, "
        f"{dependency_summary.get('vulnerable', 0)} vulnerable, "
        f"{dependency_summary.get('hallucinated', 0)} missing."
    )
    if _llm_review_enabled(limits):
        review, extra, llm_meta = await evaluate(
            findings=outcome.findings,
            scan_type="project",
            code=outcome.combined_code,
            language=outcome.primary_language,
            project_summary=project_summary,
        )
    else:
        review, extra, llm_meta = None, [], HEURISTIC_LLM_META
    result = finalize_project_scan(
        project_name=payload.project_name,
        developer_type=payload.developer_type,
        findings=[*outcome.findings, *extra],
        files=outcome.files,
        dependencies=outcome.dependencies,
        meta=outcome.meta,
        review=review,
        llm_meta=llm_meta,
    )
    return _tag_result(result, access, limits, remaining)


@app.post("/api/v1/scan/dependencies", response_model=ScanResponse)
async def scan_dependencies_endpoint(
    payload: DependencyScanRequest, request: Request, response: Response
) -> ScanResponse:
    access, limits, remaining = _guard(request, response, "dependency_scan")
    findings, report = await scan_dependency_files(payload.files)
    manifests = "\n\n".join(
        f"// {item.path}\n{item.content[:3000]}" for item in payload.files
    )
    project_summary = (
        f"{report.get('packages_checked', 0)} packages checked across "
        f"{len(report.get('manifests') or [])} manifests; "
        f"{len(report.get('vulnerable') or [])} vulnerable, "
        f"{len(report.get('hallucinated') or [])} missing, "
        f"{len(report.get('possible_typosquats') or [])} suspicious."
    )
    if _llm_review_enabled(limits):
        review, extra, llm_meta = await evaluate(
            findings=findings,
            scan_type="dependencies",
            code=manifests,
            language="json",
            project_summary=project_summary,
        )
    else:
        review, extra, llm_meta = None, [], HEURISTIC_LLM_META
    result = finalize_dependency_scan(
        developer_type=payload.developer_type,
        findings=[*findings, *extra],
        report=report,
        review=review,
        llm_meta=llm_meta,
    )
    return _tag_result(result, access, limits, remaining)


@app.get("/api/v1/pricing")
async def pricing() -> dict:
    return pricing_catalog()


def _verify_stripe_signature(payload: bytes, header: str, secret: str) -> bool:
    if not header:
        return False
    parts = {}
    for item in header.split(","):
        name, _, value = item.partition("=")
        parts.setdefault(name.strip(), []).append(value.strip())
    timestamp = (parts.get("t") or [""])[0]
    signatures = parts.get("v1") or []
    if not timestamp or not signatures:
        return False
    try:
        if abs(time.time() - int(timestamp)) > 600:
            return False
    except ValueError:
        return False
    signed = f"{timestamp}.{payload.decode('utf-8')}".encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


@app.post("/api/v1/billing/webhook")
async def billing_webhook(request: Request) -> dict:
    secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "billing_not_configured",
                "message": "Set STRIPE_WEBHOOK_SECRET to enable automatic license issuance.",
                "upgrade_url": "/pricing",
            },
        )
    payload = await request.body()
    if not _verify_stripe_signature(payload, request.headers.get("stripe-signature", ""), secret):
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_signature", "message": "Stripe signature verification failed."},
        )
    try:
        event = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_payload", "message": "Webhook body is not JSON."},
        ) from exc

    event_type = str(event.get("type") or "")
    if event_type != "checkout.session.completed":
        return {"received": True, "ignored": event_type or "unknown"}

    session = (event.get("data") or {}).get("object") or {}
    details = session.get("customer_details") or {}
    email = details.get("email") or session.get("customer_email")
    tier = str((session.get("metadata") or {}).get("tier") or "pro").lower()
    key = keystore.issue_key(tier, email)
    print(
        f"[billing] issued {tier} license for {email or 'unknown buyer'}: {key}",
        flush=True,
    )
    return {"received": True, "issued": True, "tier": tier}


@app.get("/api/v1/license")
async def license_info(request: Request) -> dict:
    key = _api_key(request)
    access = resolve_access(key, _client_ip(request))
    if access.plan == "invalid":
        raise HTTPException(status_code=401, detail=invalid_key_error())
    limits = tier_limits(access.plan)
    return {
        "valid": key is not None,
        "plan": access.public(),
        "limits": limits,
        "usage": USAGE.snapshot(access.identity, int(limits["scans_per_day"])),
    }


@app.get("/api/v1/mcp/manifest")
async def mcp_manifest() -> dict:
    return build_manifest()
