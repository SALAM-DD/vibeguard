from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

try:
    from fastmcp import FastMCP
except ImportError:  # pragma: no cover - depends on local environment
    print(
        "fastmcp is not installed. Run:\n"
        "  pip install -r backend/requirements.txt\n"
        "from the repository root, then retry.",
        file=sys.stderr,
    )
    raise SystemExit(2)

from models import ProjectFileInput
from pipeline import (
    finalize_code_scan,
    finalize_dependency_scan,
    finalize_project_scan,
    finalize_url_scan,
)
from scanner import engine_status, evaluate, run_deterministic, scan_dependency_files, scan_project
from scanner.project import LANGUAGE_BY_EXTENSION, SKIP_PARTS
from scanners.url_scanner import UrlScanError, scan_url

MAX_FILE_BYTES = 200_000

mcp = FastMCP(
    "vibeguard",
    instructions=(
        "Security scanner for AI-generated apps. Use scan_code_snippet for pasted code, "
        "scan_local_directory to audit a whole project (skips node_modules, .git, .venv), and "
        "audit_live_url for deployed sites. Every result includes an A-F grade, structured "
        "vulnerabilities with CWE/OWASP mapping, and a copy-pasteable remediation prompt."
    ),
)


def _collect_directory_files(root: Path, max_files: int) -> list[ProjectFileInput]:
    files: list[ProjectFileInput] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_PARTS)
        for name in sorted(filenames):
            lower = name.lower()
            extension = os.path.splitext(lower)[1]
            is_manifest = lower == "package.json" or (
                lower.startswith("requirements") and lower.endswith(".txt")
            )
            if extension not in LANGUAGE_BY_EXTENSION and not is_manifest:
                continue
            full_path = Path(dirpath) / name
            try:
                if full_path.stat().st_size > MAX_FILE_BYTES:
                    continue
                content = full_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not content.strip():
                continue
            files.append(
                ProjectFileInput(
                    path=full_path.relative_to(root).as_posix(),
                    content=content,
                    language="auto",
                )
            )
            if len(files) >= max_files:
                return files
    return files


def _error(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message}


@mcp.tool
async def scan_code_snippet(
    code: str,
    language: str = "auto",
    context: str = "",
    developer_type: str = "agent",
) -> dict[str, Any]:
    """Audit a code snippet with regex rules, Semgrep, and Bandit, then return a fix prompt."""
    if not code.strip():
        return _error("code must not be empty.")
    findings, meta = run_deterministic(code, language)
    review, extra, llm_meta = await evaluate(
        findings=findings,
        scan_type="code",
        code=code,
        language=meta["language"],
        project_summary=context.strip() or None,
    )
    response = finalize_code_scan(
        code=code,
        language=meta["language"],
        developer_type=developer_type,  # type: ignore[arg-type]
        findings=[*findings, *extra],
        meta=meta,
        review=review,
        llm_meta=llm_meta,
    )
    return {"ok": True, **response.model_dump(mode="json")}


@mcp.tool
async def scan_local_directory(
    directory_path: str,
    developer_type: str = "agent",
    max_files: int = 50,
) -> dict[str, Any]:
    """Audit every supported source file under a directory plus its dependency manifests."""
    root = Path(directory_path).expanduser()
    if not root.is_dir():
        return _error(f"'{directory_path}' is not a directory.")
    root = root.resolve()
    files = _collect_directory_files(root, max(1, min(max_files, 200)))
    if not files:
        return _error("No supported source files were found in that directory.")

    outcome = await scan_project(files, root.name, audit_deps=True)
    review, extra, llm_meta = await evaluate(
        findings=outcome.findings,
        scan_type="project",
        code=outcome.combined_code,
        language=outcome.primary_language,
        project_summary=f"Directory: {root} ({outcome.meta.get('files_scanned', 0)} files).",
    )
    response = finalize_project_scan(
        project_name=root.name,
        developer_type=developer_type,  # type: ignore[arg-type]
        findings=[*outcome.findings, *extra],
        files=outcome.files,
        dependencies=outcome.dependencies,
        meta=outcome.meta,
        review=review,
        llm_meta=llm_meta,
    )
    return {"ok": True, **response.model_dump(mode="json")}


@mcp.tool
async def audit_live_url(url: str, developer_type: str = "agent") -> dict[str, Any]:
    """Check a deployed URL for missing security headers and an exposed .env file."""
    try:
        findings, final_url, meta = await scan_url(url)
    except UrlScanError as exc:
        return _error(exc.message if not exc.hint else f"{exc.message} {exc.hint}")

    context_code = (
        f"URL: {final_url}\nStatus: {meta.get('status_code')}\n"
        f"Missing headers: {', '.join(meta.get('missing_headers') or []) or 'none'}"
    )
    review, extra, llm_meta = await evaluate(
        findings=findings,
        scan_type="url",
        code=context_code,
        language="text",
    )
    response = finalize_url_scan(
        target=final_url,
        developer_type=developer_type,  # type: ignore[arg-type]
        findings=[*findings, *extra],
        meta=meta,
        review=review,
        llm_meta=llm_meta,
    )
    return {"ok": True, **response.model_dump(mode="json")}


@mcp.tool
async def audit_dependencies(
    files: list[dict[str, str]],
    developer_type: str = "agent",
) -> dict[str, Any]:
    """Audit package.json / requirements.txt content against OSV and the npm / PyPI registries."""
    try:
        parsed = [
            ProjectFileInput(path=item["path"], content=item["content"])
            for item in files
            if isinstance(item, dict) and "path" in item and "content" in item
        ]
    except (KeyError, ValueError) as exc:
        return _error(f"Invalid files payload: {exc}")
    if not parsed:
        return _error("Provide at least one {path, content} manifest entry.")
    findings, report = await scan_dependency_files(parsed)
    review, extra, llm_meta = await evaluate(
        findings=findings,
        scan_type="dependencies",
        code="\n\n".join(f"// {item.path}\n{item.content[:2000]}" for item in parsed),
        language="json",
    )
    response = finalize_dependency_scan(
        developer_type=developer_type,  # type: ignore[arg-type]
        findings=[*findings, *extra],
        report=report,
        review=review,
        llm_meta=llm_meta,
    )
    return {"ok": True, **response.model_dump(mode="json")}


def main() -> None:
    parser = argparse.ArgumentParser(description="VibeGuard MCP server")
    parser.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--check", action="store_true", help="Print engine status and exit.")
    args = parser.parse_args()

    if args.check:
        status = engine_status()
        print({"server": "vibeguard", "transport": args.transport, "engines": status})
        return

    if args.transport == "http":
        mcp.run(transport="http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
