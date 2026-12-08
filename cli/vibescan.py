#!/usr/bin/env python3
"""VibeGuard CLI: scan a directory, a file, or staged changes.

Examples:
    python cli/vibescan.py .
    python cli/vibescan.py ./src --format json
    python cli/vibescan.py . --deps --fail-on high
    python cli/vibescan.py --install-hook
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

CLI_DIR = Path(__file__).resolve().parent
BACKEND_DIR = CLI_DIR.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

try:
    from analysis import score_and_grade, summarize
    from fix_prompts import build_project_fix_prompt
    from models import ProjectFileInput
    from scanner.project import LANGUAGE_BY_EXTENSION, SKIP_PARTS, scan_project
except ImportError as exc:  # pragma: no cover - environment dependent
    print(
        f"VibeGuard could not import its engine ({exc}).\n"
        "Install the backend dependencies first:\n"
        "  python -m pip install -r backend/requirements.txt",
        file=sys.stderr,
    )
    raise SystemExit(2)

VERSION = "0.2.0"
MAX_FILE_BYTES = 200_000
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}
FAIL_ON_RANK = {"critical": 0, "high": 1, "medium": 2}


def _is_manifest(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name == "package.json" or (name.startswith("requirements") and name.endswith(".txt"))


def _git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def _read_directory(root: Path, include_manifests: bool, max_files: int) -> list[ProjectFileInput]:
    files: list[ProjectFileInput] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in SKIP_PARTS and not name.startswith(".")
        )
        for name in sorted(filenames):
            lower = name.lower()
            extension = os.path.splitext(lower)[1]
            manifest = _is_manifest(name)
            if not manifest and extension not in LANGUAGE_BY_EXTENSION:
                continue
            if manifest and not include_manifests:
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


def _read_staged(include_manifests: bool, max_files: int) -> list[ProjectFileInput]:
    output = _git("diff", "--cached", "--name-only", "--diff-filter=ACM")
    files: list[ProjectFileInput] = []
    for raw_path in output.splitlines():
        path = raw_path.strip()
        if not path:
            continue
        lower = path.lower()
        extension = os.path.splitext(lower)[1]
        manifest = _is_manifest(path)
        if not manifest and extension not in LANGUAGE_BY_EXTENSION:
            continue
        if manifest and not include_manifests:
            continue
        try:
            content = _git("show", f":{path}")
        except RuntimeError:
            continue
        if not content.strip():
            continue
        files.append(ProjectFileInput(path=path, content=content, language="auto"))
        if len(files) >= max_files:
            break
    return files


def _read_single_file(path: Path) -> list[ProjectFileInput]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise SystemExit(f"{path} is larger than {MAX_FILE_BYTES} bytes; split it before scanning.")
    if path.suffix.lower() not in LANGUAGE_BY_EXTENSION and not _is_manifest(path.name):
        raise SystemExit(f"Unsupported file type: {path.suffix or path.name}")
    return [
        ProjectFileInput(
            path=path.name,
            content=path.read_text(encoding="utf-8", errors="replace"),
            language="auto",
        )
    ]


def _render_text(target: str, outcome, fail_on: str) -> int:
    findings = outcome.findings
    score, grade = score_and_grade(findings)
    summary = summarize(findings, score)
    print(f"VibeGuard {VERSION} | {target} | {outcome.meta.get('files_scanned', 0)} files")
    print(f"Grade {grade} (score {score}) | {summary.headline}")

    engine_bits = ", ".join(outcome.meta.get("engines") or []) or "regex"
    available = outcome.meta.get("sast", {}).get("available", {})
    missing = [name for name, ok in available.items() if not ok]
    print(f"Engines: {engine_bits}" + (f" | unavailable: {', '.join(missing)}" if missing else ""))

    if findings:
        print("")
        for finding in findings:
            location = finding.file or "project"
            if finding.line:
                location = f"{location}:{finding.line}"
            source = f" [{finding.source}]" if finding.source else ""
            print(f"[{finding.severity.upper()}] {location} - {finding.title}{source}")
            print(f"  {finding.category} | {finding.cwe} | OWASP {finding.owasp}")
            print(f"  Fix: {finding.remediation}")

    dependency_summary = outcome.meta.get("dependency_summary")
    if dependency_summary:
        print(
            "\nDependencies: "
            f"{dependency_summary.get('packages_checked', 0)} checked, "
            f"{dependency_summary.get('vulnerable', 0)} vulnerable, "
            f"{dependency_summary.get('hallucinated', 0)} missing, "
            f"{dependency_summary.get('possible_typosquats', 0)} suspicious."
        )

    if fail_on == "none":
        return 0
    threshold = FAIL_ON_RANK[fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f.severity] <= threshold]
    return 1 if blocking else 0


def _render_json(target: str, outcome, prompt: str, fail_on: str) -> int:
    findings = outcome.findings
    score, grade = score_and_grade(findings)
    summary = summarize(findings, score)
    payload = {
        "version": VERSION,
        "target": target,
        "files_scanned": outcome.meta.get("files_scanned", 0),
        "security_grade": grade,
        "score": score,
        "summary": summary.model_dump(),
        "vulnerabilities": [finding.model_dump() for finding in findings],
        "files": [file.model_dump() for file in outcome.files],
        "dependencies": outcome.dependencies,
        "engines": outcome.meta.get("engines", []),
        "sast": outcome.meta.get("sast", {}),
        "ai_fix_prompt": prompt,
    }
    print(json.dumps(payload, indent=2))
    if fail_on == "none":
        return 0
    threshold = FAIL_ON_RANK[fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f.severity] <= threshold]
    return 1 if blocking else 0


def _install_hook(force: bool) -> int:
    try:
        git_path = _git("rev-parse", "--git-path", "hooks/pre-commit").strip()
    except RuntimeError as exc:
        print(f"Not inside a git repository: {exc}", file=sys.stderr)
        return 2
    hook_path = Path(git_path)
    if not hook_path.is_absolute():
        hook_path = Path.cwd() / hook_path

    existing = hook_path.read_text(encoding="utf-8", errors="replace") if hook_path.exists() else ""
    if existing and "vibeguard" not in existing.lower() and not force:
        print(
            f"{hook_path} already exists and was not installed by VibeGuard.\n"
            "Re-run with --force to replace it (back it up first).",
            file=sys.stderr,
        )
        return 2

    python_exe = Path(sys.executable).resolve().as_posix()
    cli_path = Path(__file__).resolve().as_posix()
    script = (
        "#!/bin/sh\n"
        "# Installed by VibeGuard. Blocks commits that introduce Critical findings.\n"
        f'exec "{python_exe}" "{cli_path}" --staged --fail-on critical\n'
    )
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    try:
        hook_path.chmod(0o755)
    except OSError:
        pass
    print(f"Installed pre-commit hook at {hook_path}")
    print(f"  python: {python_exe}")
    print(f"  cli:    {cli_path}")
    print("Commits with a Critical finding will now be blocked.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="vibescan",
        description="Scan a project, file, or staged git changes for security issues.",
    )
    parser.add_argument("target", nargs="?", default=".", help="Directory or file to scan.")
    parser.add_argument("--staged", action="store_true", help="Scan staged files (pre-commit mode).")
    parser.add_argument("--deps", action="store_true", help="Also audit dependency manifests.")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "none"],
        default="critical",
        help="Exit 1 when a finding at this severity or higher exists (default: critical).",
    )
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--prompt", action="store_true", help="Print the full remediation prompt.")
    parser.add_argument("--max-files", type=int, default=200)
    parser.add_argument("--install-hook", action="store_true", help="Install the git pre-commit hook.")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook.")
    args = parser.parse_args()

    if args.install_hook:
        return _install_hook(args.force)

    try:
        if args.staged:
            files = _read_staged(args.deps, max(1, args.max_files))
            target = "staged changes"
            project_name = "staged changes"
        else:
            path = Path(args.target).expanduser()
            if path.is_file():
                files = _read_single_file(path)
                target = str(path)
                project_name = path.name
            elif path.is_dir():
                files = _read_directory(path.resolve(), args.deps, max(1, args.max_files))
                target = str(path)
                project_name = path.resolve().name
            else:
                print(f"Path not found: {path}", file=sys.stderr)
                return 2
    except (RuntimeError, OSError) as exc:
        print(f"Could not read input: {exc}", file=sys.stderr)
        return 2

    if not files:
        if args.format == "json":
            print(json.dumps({"version": VERSION, "target": args.target, "files_scanned": 0, "note": "No supported files."}))
        else:
            print(f"VibeGuard {VERSION} | {target} | no supported files to scan.")
        return 0

    try:
        outcome = asyncio.run(scan_project(files, project_name, audit_deps=args.deps))
    except Exception as exc:  # noqa: BLE001 - surface a clean CLI error
        print(f"Scan failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    prompt = build_project_fix_prompt(
        project_name, outcome.files, outcome.findings, outcome.dependencies, "vibe"
    )

    if args.format == "json":
        return _render_json(target, outcome, prompt, args.fail_on)

    code = _render_text(target, outcome, args.fail_on)
    if args.prompt and outcome.findings:
        print("\n" + prompt)
    elif outcome.findings:
        print("\nRe-run with --prompt for the full remediation prompt.")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
