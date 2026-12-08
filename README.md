<p align="center">
  <img src="frontend/app/icon.svg" width="72" height="72" alt="VibeGuard logo" />
</p>

<h1 align="center">VibeGuard</h1>

<p align="center"><em>Ship fast. Don't ship secrets.</em></p>

A universal code & app vulnerability scanner for vibe coders, traditional developers, and autonomous AI agents. Paste a snippet, audit a whole folder, or point it at a deployed URL. You get an A–F security grade, plain-English findings, dependency checks, and a copy-pasteable fix prompt for Cursor, Claude Code, or Copilot.

- **Hybrid backend** — FastAPI + Pydantic. Regex rules plus Semgrep and Bandit SAST, live dependency auditing against OSV / npm / PyPI, and an optional LLM architectural review.
- **Real MCP server** — `backend/mcp_server.py` (FastMCP) exposes snippet, directory, URL, and dependency scans to Cursor, Claude Desktop, Qoder, VS Code, or any MCP client.
- **CLI + git hook** — `cli/vibescan.py` scans folders, files, or staged changes and can block commits with Critical findings.
- **Frontend** — Next.js App Router + Tailwind. Paste Code / Scan Live URL / Scan Project, an editor-connection dialog, and a raw-JSON handoff mode for agents.
- **Stateless** — nothing is written to disk. Code is sent to an LLM only if you configure an API key (see [Privacy](#privacy)).

## Quickstart

Run the two servers in two terminals.

**Terminal 1 — backend (port 8000)**

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows (PowerShell / CMD)
# source .venv/bin/activate     # macOS / Linux
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

**Terminal 2 — frontend (port 3000)**

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:3000>. Interactive API docs live at <http://localhost:8000/docs>.

> **Port 8000 already taken?** Some machines (for example, ones running Splunk) already use port 8000. Start the backend with `--port 8010` instead, then point the frontend at it:
>
> ```bash
> # Terminal 1
> uvicorn main:app --reload --port 8010
>
> # Terminal 2
> NEXT_PUBLIC_API_URL=http://localhost:8010 npm run dev
> ```
>
> `NEXT_PUBLIC_API_URL` is inlined at startup, so restart the dev server after changing it. On PowerShell use `$env:NEXT_PUBLIC_API_URL="http://localhost:8010"; npm run dev`.

### SAST tool notes

`pip install -r requirements.txt` installs Semgrep, Bandit, FastMCP, and the OpenAI/Anthropic SDKs. The scanner degrades gracefully:

- Semgrep enabled → rules in `backend/scanner/rules/vibeguard.yml` run on temporary files (JS/TS, Python, PHP, Java, Go, Ruby).
- Bandit enabled → extra Python checks (B608 SQL, B105/B106/B107 secrets, B307 eval, B602 shell, B501 TLS).
- Neither installed → the built-in regex rules still run, and `meta.sast.notes` says what is missing.

If the Semgrep wheel fails to download on a slow network, retry with a longer timeout:

```bash
pip install "semgrep>=1.90,<2" --timeout 120 --retries 5
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/scan/code` | Audit pasted source code |
| `POST` | `/api/v1/scan/url` | Audit a live site (headers, HTTPS, public `/.env`) |
| `POST` | `/api/v1/scan/project` | Audit up to 50 files plus their dependency manifests |
| `POST` | `/api/v1/scan/dependencies` | Audit only `package.json` / `requirements.txt` |
| `GET` | `/api/v1/mcp/manifest` | MCP discovery manifest + copy-paste config blocks |
| `GET` | `/api/v1/health` | Health check with engine availability |
| `GET` | `/api/v1/pricing` | Plan catalog + checkout links |
| `GET` | `/api/v1/license` | Validate an API key and read plan usage |
| `POST` | `/api/v1/billing/webhook` | Stripe webhook that issues license keys after checkout |

Code scan request:

```json
{
  "code": "const stripe = new Stripe(\"sk_live_...\");",
  "language": "typescript",
  "developer_type": "vibe"
}
```

Project scan request:

```json
{
  "project_name": "acme-shop",
  "developer_type": "vibe",
  "files": [
    { "path": "app/api/orders/route.ts", "content": "…", "language": "auto" },
    { "path": "package.json", "content": "…" }
  ]
}
```

Project paths must be relative and cannot contain `..`. Files are capped at 200 KB each and 50 files per request.

All scans return the same core shape: `security_grade` (`A`–`F`), `score`, `summary`, `vulnerabilities[]` (severity, CWE/OWASP, file/line, evidence, explanation, remediation, `source`), `ai_fix_prompt`, `ai_review` (`simulated`, `model`), and `meta`. Project scans add `files[]` (per-file grade and findings) and `dependencies` (vulnerable, hallucinated, and suspicious packages). Existing code/URL clients keep working: new fields are additive.

`developer_type` accepts `vibe`, `frontend`, `backend`, or `agent`, and tailors the fix prompt (the UI maps *Vibe Coder* → `vibe`, *Full-Stack Dev* → `backend`, *AI Agent (JSON View)* → `agent`).

Try it with curl:

```bash
curl -s -X POST http://localhost:8000/api/v1/scan/url \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}' | jq
```

## MCP server

Start the stdio server (what editors launch):

```bash
cd backend
python mcp_server.py
```

HTTP transport and a config check:

```bash
python mcp_server.py --transport http --port 8001
python mcp_server.py --check
```

Tools exposed:

| Tool | Arguments | What it does |
| --- | --- | --- |
| `scan_code_snippet` | `code`, `language`, `context`, `developer_type` | Hybrid scan of one snippet |
| `scan_local_directory` | `directory_path`, `max_files`, `developer_type` | Reads source + manifests under a folder (skips `node_modules`, `.git`, `.venv`, `dist`, `build`), audits each file and the dependencies |
| `audit_live_url` | `url`, `developer_type` | SSRF-guarded header and `.env` check |
| `audit_dependencies` | `files[{path, content}]` | OSV + registry audit without touching disk |

Cursor / Qoder / VS Code config (`~/.cursor/mcp.json`, MCP settings, or `.vscode/mcp.json`):

```json
{
  "mcpServers": {
    "vibeguard": {
      "command": "python",
      "args": ["mcp_server.py"],
      "cwd": "./backend",
      "env": { "SCANNER_ALLOW_PRIVATE_TARGETS": "0", "VIBEGUARD_LLM_PROVIDER": "auto" }
    }
  }
}
```

Claude Desktop (`claude_desktop_config.json`) needs absolute paths:

```json
{
  "mcpServers": {
    "vibeguard": {
      "command": "C:/path/to/vibeguard/backend/.venv/Scripts/python.exe",
      "args": ["C:/path/to/vibeguard/backend/mcp_server.py"],
      "env": { "VIBEGUARD_LLM_PROVIDER": "auto" }
    }
  }
}
```

The frontend's **Connect editor** dialog has copy buttons for the same configs and for the CLI commands.

## CLI and pre-commit hook

```bash
# Scan a folder or a single file
python cli/vibescan.py .
python cli/vibescan.py src/db.ts

# Include dependency + supply-chain checks and fail on High or worse
python cli/vibescan.py . --deps --fail-on high

# Machine-readable output for an agent, including the fix prompt
python cli/vibescan.py ./src --format json --prompt

# Install the pre-commit hook (blocks Critical findings)
python cli/vibescan.py --install-hook
```

Behavior:

- Without `--deps`, dependency registry calls are skipped, so scans stay fast and offline-friendly.
- Exit codes: `0` clean or below threshold, `1` findings at/above `--fail-on` (default `critical`), `2` input or runtime error.
- `--staged` scans the git index, which is exactly what the pre-commit hook needs. The hook runs the Python interpreter that installed it; re-run `--install-hook` if you move the venv.
- Existing hooks are never overwritten unless you pass `--force`.

## Configuration

| Variable | Default | Used by |
| --- | --- | --- |
| `FRONTEND_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Backend CORS (comma-separated) |
| `SCANNER_ALLOW_PRIVATE_TARGETS` | unset | Allow URL scans of private networks (`1`/`true`). Loopback is always allowed for local testing; metadata/link-local addresses are always blocked. |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Frontend API base URL |
| `VIBEGUARD_LLM_PROVIDER` | `auto` | `auto`, `openai`, `anthropic`, or `none` (force the heuristic review) |
| `OPENAI_API_KEY` | unset | Enables the OpenAI architectural review |
| `ANTHROPIC_API_KEY` | unset | Enables the Anthropic architectural review |
| `VIBEGUARD_LLM_MODEL` | `gpt-4o-mini` / `claude-sonnet-4-5` | Override the review model |
| `VIBEGUARD_OFFLINE` | unset | `1` skips all registry calls (OSV/npm/PyPI) and marks dependencies `unchecked` |
| `VIBEGUARD_API_KEYS` | unset | Paid API keys, comma-separated `key:tier` (or JSON `{"key": {"tier": "pro"}}`) |
| `VIBEGUARD_FREE_SCANS_PER_DAY` | `10` | Anonymous snippet scans per IP per day (`0` = unlimited) |
| `VIBEGUARD_UPGRADE_URL` | `/pricing` | Where clients are sent on paywall errors |
| `VIBEGUARD_CHECKOUT_PRO` / `_TEAM` | unset | Stripe payment links returned by `GET /api/v1/pricing` |
| `STRIPE_WEBHOOK_SECRET` | unset | Stripe signing secret; enables `POST /api/v1/billing/webhook` key issuance |
| `VIBEGUARD_DB` | `backend/data/vibeguard.db` | SQLite file for issued licenses and daily usage counters |
| `NEXT_PUBLIC_STRIPE_LINK_PRO` / `_TEAM` | unset | Stripe payment links on the dashboard `/pricing` page |

No key configured is a supported mode: every scan still runs, and `ai_review.simulated` is `true`.

## Pricing and monetization

The scanner is open source and free to self-host. Plans apply to the hosted API and dashboard:

| Plan | Price | What you get |
| --- | --- | --- |
| Free | $0 | 10 snippet scans/day per IP, all SAST engines, fix prompts, JSON view, self-hosted CLI/MCP |
| Pro | $19/mo | Unlimited scans, project audits (50 files), URL and dependency scans, LLM review |
| Team | $79/mo | Everything in Pro, one key per teammate, priority capacity |

How it fits together:

- Every request resolves to a plan: an `X-API-Key` (or `Authorization: Bearer`) header maps to an env-configured paid tier (`VIBEGUARD_API_KEYS`) or a key issued in the SQLite keystore; requests without one are anonymous/free.
- Free requests are quota-limited per IP per day and can only run snippet scans. `402` (feature) and `429` (quota) errors include an `upgrade_url`; the dashboard renders a **See plans** link.
- Pro/Team keys unlock project, URL, and dependency endpoints, remove quotas, and enable the LLM review. Responses carry `meta.plan` and `meta.usage`, plus `X-VibeGuard-Plan` and `X-RateLimit-Remaining` headers.
- The dashboard's **Pricing** page activates keys (stored in `localStorage` only) and links to Stripe Payment Links.
- Keys are issued automatically: point a Stripe webhook at `POST /api/v1/billing/webhook` (event `checkout.session.completed`, `metadata.tier` set on the Payment Link). The handler verifies `Stripe-Signature` and stores the new key in SQLite. Issue or revoke keys by hand with the admin CLI:

```bash
cd backend
python license_admin.py issue --tier pro --email you@example.com
python license_admin.py list
python license_admin.py revoke vg_pro_...
```

```bash
# Preview the gating locally
curl -s http://localhost:8000/api/v1/pricing | jq
curl -s -H "X-API-Key: vg_pro_demo" http://localhost:8000/api/v1/license | jq
# with VIBEGUARD_API_KEYS=vg_pro_demo:pro, the same key unlocks project scans
```

## Deployment

Backend runs anywhere Python runs; the repo ships a Dockerfile and a Render blueprint. Frontend is a stock Next.js app for Vercel.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/SALAM-DD/vibeguard)
[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2FSALAM-DD%2Fvibeguard&root-directory=frontend)

**Backend on Render.** `render.yaml` defines a Docker web service (`vibeguard-api`) with a 1 GB disk mounted at `/data`, health check at `/api/v1/health`, and `VIBEGUARD_DB=/data/vibeguard.db` so licenses and quotas survive deploys. After the first deploy set the secrets in the Render dashboard: `FRONTEND_ORIGINS` (your Vercel URL), `STRIPE_WEBHOOK_SECRET`, `VIBEGUARD_CHECKOUT_PRO` / `_TEAM`, and optionally `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`.

```bash
# Same image locally
docker build -t vibeguard-api ./backend
docker run -p 8000:8000 -v vibeguard-data:/data \
  -e VIBEGUARD_DB=/data/vibeguard.db -e VIBEGUARD_API_KEYS=vg_pro_demo:pro vibeguard-api
```

**Frontend on Vercel.** Import the repo, set the project root to `frontend/`, and add the environment variables:

| Variable | Value |
| --- | --- |
| `NEXT_PUBLIC_API_URL` | Your Render service URL, e.g. `https://vibeguard-api.onrender.com` |
| `NEXT_PUBLIC_STRIPE_LINK_PRO` / `_TEAM` | Stripe Payment Links for the Pricing page |

`NEXT_PUBLIC_API_URL` is inlined at build time, so redeploy after changing it. Then add the Vercel domain to the backend's `FRONTEND_ORIGINS` and register the Stripe webhook endpoint `https://<render-host>/api/v1/billing/webhook`.

## Privacy

- Code is **never stored** by VibeGuard.
- If you set an LLM key, the scanned snippet or project excerpt (masked, truncated) is sent to that provider to generate the architectural review. `VIBEGUARD_LLM_PROVIDER=none` disables this while keeping the deterministic engine.
- Dependency audits send only package names and versions to `api.osv.dev` and the npm / PyPI registries. Set `VIBEGUARD_OFFLINE=1` to disable.
- URL scans follow redirects manually, re-validate every hop, and never send credentials. Ambient proxy settings are ignored.

## What the scanner checks

**Code** — hardcoded Stripe / OpenAI / Supabase / AWS / GitHub / Slack secrets (masked in output), SQL built by string concatenation or interpolation, `dangerouslySetInnerHTML` and other raw HTML sinks, `eval`/shell execution, SSRF sinks, disabled TLS verification, wildcard CORS, secrets in public framework env vars, and state-changing routes without server-side auth. Semgrep rules add language-aware variants; Bandit adds Python-specific checks.

**Project** — everything above per file, plus dependency auditing:

- Vulnerable versions from the OSV database, with fixed-version hints.
- Packages that do not exist on the registry (hallucinated / slopsquatting candidates).
- Names that are one or two edits away from popular packages (typosquats).
- Registry outages fail open: packages are marked unverified instead of blocking the scan.

**Live URL** — HTTPS enforcement, `Content-Security-Policy` (missing or weak), `Strict-Transport-Security`, `X-Frame-Options` / `frame-ancestors`, and whether `/.env` is publicly readable.

**Architectural review** (optional LLM) — business-logic flaws: IDOR, missing server-side authorization, tenant isolation gaps, Supabase RLS holes, mass assignment. Without a key, a heuristic review notes the same categories from the deterministic findings.

## Project layout

```
backend/
  main.py              FastAPI app, routes, CORS
  models.py            Pydantic request/response schemas
  pipeline.py          Response finalization, grading, engine labels
  analysis.py          Scoring, headline, heuristic AI review
  fix_prompts.py       Persona-tailored prompts (code, URL, project, deps)
  mcp_manifest.py      MCP discovery manifest + client configs
  mcp_server.py        FastMCP stdio/HTTP server
  plans.py             Plan catalog, access resolution, quota facade
  keystore.py          SQLite license keys + daily usage counters
  license_admin.py     CLI to issue/list/revoke license keys
  Dockerfile           Production image (Semgrep/Bandit included)
  scanner/
    __init__.py        Engine facade + availability status
    sast.py            Regex + Semgrep + Bandit orchestration
    rules/vibeguard.yml
    dependencies.py    Manifest parsing, OSV, npm/PyPI, slopsquatting
    llm.py             OpenAI/Anthropic evaluator with graceful fallback
    project.py         Multi-file scanning and per-file results
  scanners/
    code_scanner.py    Deterministic regex rules (kept as a fast first pass)
    url_scanner.py     SSRF-safe fetch, headers, .env probe
cli/
  vibescan.py          Folder/file/staged scans, JSON output, git hook install
frontend/
  app/page.tsx         Dashboard (mode switch, project picker, connect modal)
  components/          Scan panel, results, dependency panel, connect dialog, JSON view
  lib/                 API client, types, constants, samples, integration snippets
render.yaml            Render blueprint (Docker backend + persistent disk)
```

## Verification checklist

```bash
# Backend health shows which engines are available
curl -s http://localhost:8000/api/v1/health | jq

# Dependency audit (network)
curl -s -X POST http://localhost:8000/api/v1/scan/dependencies \
  -H "Content-Type: application/json" \
  -d '{"files":[{"path":"package.json","content":"{\"dependencies\":{\"lodash\":\"4.17.0\"}}"}]}' | jq '.vulnerabilities'

# MCP server imports and reports status
cd backend && python mcp_server.py --check

# CLI blocks a critical commit
python cli/vibescan.py --install-hook
git commit -m "should be blocked"
```

## Limitations

- Pattern and rule scans catch common AI-generated failure patterns, not every vulnerability class. Treat a clean report as a baseline, not a penetration test.
- The dependency audit flags packages missing from the public registry. Private or internal packages will show up as "not found"; verify them manually or scan without `--deps`.
- LLM findings are best-effort review notes, capped at three per scan, and never replace the deterministic results.
- Hosted features such as `.env` probing depend on the target's responses; a 404 is not proof that a file is absent behind a CDN.

Found a real secret? Rotate it first, then fix the code. Deleting the line alone does not un-leak it.
