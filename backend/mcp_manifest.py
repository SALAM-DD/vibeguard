from __future__ import annotations

SERVER_VERSION = "0.2.0"
REST_BASE = "http://localhost:8000"

ENV_BLOCK = {
    "SCANNER_ALLOW_PRIVATE_TARGETS": "0",
    "VIBEGUARD_LLM_PROVIDER": "auto",
    "OPENAI_API_KEY": "<optional>",
    "ANTHROPIC_API_KEY": "<optional>",
}

MCP_SERVERS_BLOCK = {
    "mcpServers": {
        "vibeguard": {
            "command": "python",
            "args": ["mcp_server.py"],
            "cwd": "./backend",
            "env": ENV_BLOCK,
        }
    }
}

CLIENT_CONFIGS = {
    "cursor": {
        "path": "~/.cursor/mcp.json",
        "description": "Cursor reads project or global MCP settings from ~/.cursor/mcp.json.",
        "config": MCP_SERVERS_BLOCK,
    },
    "claude": {
        "path": "claude_desktop_config.json",
        "description": (
            "Claude Desktop needs the absolute path to the backend directory and the Python "
            "executable that has fastmcp installed."
        ),
        "config": {
            "mcpServers": {
                "vibeguard": {
                    "command": "C:/path/to/vibeguard/backend/.venv/Scripts/python.exe",
                    "args": ["C:/path/to/vibeguard/backend/mcp_server.py"],
                    "env": ENV_BLOCK,
                }
            }
        },
    },
    "qoder": {
        "path": "MCP settings → Add server → stdio",
        "description": "Paste the same stdio server definition into Qoder's MCP settings.",
        "config": MCP_SERVERS_BLOCK,
    },
    "vscode": {
        "path": ".vscode/mcp.json",
        "description": "VS Code (Copilot agent mode) uses the same mcpServers shape.",
        "config": MCP_SERVERS_BLOCK,
    },
}


def build_manifest() -> dict:
    return {
        "protocolVersion": "2025-06-18",
        "serverInfo": {
            "name": "vibeguard",
            "title": "VibeGuard Universal Security Scanner",
            "version": SERVER_VERSION,
            "description": (
                "Hybrid security scanner for vibe-coded apps: Semgrep and Bandit SAST, a "
                "dependency and slopsquatting audit, an optional LLM architectural review, "
                "multi-file project scans, live URL header checks, and copy-pasteable AI fix "
                "prompts."
            ),
            "websiteUrl": "http://localhost:3000",
        },
        "capabilities": {
            "tools": {"listChanged": False},
            "resources": {"subscribe": False, "listChanged": False},
            "prompts": {"listChanged": False},
        },
        "transport": {
            "stdio": {
                "command": "python",
                "args": ["mcp_server.py"],
                "cwd": "./backend",
                "status": "implemented",
                "note": "Run `python mcp_server.py` inside /backend, or point your editor at this command.",
            },
            "streamableHttp": {
                "command": "python mcp_server.py --transport http --port 8001",
                "url": "http://127.0.0.1:8001/mcp",
                "status": "optional",
                "note": "Use HTTP transport when your client cannot launch stdio processes.",
            },
            "rest": {"baseUrl": REST_BASE, "status": "implemented"},
        },
        "tools": [
            {
                "name": "scan_code_snippet",
                "title": "Scan a code snippet",
                "description": (
                    "Audit a snippet with the regex rules, Semgrep, and Bandit (Python). Returns "
                    "an A-F grade, structured vulnerabilities, engine metadata, and a fix prompt "
                    "tuned to the developer type."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string", "minLength": 1, "maxLength": 200000},
                        "language": {
                            "type": "string",
                            "default": "auto",
                            "examples": ["typescript", "python", "php", "java", "go"],
                        },
                        "context": {
                            "type": "string",
                            "description": "Optional note about the app, framework, or threat model.",
                        },
                        "developer_type": {
                            "type": "string",
                            "enum": ["vibe", "frontend", "backend", "agent"],
                            "default": "agent",
                        },
                    },
                    "required": ["code"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "title": "Scan a code snippet",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "endpoint": {"method": "POST", "path": "/api/v1/scan/code"},
            },
            {
                "name": "scan_local_directory",
                "title": "Scan a local directory",
                "description": (
                    "Read every supported source file under a directory (skipping node_modules, "
                    ".git, .venv, dist, build, and similar), audit each file with the hybrid "
                    "engine, and audit package.json / requirements.txt against OSV and the npm / "
                    "PyPI registries. Returns prioritized vulnerabilities with file paths and "
                    "remediation prompts."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "directory_path": {"type": "string", "description": "Absolute path to the project."},
                        "developer_type": {
                            "type": "string",
                            "enum": ["vibe", "frontend", "backend", "agent"],
                            "default": "agent",
                        },
                        "max_files": {"type": "integer", "default": 50, "minimum": 1, "maximum": 200},
                    },
                    "required": ["directory_path"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "title": "Scan a local directory",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": True,
                },
                "endpoint": {"method": "POST", "path": "/api/v1/scan/project"},
            },
            {
                "name": "audit_live_url",
                "title": "Audit a live URL",
                "description": (
                    "Fetch a deployed site over HTTPS and check CSP, HSTS, X-Frame-Options, HTTPS, "
                    "weak CSP, and a publicly reachable /.env. Private and link-local targets are "
                    "blocked to prevent SSRF."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "format": "uri"},
                        "developer_type": {
                            "type": "string",
                            "enum": ["vibe", "frontend", "backend", "agent"],
                            "default": "agent",
                        },
                    },
                    "required": ["url"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "title": "Audit a live URL",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": True,
                },
                "endpoint": {"method": "POST", "path": "/api/v1/scan/url"},
            },
            {
                "name": "audit_dependencies",
                "title": "Audit dependency manifests",
                "description": (
                    "Parse package.json and requirements.txt content, check versions against the "
                    "OSV vulnerability database, and detect missing (hallucinated) or typosquatted "
                    "packages."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "files": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "path": {"type": "string"},
                                    "content": {"type": "string"},
                                },
                                "required": ["path", "content"],
                            },
                        }
                    },
                    "required": ["files"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "title": "Audit dependency manifests",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": True,
                },
                "endpoint": {"method": "POST", "path": "/api/v1/scan/dependencies"},
            },
        ],
        "resources": [
            {
                "uri": "vibeguard://rules",
                "name": "Security rules",
                "description": "Regex, Semgrep, and Bandit rules with CWE/OWASP mappings.",
                "mimeType": "application/json",
            },
            {
                "uri": "vibeguard://grade-scale",
                "name": "Grade scale",
                "description": "How the A-F grade is calculated from severity weights.",
                "mimeType": "application/json",
            },
        ],
        "prompts": [
            {
                "name": "fix_vulnerability",
                "description": "Ask the agent to fix one finding and re-run the scanner.",
                "arguments": [
                    {"name": "vulnerability_id", "required": True},
                    {"name": "language", "required": False},
                ],
            },
            {
                "name": "fix_until_b",
                "description": "Re-scan after edits until the grade is B or better.",
                "arguments": [{"name": "project_path", "required": True}],
            },
        ],
        "mcpServers": MCP_SERVERS_BLOCK,
        "clientConfigs": CLIENT_CONFIGS,
        "clientConfigExample": MCP_SERVERS_BLOCK,
        "cli": {
            "scan": "python cli/vibescan.py .",
            "json": "python cli/vibescan.py ./src --format json",
            "fail_on": "python cli/vibescan.py . --fail-on critical --deps",
            "install_hook": "python cli/vibescan.py --install-hook",
            "hooks_path": ".git/hooks/pre-commit",
        },
        "gradeScale": {
            "A": "90-100, no critical findings",
            "B": "80-89",
            "C": "65-79",
            "D": "50-64 or any critical finding",
            "F": "0-49",
        },
        "demo": False,
        "note": (
            "The MCP server is real (backend/mcp_server.py, built on FastMCP). The REST endpoints "
            "mirror every tool for editors that prefer HTTP."
        ),
    }
