export interface ConnectClient {
  id: "cursor" | "claude" | "qoder" | "vscode";
  label: string;
  configPath: string;
  description: string;
  config: string;
}

const STDIO_SERVER = {
  command: "python",
  args: ["mcp_server.py"],
  cwd: "./backend",
  env: {
    SCANNER_ALLOW_PRIVATE_TARGETS: "0",
    VIBEGUARD_LLM_PROVIDER: "auto",
  },
};

const CURSOR_CONFIG = JSON.stringify({ mcpServers: { vibeguard: STDIO_SERVER } }, null, 2);

const CLAUDE_CONFIG = JSON.stringify(
  {
    mcpServers: {
      vibeguard: {
        command: "C:/path/to/vibeguard/backend/.venv/Scripts/python.exe",
        args: ["C:/path/to/vibeguard/backend/mcp_server.py"],
        env: STDIO_SERVER.env,
      },
    },
  },
  null,
  2,
);

export const CONNECT_CLIENTS: ConnectClient[] = [
  {
    id: "cursor",
    label: "Cursor",
    configPath: "~/.cursor/mcp.json (or project .cursor/mcp.json)",
    description:
      "Paste this into Cursor's MCP settings. The server launches from ./backend, so keep the cwd relative to your repo root.",
    config: CURSOR_CONFIG,
  },
  {
    id: "claude",
    label: "Claude Desktop",
    configPath: "claude_desktop_config.json",
    description:
      "Claude Desktop needs absolute paths. Replace both placeholders with your checkout path and the Python that has the backend dependencies installed.",
    config: CLAUDE_CONFIG,
  },
  {
    id: "qoder",
    label: "Qoder",
    configPath: "MCP settings -> Add server -> stdio",
    description:
      "Use the same stdio definition in Qoder's MCP settings, or point Qoder at the REST base URL if your build supports HTTP MCP.",
    config: CURSOR_CONFIG,
  },
  {
    id: "vscode",
    label: "VS Code",
    configPath: ".vscode/mcp.json",
    description:
      "VS Code agent mode reads the same mcpServers shape. Check in the file if you want every teammate to get the scanner.",
    config: CURSOR_CONFIG,
  },
];

export interface CliCommand {
  label: string;
  description: string;
  command: string;
}

export const CLI_COMMANDS: CliCommand[] = [
  {
    label: "Install the engine",
    description: "Installs FastAPI, Semgrep, Bandit, FastMCP, and the optional LLM SDKs.",
    command: "python -m pip install -r backend/requirements.txt",
  },
  {
    label: "Scan a folder",
    description: "Deterministic SAST only. Fast enough to run on every save.",
    command: "python cli/vibescan.py .",
  },
  {
    label: "Scan with dependencies",
    description: "Adds OSV advisories, hallucinated packages, and typosquat checks.",
    command: "python cli/vibescan.py . --deps --fail-on high",
  },
  {
    label: "Print the fix prompt",
    description: "Pipe the remediation prompt straight into your agent.",
    command: "python cli/vibescan.py ./src --format json --prompt",
  },
  {
    label: "Block bad commits",
    description: "Installs .git/hooks/pre-commit. Critical findings stop the commit.",
    command: "python cli/vibescan.py --install-hook",
  },
];

export const MCP_RUN_COMMANDS = {
  stdio: "cd backend && python mcp_server.py",
  http: "cd backend && python mcp_server.py --transport http --port 8001",
  check: "cd backend && python mcp_server.py --check",
};
