"use client";

import { Braces, GitBranch, Plug, Terminal, X } from "lucide-react";
import { useEffect, useState } from "react";

import { CopyButton } from "@/components/CopyButton";
import { MCP_MANIFEST_URL } from "@/lib/api";
import {
  CLI_COMMANDS,
  CONNECT_CLIENTS,
  MCP_RUN_COMMANDS,
  type ConnectClient,
} from "@/lib/integrations";

type ConnectTab = "mcp" | "cli";

export function ConnectModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [tab, setTab] = useState<ConnectTab>("mcp");
  const [clientId, setClientId] = useState<ConnectClient["id"]>("cursor");

  useEffect(() => {
    if (!open) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
    }
    document.addEventListener("keydown", onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [open, onClose]);

  if (!open) return null;

  const client = CONNECT_CLIENTS.find((item) => item.id === clientId) ?? CONNECT_CLIENTS[0];

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm sm:p-8"
      role="dialog"
      aria-modal="true"
      aria-label="Connect your editor or agent"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="panel relative mt-4 w-full max-w-2xl overflow-hidden animate-fade-up sm:mt-10">
        <div className="flex items-start justify-between gap-4 border-b border-white/[0.07] p-5">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-acid/20 bg-acid/[0.08] text-acid">
              <Plug size={18} />
            </div>
            <div>
              <p className="eyebrow">Connect your stack</p>
              <h2 className="mt-1 text-[16px] font-medium text-white">
                Give Cursor, Claude, or an agent the scanner
              </h2>
              <p className="mt-1 text-[11.5px] leading-relaxed text-zinc-500">
                One MCP server, three tools: snippet scans, full-project audits, and live URL
                checks. The CLI can also block risky commits.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close connect dialog"
            className="rounded-lg p-1.5 text-zinc-500 transition hover:bg-white/[0.05] hover:text-zinc-200"
          >
            <X size={16} />
          </button>
        </div>

        <div className="flex items-center gap-1 border-b border-white/[0.06] px-5 py-2.5">
          {(
            [
              { id: "mcp", label: "MCP server", icon: Braces },
              { id: "cli", label: "CLI & git hook", icon: Terminal },
            ] as const
          ).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[11.5px] font-medium transition ${
                tab === id ? "bg-white/[0.08] text-white" : "text-zinc-500 hover:text-zinc-300"
              }`}
            >
              <Icon size={13} className={tab === id ? "text-acid" : ""} />
              {label}
            </button>
          ))}
        </div>

        <div className="max-h-[calc(100vh-14rem)] overflow-y-auto p-5">
          {tab === "mcp" ? (
            <>
              <div className="flex flex-wrap gap-1.5">
                {CONNECT_CLIENTS.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setClientId(item.id)}
                    className={`rounded-lg border px-3 py-1.5 text-[11px] font-medium transition ${
                      item.id === clientId
                        ? "border-acid/30 bg-acid/[0.08] text-acid"
                        : "border-white/[0.08] bg-white/[0.02] text-zinc-400 hover:border-white/20"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div className="mt-4 rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="font-mono text-[9px] uppercase tracking-[0.14em] text-zinc-600">
                      Config file
                    </p>
                    <p className="mt-1 break-all font-mono text-[10.5px] text-zinc-300">
                      {client.configPath}
                    </p>
                  </div>
                  <CopyButton text={client.config} label="Copy JSON" copiedLabel="Copied JSON" />
                </div>
                <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
                  {client.description}
                </p>
              </div>

              <pre className="mt-3 max-h-72 overflow-auto rounded-xl border border-white/[0.07] bg-black/50 p-4 font-mono text-[10.5px] leading-relaxed text-zinc-300">
                {client.config}
              </pre>

              <div className="mt-4 grid gap-2 sm:grid-cols-2">
                <CommandRow label="Start the MCP server" command={MCP_RUN_COMMANDS.stdio} />
                <CommandRow label="HTTP transport" command={MCP_RUN_COMMANDS.http} />
              </div>

              <div className="mt-4 rounded-xl border border-sky-400/15 bg-sky-400/[0.04] px-3.5 py-3">
                <p className="text-[11px] font-medium text-zinc-200">Available MCP tools</p>
                <ul className="mt-1.5 space-y-1 font-mono text-[10px] text-zinc-500">
                  <li>scan_code_snippet(code, language, context)</li>
                  <li>scan_local_directory(directory_path, max_files)</li>
                  <li>audit_live_url(url)</li>
                  <li>audit_dependencies(files)</li>
                </ul>
                <a
                  href={MCP_MANIFEST_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="mt-2 inline-block font-mono text-[10px] text-sky-300/80 underline-offset-2 hover:underline"
                >
                  View the full manifest
                </a>
              </div>
            </>
          ) : (
            <>
              <div className="space-y-2.5">
                {CLI_COMMANDS.map((item) => (
                  <div
                    key={item.label}
                    className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <GitBranch size={12} className="text-acid/70" />
                        <p className="text-[11.5px] font-medium text-zinc-200">{item.label}</p>
                      </div>
                      <CopyButton text={item.command} label="Copy" />
                    </div>
                    <p className="mt-1 text-[10.5px] leading-relaxed text-zinc-500">
                      {item.description}
                    </p>
                    <pre className="mt-2 overflow-x-auto rounded-lg bg-black/50 px-3 py-2 font-mono text-[10.5px] text-zinc-300">
                      {item.command}
                    </pre>
                  </div>
                ))}
              </div>

              <div className="mt-4 rounded-xl border border-amber-400/15 bg-amber-400/[0.04] px-3.5 py-3">
                <p className="text-[11px] font-medium text-zinc-200">Pre-commit behavior</p>
                <p className="mt-1 text-[10.5px] leading-relaxed text-zinc-500">
                  The hook scans only staged files, exits non-zero on Critical findings, and never
                  uploads code. Use <span className="font-mono text-zinc-300">--fail-on high</span>{" "}
                  if you want a stricter gate.
                </p>
              </div>
            </>
          )}
        </div>

        <div className="flex items-center justify-between gap-3 border-t border-white/[0.06] px-5 py-3">
          <p className="text-[10px] text-zinc-600">
            Windows paths shown. On macOS/Linux use{" "}
            <span className="font-mono text-zinc-500">python3</span> and{" "}
            <span className="font-mono text-zinc-500">.venv/bin/python</span>.
          </p>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-white/[0.09] bg-white/[0.03] px-3 py-1.5 text-[11px] text-zinc-300 transition hover:border-white/20 hover:bg-white/[0.06]"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

function CommandRow({ label, command }: { label: string; command: string }) {
  return (
    <div className="rounded-xl border border-white/[0.07] bg-black/40 p-3">
      <div className="flex items-center justify-between gap-2">
        <p className="font-mono text-[9px] uppercase tracking-[0.14em] text-zinc-600">{label}</p>
        <CopyButton text={command} label="Copy" />
      </div>
      <pre className="mt-1.5 overflow-x-auto font-mono text-[10px] text-zinc-300">{command}</pre>
    </div>
  );
}
