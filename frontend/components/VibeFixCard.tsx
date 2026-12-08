"use client";

import { ChevronDown, ChevronUp, Sparkles } from "lucide-react";
import { useState } from "react";

import { CopyButton } from "@/components/CopyButton";

interface VibeFixCardProps {
  prompt: string;
  personaLabel: string;
  scanType: "code" | "url" | "project" | "dependencies";
}

export function VibeFixCard({ prompt, personaLabel, scanType }: VibeFixCardProps) {
  const [expanded, setExpanded] = useState(false);
  const targetLabel =
    scanType === "url"
      ? "Next.js / Vercel / Nginx config"
      : scanType === "project"
        ? "per-file patches and dependency upgrades"
        : scanType === "dependencies"
          ? "pinned install commands and version bumps"
          : "ready-to-paste patched file";

  return (
    <section className="relative rounded-3xl bg-gradient-to-br from-acid/25 via-white/[0.06] to-transparent p-px shadow-glow">
      <div className="rounded-[calc(1.5rem-1px)] bg-[#0b0d10] p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-acid/20 bg-acid/[0.08] text-acid">
              <Sparkles size={18} />
            </div>
            <div>
              <p className="eyebrow text-acid/70">The vibe fix</p>
              <h2 className="mt-1 text-[15px] font-medium text-white">
                A copy-paste fix prompt, not just a warning
              </h2>
            </div>
          </div>
          <CopyButton
            text={prompt}
            label="Copy Fix Prompt"
            copiedLabel="Copied!"
            variant="primary"
          />
        </div>

        <p className="mt-3 max-w-2xl text-[11.5px] leading-relaxed text-zinc-500">
          Drop this into Cursor, Claude Code, or Copilot. It includes every detected issue, the
          required secure rewrite, and a {targetLabel} instruction.
        </p>

        <div className="relative mt-4">
          <pre
            className={`overflow-x-auto whitespace-pre-wrap break-words rounded-2xl border border-white/[0.07] bg-black/40 p-4 font-mono text-[11px] leading-[1.75] text-zinc-400 ${
              expanded ? "max-h-[70vh] overflow-y-auto" : "max-h-[320px] overflow-hidden"
            }`}
          >
            {prompt}
          </pre>
          {!expanded && (
            <div className="pointer-events-none absolute inset-x-0 bottom-0 h-24 rounded-b-2xl bg-gradient-to-t from-[#0b0d10] to-transparent" />
          )}
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="chip">Tailored for {personaLabel}</span>
            <span className="chip">{prompt.length.toLocaleString()} chars</span>
          </div>
          <button
            type="button"
            onClick={() => setExpanded((value) => !value)}
            className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1.5 text-[10.5px] font-medium text-zinc-500 transition hover:bg-white/[0.04] hover:text-zinc-300"
          >
            {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            {expanded ? "Collapse prompt" : "Show full prompt"}
          </button>
        </div>
      </div>
    </section>
  );
}
