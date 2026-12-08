import { ArrowUpRight, BookOpen, Braces, Plug, Tag } from "lucide-react";
import Link from "next/link";

import { API_DOCS_URL, MCP_MANIFEST_URL } from "@/lib/api";
import { LogoMark } from "./LogoMark";

export function Header({ onConnect }: { onConnect: () => void }) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-4 py-6">
      <div className="flex items-center gap-3">
        <LogoMark className="h-10 w-10 shrink-0 shadow-glow" />
        <div>
          <div className="flex items-center gap-2">
            <span className="text-[15px] font-semibold tracking-tight text-white">
              Vibe<span className="text-acid">Guard</span>
            </span>
            <span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-widest text-zinc-500">
              v0.2
            </span>
          </div>
          <p className="eyebrow mt-1">Universal security scanner</p>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <span className="hidden items-center gap-2 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5 font-mono text-[10px] uppercase tracking-[0.12em] text-zinc-500 sm:inline-flex">
          <span className="relative flex h-1.5 w-1.5">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
            <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-400" />
          </span>
          Hybrid engine
        </span>
        <a
          href={API_DOCS_URL}
          target="_blank"
          rel="noreferrer"
          className="hidden items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5 text-[11px] text-zinc-400 transition hover:border-white/20 hover:text-zinc-200 sm:inline-flex"
        >
          <BookOpen size={13} />
          API docs
        </a>
        <a
          href={MCP_MANIFEST_URL}
          target="_blank"
          rel="noreferrer"
          className="hidden items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5 text-[11px] text-zinc-400 transition hover:border-white/20 hover:text-zinc-200 md:inline-flex"
        >
          <Braces size={13} />
          MCP manifest
          <ArrowUpRight
            size={12}
            className="transition group-hover:-translate-y-0.5 group-hover:translate-x-0.5"
          />
        </a>
        <Link
          href="/pricing"
          className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5 text-[11px] text-zinc-400 transition hover:border-acid/30 hover:text-acid"
        >
          <Tag size={13} />
          Pricing
        </Link>
        <button
          type="button"
          onClick={onConnect}
          className="inline-flex items-center gap-1.5 rounded-full border border-acid/25 bg-acid/[0.07] px-3 py-1.5 text-[11px] font-medium text-acid transition hover:border-acid/50 hover:bg-acid/[0.12]"
        >
          <Plug size={13} />
          Connect editor
        </button>
      </div>
    </header>
  );
}
