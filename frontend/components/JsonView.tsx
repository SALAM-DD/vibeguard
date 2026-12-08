import { Braces } from "lucide-react";
import type { ReactNode } from "react";

import { CopyButton } from "@/components/CopyButton";
import type { ScanResult } from "@/lib/types";

const TOKEN_PATTERN =
  /("(?:\\u[\da-fA-F]{4}|\\[^u]|[^\\"])*"(?:\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;

function highlightJson(json: string): ReactNode[] {
  return json.split(TOKEN_PATTERN).map((part, index) => {
    if (!part) return null;
    if (part.startsWith('"')) {
      const isKey = /":\s*$/.test(part);
      return (
        <span
          key={index}
          className={isKey ? "text-acid/90" : "text-emerald-300/80"}
        >
          {part}
        </span>
      );
    }
    if (/^-?\d/.test(part)) {
      return (
        <span key={index} className="text-sky-300/90">
          {part}
        </span>
      );
    }
    if (part === "true" || part === "false" || part === "null") {
      return (
        <span key={index} className="text-orange-300/90">
          {part}
        </span>
      );
    }
    return <span key={index}>{part}</span>;
  });
}

export function JsonView({ result }: { result: ScanResult }) {
  const json = JSON.stringify(result, null, 2);

  return (
    <div className="overflow-hidden rounded-3xl border border-white/[0.08] bg-ink-900/80 animate-fade-up">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] px-5 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-sky-400/20 bg-sky-400/[0.06] text-sky-300">
            <Braces size={18} />
          </div>
          <div>
            <p className="eyebrow">Agent handoff</p>
            <p className="mt-0.5 text-[13px] font-medium text-white">Raw JSON response</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/20 bg-emerald-400/[0.06] px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.14em] text-emerald-300">
            <span className="h-1 w-1 rounded-full bg-emerald-400" />
            200 OK
          </span>
          <CopyButton text={json} label="Copy JSON" copiedLabel="Copied!" />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-b border-white/[0.06] bg-black/20 px-5 py-2.5 font-mono text-[9.5px] uppercase tracking-[0.1em] text-zinc-600">
        <span>{result.scan_id}</span>
        <span className="text-zinc-800">/</span>
        <span>grade {result.security_grade}</span>
        <span className="text-zinc-800">/</span>
        <span>{result.vulnerabilities.length} findings</span>
        <span className="text-zinc-800">/</span>
        <span className="truncate normal-case tracking-normal">{result.engine}</span>
      </div>

      <pre className="max-h-[720px] overflow-auto bg-[#08090b] p-5 font-mono text-[11.5px] leading-[1.75] text-zinc-400">
        {highlightJson(json)}
      </pre>

      <p className="border-t border-white/[0.06] px-5 py-3 text-[10.5px] text-zinc-600">
        This is the exact payload an MCP client or automated agent receives. Switch the persona
        to Vibe Coder or Full-Stack Dev for the human-readable report.
      </p>
    </div>
  );
}
