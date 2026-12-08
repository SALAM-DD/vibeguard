import { ShieldCheck } from "lucide-react";

import type { ScanSummary, SecurityGrade } from "@/lib/types";

const PALETTES: Record<
  SecurityGrade,
  {
    text: string;
    panel: string;
    glow: string;
    bar: string;
    label: string;
  }
> = {
  A: {
    text: "text-emerald-300",
    panel: "border-emerald-400/20 bg-emerald-400/[0.06]",
    glow: "bg-emerald-400/20",
    bar: "from-emerald-400 to-teal-300",
    label: "Excellent",
  },
  B: {
    text: "text-acid",
    panel: "border-acid/20 bg-acid/[0.05]",
    glow: "bg-acid/20",
    bar: "from-acid-400 to-emerald-300",
    label: "Solid",
  },
  C: {
    text: "text-amber-300",
    panel: "border-amber-400/20 bg-amber-400/[0.05]",
    glow: "bg-amber-400/15",
    bar: "from-amber-400 to-yellow-300",
    label: "Needs work",
  },
  D: {
    text: "text-orange-300",
    panel: "border-orange-400/20 bg-orange-400/[0.05]",
    glow: "bg-orange-400/15",
    bar: "from-orange-400 to-amber-300",
    label: "Risky",
  },
  F: {
    text: "text-rose-300",
    panel: "border-rose-400/20 bg-rose-400/[0.05]",
    glow: "bg-rose-400/15",
    bar: "from-rose-500 to-orange-400",
    label: "Critical",
  },
};

function SeverityStat({
  label,
  count,
  dot,
}: {
  label: string;
  count: number;
  dot: string;
}) {
  return (
    <div className="rounded-xl border border-white/[0.06] bg-black/20 px-3 py-2.5">
      <p
        className={`font-mono text-lg leading-none ${
          count > 0 ? "text-white" : "text-zinc-600"
        }`}
      >
        {count}
      </p>
      <p className="mt-1.5 flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.1em] text-zinc-500">
        <span className={`h-1.5 w-1.5 rounded-full ${count > 0 ? dot : "bg-zinc-700"}`} />
        {label}
      </p>
    </div>
  );
}

export function GradeBadge({
  grade,
  score,
  summary,
}: {
  grade: SecurityGrade;
  score: number;
  summary: ScanSummary;
}) {
  const palette = PALETTES[grade];

  return (
    <section className="panel relative overflow-hidden p-5">
      <div
        className={`pointer-events-none absolute -right-14 -top-20 h-48 w-48 rounded-full blur-3xl ${palette.glow}`}
      />

      <div className="relative flex items-center justify-between">
        <span className="eyebrow">Security grade</span>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-2.5 py-1 font-mono text-[9px] uppercase tracking-[0.14em] text-zinc-400">
          <ShieldCheck size={11} className={palette.text} />
          {palette.label}
        </span>
      </div>

      <div className="relative mt-4 flex items-center gap-4">
        <div
          className={`flex h-[7.25rem] w-[6.25rem] items-center justify-center rounded-2xl border ${palette.panel}`}
        >
          <span
            className={`text-[82px] font-semibold leading-none tracking-[-0.08em] ${palette.text}`}
          >
            {grade}
          </span>
        </div>
        <div className="pb-1">
          <p className="font-mono text-3xl leading-none text-white">
            {score}
            <span className="ml-0.5 text-sm text-zinc-600">/100</span>
          </p>
          <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">
            {summary.total === 0
              ? "No findings"
              : `${summary.total} finding${summary.total === 1 ? "" : "s"} detected`}
          </p>
        </div>
      </div>

      <div className="relative mt-5 grid grid-cols-3 gap-2">
        <SeverityStat label="Critical" count={summary.critical} dot="bg-rose-400" />
        <SeverityStat label="High" count={summary.high} dot="bg-orange-400" />
        <SeverityStat label="Medium" count={summary.medium} dot="bg-amber-400" />
      </div>

      <div className="relative mt-5 h-1.5 overflow-hidden rounded-full bg-white/[0.05]">
        <div
          className={`h-full rounded-full bg-gradient-to-r ${palette.bar} transition-[width] duration-700 ease-out`}
          style={{ width: `${Math.max(score, 2)}%` }}
        />
      </div>

      <p className="relative mt-3.5 text-[11.5px] leading-relaxed text-zinc-500">
        {summary.headline}
      </p>
    </section>
  );
}
