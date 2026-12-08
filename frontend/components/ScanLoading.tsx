import { Loader2, Radar } from "lucide-react";

const STEPS = [
  { label: "Secrets & dangerous sinks", color: "bg-rose-400" },
  { label: "Semgrep + Bandit pass", color: "bg-orange-400" },
  { label: "Dependency registry check", color: "bg-amber-400" },
  { label: "Architectural review + fix prompt", color: "bg-acid" },
];

export function ScanLoading() {
  return (
    <div className="panel relative overflow-hidden p-5 sm:p-6 animate-fade-up">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-24 scanline animate-scan opacity-60" />

      <div className="relative flex items-center gap-3">
        <div className="relative flex h-11 w-11 items-center justify-center rounded-xl border border-acid/20 bg-acid/[0.06] text-acid">
          <Radar size={20} className="animate-pulse" />
        </div>
        <div>
          <p className="eyebrow">Audit in progress</p>
          <p className="mt-1 text-[13px] text-zinc-300">
            Running SAST, dependency checks, and the architectural review…
          </p>
        </div>
        <Loader2 size={18} className="ml-auto animate-spin text-zinc-500" />
      </div>

      <div className="relative mt-6 grid gap-5 lg:grid-cols-[minmax(0,320px)_minmax(0,1fr)]">
        <div className="skeleton h-60 rounded-2xl border border-white/[0.05]" />
        <div className="space-y-3">
          {[0, 1, 2].map((index) => (
            <div
              key={index}
              className="skeleton h-[5.25rem] rounded-2xl border border-white/[0.05]"
              style={{ animationDelay: `${index * 140}ms` }}
            />
          ))}
        </div>
      </div>

      <div className="relative mt-5 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {STEPS.map((step, index) => (
          <div
            key={step.label}
            className="flex items-center gap-2 rounded-xl border border-white/[0.05] bg-white/[0.02] px-3 py-2"
          >
            <span className="relative flex h-1.5 w-1.5">
              <span
                className={`absolute inline-flex h-full w-full animate-ping rounded-full ${step.color} opacity-50`}
                style={{ animationDelay: `${index * 180}ms` }}
              />
              <span className={`relative inline-flex h-1.5 w-1.5 rounded-full ${step.color}`} />
            </span>
            <span className="text-[10px] text-zinc-500">{step.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
