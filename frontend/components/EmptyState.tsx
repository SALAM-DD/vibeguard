import {
  Code2,
  Database,
  FileWarning,
  FolderSearch,
  Globe,
  KeyRound,
  PackageSearch,
  Radar,
  ShieldOff,
} from "lucide-react";

const COVERAGE = [
  { icon: KeyRound, label: "Hardcoded Stripe, OpenAI & Supabase keys" },
  { icon: Database, label: "SQL injection through string-built queries" },
  { icon: Code2, label: "XSS via dangerouslySetInnerHTML" },
  { icon: ShieldOff, label: "Sensitive routes without server-side auth" },
  { icon: FolderSearch, label: "Whole-project SAST with Semgrep & Bandit" },
  { icon: PackageSearch, label: "Vulnerable, missing, or typosquatted packages" },
  { icon: Globe, label: "Missing headers on live apps" },
  { icon: FileWarning, label: "Publicly readable .env files" },
];

export function EmptyState() {
  return (
    <div className="relative overflow-hidden rounded-3xl border border-dashed border-white/[0.1] bg-ink-900/40 p-6 sm:p-8">
      <div className="pointer-events-none absolute -right-24 -top-24 h-64 w-64 rounded-full bg-acid/[0.05] blur-3xl" />

      <div className="relative flex flex-col gap-8 lg:flex-row lg:items-center lg:justify-between lg:gap-12">
        <div className="max-w-md">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-white/[0.09] bg-white/[0.03]">
            <Radar size={22} className="text-acid/80" />
          </div>
          <h3 className="mt-5 text-lg font-medium text-white">Ready when you are.</h3>
          <p className="mt-2 text-[12.5px] leading-relaxed text-zinc-500">
            Paste a snippet, audit a whole folder, or point the scanner at a deployed URL. You
            will get a graded report and a fix prompt you can hand straight to your AI editor.
          </p>
          <div className="mt-5 flex flex-wrap gap-1.5">
            <span className="chip">A–F grade</span>
            <span className="chip">Jargon-free fixes</span>
            <span className="chip">Agent-ready JSON</span>
          </div>
        </div>

        <div className="grid w-full max-w-md gap-2">
          {COVERAGE.map(({ icon: Icon, label }) => (
            <div key={label} className="flex items-center gap-2.5">
              <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/[0.06] bg-white/[0.02]">
                <Icon size={12} className="text-zinc-500" />
              </div>
              <span className="text-[11.5px] text-zinc-500">{label}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
