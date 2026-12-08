import {
  Bot,
  BrainCircuit,
  FileCode2,
  PackageSearch,
  ShieldCheck,
} from "lucide-react";

import { GradeBadge } from "@/components/GradeBadge";
import { JsonView } from "@/components/JsonView";
import { VibeFixCard } from "@/components/VibeFixCard";
import { VulnerabilityCard } from "@/components/VulnerabilityCard";
import type {
  AIReview,
  DependencyReport,
  DeveloperType,
  LlmMeta,
  ScanResult,
  ScannedFile,
  SecurityGrade,
  Vulnerability,
} from "@/lib/types";

const DEVELOPER_LABELS: Record<DeveloperType, string> = {
  vibe: "Vibe Coder",
  frontend: "Frontend Dev",
  backend: "Full-Stack Dev",
  agent: "AI Agent",
};

const SCAN_LABELS: Record<ScanResult["scan_type"], string> = {
  code: "source",
  url: "live URL",
  project: "project",
  dependencies: "dependencies",
};

const GRADE_TEXT: Record<SecurityGrade, string> = {
  A: "text-emerald-300",
  B: "text-lime-300",
  C: "text-amber-300",
  D: "text-orange-300",
  F: "text-rose-300",
};

function ReviewCard({ review, llm }: { review: AIReview; llm?: LlmMeta }) {
  const simulated = review.simulated;
  const label = simulated ? (llm?.provider ? "fallback" : "simulated") : review.model;
  const reason = llm?.reason || undefined;

  return (
    <section className="panel p-5">
      <div className="flex items-center gap-2">
        <BrainCircuit size={14} className="text-sky-300/80" />
        <span className="eyebrow">AI architect&apos;s take</span>
        <span
          title={reason}
          className={`ml-auto max-w-[55%] truncate rounded-full border px-2 py-0.5 font-mono text-[8px] uppercase tracking-[0.14em] ${
            simulated
              ? "border-white/[0.07] text-zinc-600"
              : "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300/80"
          }`}
        >
          {label}
        </span>
      </div>

      <p className="mt-3 text-[12px] leading-relaxed text-zinc-300">{review.verdict}</p>

      <div className="mt-4 space-y-2.5">
        {review.architecture_notes.map((note, index) => (
          <div key={index} className="flex gap-2.5">
            <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-acid/60" />
            <p className="text-[11px] leading-relaxed text-zinc-500">{note}</p>
          </div>
        ))}
      </div>

      {review.priority_order.length > 0 && (
        <>
          <p className="eyebrow mt-5">Fix order</p>
          <ol className="mt-2 space-y-1.5">
            {review.priority_order.slice(0, 3).map((item, index) => (
              <li
                key={index}
                className="flex gap-2 font-mono text-[9.5px] leading-relaxed text-zinc-600"
              >
                <span className="shrink-0 text-acid/60">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <span>{item}</span>
              </li>
            ))}
          </ol>
        </>
      )}

      {simulated && llm?.hint && (
        <p className="mt-4 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[10px] leading-relaxed text-zinc-600">
          {llm.hint}
        </p>
      )}
    </section>
  );
}

function FileGrades({ files }: { files: ScannedFile[] }) {
  if (!files.length) return null;
  return (
    <section className="panel p-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <FileCode2 size={13} className="text-zinc-500" />
          <span className="eyebrow">Files</span>
        </div>
        <span className="font-mono text-[9px] text-zinc-600">{files.length}</span>
      </div>
      <ul className="mt-3 space-y-1.5">
        {files.slice(0, 8).map((file) => (
          <li key={file.path} className="flex items-center gap-2.5">
            <span
              className={`w-4 shrink-0 font-mono text-[11px] font-semibold ${GRADE_TEXT[file.security_grade]}`}
            >
              {file.security_grade}
            </span>
            <span
              className="min-w-0 flex-1 truncate font-mono text-[10px] text-zinc-400"
              title={file.path}
            >
              {file.path}
            </span>
            <span className="shrink-0 font-mono text-[9px] text-zinc-600">
              {file.summary.total} {file.summary.total === 1 ? "issue" : "issues"}
            </span>
          </li>
        ))}
        {files.length > 8 && (
          <li className="font-mono text-[9.5px] text-zinc-600">
            ...and {files.length - 8} more files
          </li>
        )}
      </ul>
    </section>
  );
}

function DependencyPanel({ report }: { report?: DependencyReport | null }) {
  if (!report) return null;
  const hasFindings =
    report.vulnerable.length > 0 ||
    report.hallucinated.length > 0 ||
    report.possible_typosquats.length > 0;

  if (report.packages_checked === 0 && !report.note && !hasFindings) return null;

  return (
    <section className="panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <PackageSearch size={14} className="text-acid/70" />
          <span className="eyebrow">Dependency audit</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="chip normal-case tracking-normal">
            {report.packages_checked} packages
          </span>
          {report.offline && <span className="chip text-amber-300/80">offline</span>}
          {report.errors.length > 0 && (
            <span className="chip text-amber-300/80">
              {report.errors.length} unverified
            </span>
          )}
        </div>
      </div>

      {report.note && (
        <p className="mt-2 text-[11px] leading-relaxed text-zinc-500">{report.note}</p>
      )}

      {hasFindings ? (
        <div className="mt-3 space-y-2">
          {report.vulnerable.slice(0, 5).map((item) => (
            <div
              key={`${item.manifest}-${item.name}`}
              className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[10.5px] text-zinc-200">
                  {item.name}
                  {item.version ? `@${item.version}` : ""}
                </span>
                <span className="chip normal-case tracking-normal">{item.ecosystem}</span>
                {item.advisories[0] && (
                  <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-rose-300/70">
                    {item.advisories.map((advisory) => advisory.id).slice(0, 2).join(", ")}
                  </span>
                )}
              </div>
              <p className="mt-1 text-[10.5px] leading-relaxed text-zinc-500">
                {item.advisories[0]?.summary ?? "Known vulnerability."}
                {item.advisories[0]?.fixed.length
                  ? ` Fixed in ${item.advisories[0].fixed.slice(0, 3).join(", ")}.`
                  : ""}
              </p>
            </div>
          ))}

          {report.hallucinated.slice(0, 5).map((item) => (
            <div
              key={`missing-${item.manifest}-${item.name}`}
              className="rounded-xl border border-rose-400/15 bg-rose-400/[0.04] px-3 py-2"
            >
              <p className="font-mono text-[10.5px] text-rose-200/90">
                {item.name} <span className="text-rose-300/60">not found on {item.ecosystem}</span>
              </p>
              <p className="mt-1 text-[10.5px] leading-relaxed text-zinc-500">
                Likely hallucinated or misspelled. Remove it before someone registers the name.
              </p>
            </div>
          ))}

          {report.possible_typosquats.slice(0, 5).map((item) => (
            <div
              key={`typo-${item.manifest}-${item.name}`}
              className="rounded-xl border border-orange-400/15 bg-orange-400/[0.04] px-3 py-2"
            >
              <p className="font-mono text-[10.5px] text-orange-200/90">
                {item.name} <span className="text-orange-300/60">resembles {item.similar_to}</span>
              </p>
              <p className="mt-1 text-[10.5px] leading-relaxed text-zinc-500">
                Confirm the package name and audit its install scripts.
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p className="mt-3 flex items-center gap-2 text-[11px] text-zinc-500">
          <ShieldCheck size={13} className="text-emerald-400/70" />
          No vulnerable, missing, or suspicious packages detected.
        </p>
      )}
    </section>
  );
}

function CleanBill() {
  return (
    <div className="panel flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-400/20 bg-emerald-400/[0.07]">
        <ShieldCheck size={26} className="text-emerald-300" />
      </div>
      <h3 className="mt-4 text-[15px] font-medium text-white">No known traps in this scan</h3>
      <p className="mt-2 max-w-sm text-[12px] leading-relaxed text-zinc-500">
        You cleared the deterministic checks. Keep secrets server-side and review authorization
        before you ship.
      </p>
    </div>
  );
}

function groupByFile(vulnerabilities: Vulnerability[]) {
  const groups = new Map<string, Vulnerability[]>();
  for (const vulnerability of vulnerabilities) {
    const key = vulnerability.file ?? "Project-wide";
    const bucket = groups.get(key);
    if (bucket) bucket.push(vulnerability);
    else groups.set(key, [vulnerability]);
  }
  return Array.from(groups.entries());
}

export function ResultsView({
  result,
  agentView,
}: {
  result: ScanResult;
  agentView: boolean;
}) {
  const generatedAt = new Date(result.generated_at);
  const timeLabel = Number.isNaN(generatedAt.getTime())
    ? "just now"
    : generatedAt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const checks = result.meta.checks ?? [];
  const files = result.files ?? [];
  const isProject = result.scan_type === "project" && files.length > 0;
  const fileGroups = isProject ? groupByFile(result.vulnerabilities) : [];
  const llm = result.meta.llm;
  const engines = result.meta.engines ?? [];

  return (
    <div>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <p className="eyebrow">Audit report · {SCAN_LABELS[result.scan_type]}</p>
          <h2
            className="mt-1.5 max-w-2xl truncate text-[15px] font-medium text-white"
            title={result.target}
          >
            {result.target}
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {isProject && <span className="chip">{files.length} files</span>}
          <span className="chip">
            {result.language ??
              (typeof result.meta.status_code === "number"
                ? `HTTP ${result.meta.status_code}`
                : "live")}
          </span>
          <span className="chip">{timeLabel}</span>
          <span className="chip">{result.scan_id}</span>
        </div>
      </div>

      {agentView ? (
        <>
          <div className="mb-4 flex items-start gap-3 rounded-2xl border border-sky-400/15 bg-sky-400/[0.04] px-4 py-3">
            <Bot size={16} className="mt-0.5 shrink-0 text-sky-300" />
            <div>
              <p className="text-[12px] font-medium text-zinc-200">Agent handoff mode</p>
              <p className="mt-0.5 text-[11px] leading-relaxed text-zinc-500">
                Raw, machine-readable JSON only — findings, per-file results, dependency report, and
                the fix prompt.
              </p>
            </div>
          </div>
          <JsonView result={result} />
        </>
      ) : (
        <>
          <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,330px)_minmax(0,1fr)]">
            <div className="space-y-5 lg:sticky lg:top-5">
              <GradeBadge
                grade={result.security_grade}
                score={result.score}
                summary={result.summary}
              />
              <ReviewCard review={result.ai_review} llm={llm} />
              {isProject && <FileGrades files={files} />}
            </div>

            <div>
              {result.scan_type === "dependencies" || result.dependencies ? (
                <div className="mb-5">
                  <DependencyPanel report={result.dependencies} />
                </div>
              ) : null}

              <div className="mb-3 flex items-center justify-between px-0.5">
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-medium text-zinc-200">Detected issues</h3>
                  <span className="rounded-full border border-white/[0.07] bg-white/[0.02] px-2 py-0.5 font-mono text-[9px] text-zinc-500">
                    {result.vulnerabilities.length}
                  </span>
                </div>
                {result.vulnerabilities.length > 0 && (
                  <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-zinc-600">
                    sorted by severity
                  </span>
                )}
              </div>

              <div className="space-y-3">
                {isProject
                  ? fileGroups.map(([path, items]) => (
                      <div key={path} className="space-y-3">
                        <div className="flex items-center gap-2 px-0.5 pt-1">
                          <FileCode2 size={12} className="text-acid/60" />
                          <span
                            className="min-w-0 truncate font-mono text-[10px] text-zinc-400"
                            title={path}
                          >
                            {path}
                          </span>
                          <span className="shrink-0 font-mono text-[9px] text-zinc-600">
                            {items.length}
                          </span>
                        </div>
                        {items.map((vulnerability) => (
                          <VulnerabilityCard
                            key={vulnerability.id}
                            vulnerability={vulnerability}
                            index={result.vulnerabilities.indexOf(vulnerability)}
                          />
                        ))}
                      </div>
                    ))
                  : result.vulnerabilities.map((vulnerability, index) => (
                      <VulnerabilityCard
                        key={vulnerability.id}
                        vulnerability={vulnerability}
                        index={index}
                      />
                    ))}
                {result.vulnerabilities.length === 0 && <CleanBill />}
              </div>

              {(checks.length > 0 || engines.length > 0) && (
                <div className="mt-4 flex flex-wrap items-center gap-1.5">
                  <span className="eyebrow mr-1">Coverage</span>
                  {(engines.length ? engines : checks).map((check) => (
                    <span
                      key={check}
                      className="chip normal-case tracking-normal"
                    >
                      {check.replaceAll("-", " ")}
                    </span>
                  ))}
                  {llm && (
                    <span className="chip normal-case tracking-normal">
                      {llm.simulated ? "review: heuristic" : `review: ${llm.model}`}
                    </span>
                  )}
                  {result.meta.plan && (
                    <span className="chip normal-case tracking-normal">
                      plan: {result.meta.plan.label.toLowerCase()}
                      {result.meta.usage && result.meta.usage.remaining_today >= 0
                        ? ` · ${result.meta.usage.remaining_today} left today`
                        : ""}
                    </span>
                  )}
                  {result.meta.truncated && (
                    <span className="chip text-amber-300/80">truncated</span>
                  )}
                  {result.meta.files_skipped_count ? (
                    <span className="chip text-zinc-500">
                      {result.meta.files_skipped_count} files skipped
                    </span>
                  ) : null}
                </div>
              )}

              {result.meta.sast?.notes?.length ? (
                <p className="mt-3 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[10px] leading-relaxed text-zinc-600">
                  {result.meta.sast.notes.join(" · ")}
                </p>
              ) : null}
            </div>
          </div>

          <div className="mt-5">
            <VibeFixCard
              prompt={result.ai_fix_prompt}
              personaLabel={DEVELOPER_LABELS[result.developer_type]}
              scanType={result.scan_type}
            />
          </div>
        </>
      )}
    </div>
  );
}
