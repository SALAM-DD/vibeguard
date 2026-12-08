"use client";

import {
  ArrowRight,
  Bot,
  Boxes,
  BrainCircuit,
  ChevronDown,
  Code2,
  FileCode2,
  FileWarning,
  FolderOpen,
  FolderSearch,
  Globe,
  Loader2,
  LockKeyhole,
  Plug,
  ScanLine,
  Sparkles,
  Trash2,
  Wand2,
  Wrench,
} from "lucide-react";
import { useRef, useState, type ChangeEvent, type FormEvent, type KeyboardEvent } from "react";

import { LANGUAGES, PERSONAS, URL_EXAMPLES } from "@/lib/constants";
import type { PersonaId, ProjectFilePayload, ScanMode } from "@/lib/types";

interface ScanPanelProps {
  mode: ScanMode;
  onModeChange: (mode: ScanMode) => void;
  persona: PersonaId;
  onPersonaChange: (persona: PersonaId) => void;
  language: string;
  onLanguageChange: (language: string) => void;
  code: string;
  onCodeChange: (code: string) => void;
  url: string;
  onUrlChange: (url: string) => void;
  projectFiles: ProjectFilePayload[];
  projectName: string;
  onProjectFilesChange: (files: ProjectFilePayload[]) => void;
  onProjectNameChange: (name: string) => void;
  onLoadProjectSample: () => void;
  onClearProject: () => void;
  loading: boolean;
  onRun: () => void;
  onLoadSample: () => void;
  onConnect: () => void;
}

const PERSONA_ICONS = {
  vibe: Sparkles,
  fullstack: Code2,
  agent: Bot,
};

const EXTENSIONS: Record<string, string> = {
  auto: "ts",
  typescript: "ts",
  javascript: "js",
  python: "py",
  php: "php",
  java: "java",
  go: "go",
  rust: "rs",
  ruby: "rb",
  csharp: "cs",
  sql: "sql",
  other: "txt",
};

const CODE_CHECKS = ["Secrets", "SQLi", "XSS", "Auth"];
const URL_CHECKS = ["HTTPS", "CSP", "HSTS", "XFO", ".env"];
const PROJECT_CHECKS = ["Semgrep", "Bandit", "OSV deps", "Slopsquats", "Logic review"];

const SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".php",
  ".java",
  ".go",
  ".rb",
]);

const SKIP_FOLDER_PARTS = new Set([
  "node_modules",
  ".git",
  ".venv",
  "venv",
  "dist",
  "build",
  ".next",
  "coverage",
  "__pycache__",
  ".turbo",
]);

const MAX_PROJECT_FILES = 50;
const MAX_FILE_BYTES = 200_000;

function ModeTab({
  active,
  icon: Icon,
  label,
  onClick,
}: {
  active: boolean;
  icon: typeof Code2;
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={`inline-flex items-center gap-2 rounded-lg px-3 py-2 text-[12px] font-medium transition ${
        active
          ? "bg-white/[0.09] text-white shadow-sm"
          : "text-zinc-500 hover:text-zinc-300"
      }`}
    >
      <Icon size={14} className={active ? "text-acid" : ""} />
      {label}
    </button>
  );
}

export function ScanPanel({
  mode,
  onModeChange,
  persona,
  onPersonaChange,
  language,
  onLanguageChange,
  code,
  onCodeChange,
  url,
  onUrlChange,
  projectFiles,
  projectName,
  onProjectFilesChange,
  onProjectNameChange,
  onLoadProjectSample,
  onClearProject,
  loading,
  onRun,
  onLoadSample,
  onConnect,
}: ScanPanelProps) {
  const activePersona = PERSONAS.find((item) => item.id === persona) ?? PERSONAS[0];
  const PersonaIcon = PERSONA_ICONS[persona];
  const lineCount = code ? code.split("\n").length : 0;
  const checks = mode === "code" ? CODE_CHECKS : mode === "url" ? URL_CHECKS : PROJECT_CHECKS;
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [reading, setReading] = useState(false);
  const [pickerNote, setPickerNote] = useState<string | null>(null);

  const projectBytes = projectFiles.reduce((total, file) => total + file.content.length, 0);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onRun();
  }

  function handleCodeKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Tab") {
      event.preventDefault();
      const element = event.currentTarget;
      const start = element.selectionStart;
      const end = element.selectionEnd;
      onCodeChange(code.slice(0, start) + "  " + code.slice(end));
      requestAnimationFrame(() => {
        element.selectionStart = start + 2;
        element.selectionEnd = start + 2;
      });
    }
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      onRun();
    }
  }

  async function handleFolderPicked(event: ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(event.target.files ?? []);
    event.target.value = "";
    if (!picked.length) return;

    setReading(true);
    setPickerNote(null);
    const selected: ProjectFilePayload[] = [];
    let skipped = 0;

    for (const file of picked) {
      const relativePath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      const parts = relativePath.split("/");
      if (parts.some((part) => SKIP_FOLDER_PARTS.has(part))) {
        skipped += 1;
        continue;
      }
      const lower = relativePath.toLowerCase();
      const isManifest =
        lower.endsWith("package.json") ||
        (lower.includes("requirements") && lower.endsWith(".txt"));
      const extension = lower.includes(".") ? lower.slice(lower.lastIndexOf(".")) : "";
      if (!isManifest && !SOURCE_EXTENSIONS.has(extension)) {
        skipped += 1;
        continue;
      }
      if (file.size === 0 || file.size > MAX_FILE_BYTES) {
        skipped += 1;
        continue;
      }
      if (selected.length >= MAX_PROJECT_FILES) {
        skipped += 1;
        continue;
      }
      try {
        selected.push({ path: relativePath, content: await file.text(), language: "auto" });
      } catch {
        skipped += 1;
      }
    }

    setReading(false);
    if (!selected.length) {
      setPickerNote("No supported source files in that folder. Look for .ts, .tsx, .js, .py, or a package.json.");
      return;
    }
    onProjectFilesChange(selected);
    onProjectNameChange(selected[0].path.split("/")[0] || "local project");
    if (skipped > 0) {
      setPickerNote(`${skipped} file${skipped === 1 ? "" : "s"} skipped (unsupported, empty, ignored folder, or over 200 KB).`);
    }
  }

  return (
    <section className="panel relative mt-8 overflow-hidden animate-fade-up">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-white/15 to-transparent" />

      <div className="flex flex-col gap-3 border-b border-white/[0.06] p-4 sm:flex-row sm:items-center sm:justify-between sm:px-5">
        <div
          role="tablist"
          aria-label="Scan mode"
          className="inline-flex w-fit items-center rounded-xl border border-white/[0.06] bg-black/30 p-1"
        >
          <ModeTab
            active={mode === "code"}
            icon={Code2}
            label="Paste Code"
            onClick={() => onModeChange("code")}
          />
          <ModeTab
            active={mode === "url"}
            icon={Globe}
            label="Scan Live URL"
            onClick={() => onModeChange("url")}
          />
          <ModeTab
            active={mode === "project"}
            icon={FolderSearch}
            label="Scan Project"
            onClick={() => onModeChange("project")}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onConnect}
            className="inline-flex h-9 items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.03] px-3 text-[11px] font-medium text-zinc-300 transition hover:border-acid/30 hover:text-acid"
          >
            <Plug size={13} />
            <span className="hidden sm:inline">Connect editor</span>
            <span className="sm:hidden">Connect</span>
          </button>
          <span className="hidden font-mono text-[9px] uppercase tracking-[0.16em] text-zinc-600 lg:inline">
            Viewing as
          </span>
          <label className="group relative flex h-9 w-full min-w-[190px] cursor-pointer items-center gap-2 rounded-xl border border-white/[0.08] bg-white/[0.03] pl-3 pr-9 text-[11px] transition hover:border-white/20 sm:w-auto">
            <PersonaIcon size={14} className="shrink-0 text-acid/80" />
            <span className="truncate font-medium text-zinc-200">{activePersona.label}</span>
            <ChevronDown
              size={14}
              className="pointer-events-none absolute right-3 text-zinc-500"
            />
            <select
              value={persona}
              onChange={(event) => onPersonaChange(event.target.value as PersonaId)}
              aria-label="Developer persona"
              className="absolute inset-0 cursor-pointer appearance-none rounded-xl opacity-0"
            >
              {PERSONAS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="p-4 sm:p-5">
        {mode === "code" ? (
          <>
            <div className="mb-2 flex flex-wrap items-end justify-between gap-2">
              <div>
                <p className="eyebrow">Source under review</p>
                <p className="mt-1 text-[12px] text-zinc-500">
                  Paste a route, component, API handler, or a whole file.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onLoadSample}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.02] px-2.5 py-1.5 text-[10px] font-medium text-zinc-400 transition hover:border-acid/30 hover:text-acid"
                >
                  <Wand2 size={12} />
                  <span className="hidden sm:inline">Load vulnerable sample</span>
                  <span className="sm:hidden">Sample</span>
                </button>
                <div className="relative">
                  <select
                    value={language}
                    onChange={(event) => onLanguageChange(event.target.value)}
                    aria-label="Code language"
                    className="h-8 cursor-pointer appearance-none rounded-lg border border-white/[0.08] bg-black/30 pl-2.5 pr-7 font-mono text-[10px] uppercase tracking-wider text-zinc-400 outline-none transition hover:border-white/20"
                  >
                    {LANGUAGES.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    size={12}
                    className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500"
                  />
                </div>
              </div>
            </div>

            <div className="overflow-hidden rounded-2xl border border-white/[0.09] bg-black/40 transition focus-within:border-acid/40 focus-within:ring-4 focus-within:ring-acid/5">
              <div className="flex items-center justify-between border-b border-white/[0.06] px-3 py-2">
                <div className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-[#ff5f57]/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-[#febc2e]/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-[#28c840]/80" />
                  <span className="ml-2 font-mono text-[10px] text-zinc-600">
                    snippet.{EXTENSIONS[language] ?? "txt"}
                  </span>
                </div>
                <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-zinc-600">
                  hybrid scan
                </span>
              </div>
              <textarea
                value={code}
                onChange={(event) => onCodeChange(event.target.value)}
                onKeyDown={handleCodeKeyDown}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                placeholder={`Paste a route, component, or API handler…\n\nTip: hit "Load vulnerable sample" to see the scanner light up.`}
                className="h-[300px] w-full resize-y bg-transparent p-4 font-mono text-[12.5px] leading-6 text-zinc-200 outline-none placeholder:text-zinc-600"
              />
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] px-4 py-2 font-mono text-[9.5px] text-zinc-600">
                <span>
                  {lineCount} lines · {code.length} chars
                </span>
                <span>Tab inserts 2 spaces · Ctrl/⌘ + Enter to run</span>
              </div>
            </div>
          </>
        ) : mode === "url" ? (
          <>
            <p className="eyebrow">Target URL</p>
            <p className="mt-1 text-[12px] text-zinc-500">
              We fetch the page, inspect response headers, and check whether{" "}
              <span className="font-mono text-zinc-400">/.env</span> is publicly readable.
            </p>

            <div className="relative mt-3">
              <Globe
                size={17}
                className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-zinc-500"
              />
              <input
                value={url}
                onChange={(event) => onUrlChange(event.target.value)}
                onKeyDown={(event) => {
                  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
                    event.preventDefault();
                    onRun();
                  }
                }}
                placeholder="https://your-app.vercel.app"
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                inputMode="url"
                aria-label="URL to scan"
                className="h-14 w-full rounded-xl border border-white/[0.09] bg-black/40 pl-11 pr-4 font-mono text-sm text-zinc-100 outline-none transition placeholder:text-zinc-600 focus:border-acid/40 focus:bg-black/50 focus:ring-4 focus:ring-acid/5"
              />
            </div>

            <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-zinc-600">
                Try
              </span>
              {URL_EXAMPLES.map((example) => (
                <button
                  key={example}
                  type="button"
                  onClick={() => onUrlChange(example)}
                  className="chip normal-case tracking-normal transition hover:border-white/20 hover:text-zinc-300"
                >
                  {example}
                </button>
              ))}
            </div>

            <div className="mt-4 grid gap-2 sm:grid-cols-3">
              {[
                { icon: LockKeyhole, title: "Headers & TLS", body: "CSP, HSTS, X-Frame-Options" },
                { icon: FileWarning, title: ".env exposure", body: "Critical secret leak check" },
                { icon: Wrench, title: "Edge fixes", body: "Next.js, Vercel, Nginx" },
              ].map(({ icon: Icon, title, body }) => (
                <div
                  key={title}
                  className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5"
                >
                  <Icon size={14} className="mt-0.5 shrink-0 text-acid/70" />
                  <div>
                    <p className="text-[11px] font-medium text-zinc-300">{title}</p>
                    <p className="mt-0.5 text-[10px] text-zinc-600">{body}</p>
                  </div>
                </div>
              ))}
            </div>
          </>
        ) : (
          <>
            <div className="flex flex-wrap items-end justify-between gap-2">
              <div>
                <p className="eyebrow">Project folder</p>
                <p className="mt-1 text-[12px] text-zinc-500">
                  Pick a folder (or a few files). We ignore{" "}
                  <span className="font-mono text-zinc-400">node_modules</span>,{" "}
                  <span className="font-mono text-zinc-400">.git</span>,{" "}
                  <span className="font-mono text-zinc-400">.venv</span>, builds, and files over
                  200 KB.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={onLoadProjectSample}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.02] px-2.5 py-1.5 text-[10px] font-medium text-zinc-400 transition hover:border-acid/30 hover:text-acid"
                >
                  <Wand2 size={12} />
                  Sample project
                </button>
                {projectFiles.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      onClearProject();
                      setPickerNote(null);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.08] bg-white/[0.02] px-2.5 py-1.5 text-[10px] font-medium text-zinc-500 transition hover:border-rose-400/30 hover:text-rose-300"
                  >
                    <Trash2 size={12} />
                    Clear
                  </button>
                )}
              </div>
            </div>

            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={handleFolderPicked}
              {...({ webkitdirectory: "", directory: "" } as Record<string, string>)}
            />

            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={reading}
              className="mt-3 flex w-full flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-white/[0.12] bg-black/30 px-4 py-8 text-center transition hover:border-acid/35 hover:bg-acid/[0.03] disabled:cursor-wait"
            >
              <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-acid/20 bg-acid/[0.06] text-acid">
                {reading ? <Loader2 size={18} className="animate-spin" /> : <FolderOpen size={18} />}
              </span>
              <span className="text-[12.5px] font-medium text-zinc-200">
                {reading ? "Reading folder…" : "Choose project folder"}
              </span>
              <span className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-zinc-600">
                up to {MAX_PROJECT_FILES} source files · 200 KB each
              </span>
            </button>

            {projectFiles.length > 0 && (
              <div className="mt-3 rounded-xl border border-white/[0.07] bg-white/[0.02] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[11px] font-medium text-zinc-200">
                    {projectName || "local project"}
                  </p>
                  <p className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-zinc-600">
                    {projectFiles.length} files · {Math.max(1, Math.round(projectBytes / 1024))} KB
                  </p>
                </div>
                <ul className="mt-2 max-h-36 space-y-1 overflow-y-auto">
                  {projectFiles.slice(0, 8).map((file) => (
                    <li
                      key={file.path}
                      className="flex items-center justify-between gap-3 font-mono text-[10px] text-zinc-500"
                    >
                      <span className="truncate">{file.path}</span>
                      <span className="shrink-0 text-zinc-700">
                        {Math.max(1, Math.round(file.content.length / 1024))} KB
                      </span>
                    </li>
                  ))}
                  {projectFiles.length > 8 && (
                    <li className="font-mono text-[10px] text-zinc-600">
                      ...and {projectFiles.length - 8} more
                    </li>
                  )}
                </ul>
              </div>
            )}

            {pickerNote && (
              <p className="mt-2 rounded-lg border border-amber-400/15 bg-amber-400/[0.04] px-3 py-2 text-[10.5px] leading-relaxed text-amber-200/80">
                {pickerNote}
              </p>
            )}

            <div className="mt-4 grid gap-2 sm:grid-cols-3">
              {[
                { icon: FileCode2, title: "Real SAST", body: "Semgrep + Bandit, per file" },
                { icon: Boxes, title: "Dependencies", body: "OSV, npm/PyPI, slopsquats" },
                { icon: BrainCircuit, title: "Logic review", body: "IDOR, auth, RLS gaps" },
              ].map(({ icon: Icon, title, body }) => (
                <div
                  key={title}
                  className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5"
                >
                  <Icon size={14} className="mt-0.5 shrink-0 text-acid/70" />
                  <div>
                    <p className="text-[11px] font-medium text-zinc-300">{title}</p>
                    <p className="mt-0.5 text-[10px] text-zinc-600">{body}</p>
                  </div>
                </div>
              ))}
            </div>
          </>
        )}

        <div className="mt-4 flex flex-col gap-3 border-t border-white/[0.06] pt-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="eyebrow mr-1">Checks</span>
            {checks.map((check) => (
              <span key={check} className="chip">
                {check}
              </span>
            ))}
          </div>

          <button
            type="submit"
            disabled={loading}
            className="group inline-flex h-11 items-center justify-center gap-2 rounded-xl bg-acid px-5 text-[13px] font-semibold text-ink-950 shadow-[0_0_30px_-10px_rgba(216,255,122,0.55)] transition hover:bg-acid-200 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? (
              <Loader2 size={16} className="animate-spin" />
            ) : (
              <ScanLine size={16} />
            )}
            {loading ? "Auditing…" : mode === "project" ? "Audit Project" : "Run Security Audit"}
            {!loading && (
              <ArrowRight
                size={15}
                className="transition group-hover:translate-x-0.5"
              />
            )}
          </button>
        </div>
      </form>
    </section>
  );
}
