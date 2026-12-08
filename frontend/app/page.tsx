"use client";

import { CircleAlert, GitBranch, ShieldAlert, X, Zap } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { ConnectModal } from "@/components/ConnectModal";
import { EmptyState } from "@/components/EmptyState";
import { Header } from "@/components/Header";
import { ResultsView } from "@/components/ResultsView";
import { ScanLoading } from "@/components/ScanLoading";
import { ScanPanel } from "@/components/ScanPanel";
import {
  API_DOCS_URL,
  MCP_MANIFEST_URL,
  ScanApiError,
  scanCode,
  scanProject,
  scanUrl,
} from "@/lib/api";
import { CHECKS, PERSONA_BY_ID } from "@/lib/constants";
import { PROJECT_SAMPLE, sampleForLanguage } from "@/lib/samples";
import type { PersonaId, ProjectFilePayload, ScanMode, ScanResult } from "@/lib/types";

interface UiError {
  message: string;
  hint?: string;
  upgrade?: string;
}

export default function Home() {
  const [mode, setMode] = useState<ScanMode>("code");
  const [persona, setPersona] = useState<PersonaId>("vibe");
  const [language, setLanguage] = useState("typescript");
  const [code, setCode] = useState("");
  const [url, setUrl] = useState("");
  const [projectFiles, setProjectFiles] = useState<ProjectFilePayload[]>([]);
  const [projectName, setProjectName] = useState("");
  const [connectOpen, setConnectOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<UiError | null>(null);
  const resultsRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!result && !loading) return;
    if (error) return;
    const timer = setTimeout(() => {
      resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 140);
    return () => clearTimeout(timer);
  }, [result, loading, error]);

  function handleModeChange(nextMode: ScanMode) {
    if (nextMode === mode || loading) return;
    setMode(nextMode);
    setResult(null);
    setError(null);
  }

  function handleLoadSample() {
    const sample = sampleForLanguage(language);
    setCode(sample.code);
    setLanguage(sample.language);
    setError(null);
  }

  function handleLoadProjectSample() {
    setProjectFiles(PROJECT_SAMPLE.files.map((file) => ({ ...file })));
    setProjectName(PROJECT_SAMPLE.name);
    setError(null);
  }

  function handleClearProject() {
    setProjectFiles([]);
    setProjectName("");
    setError(null);
  }

  async function runScan() {
    if (loading) return;
    setError(null);

    if (mode === "code" && !code.trim()) {
      setError({
        message: "Nothing to scan yet.",
        hint: "Paste a code snippet or load the vulnerable sample.",
      });
      return;
    }

    if (mode === "project" && projectFiles.length === 0) {
      setError({
        message: "No project files selected.",
        hint: "Choose a project folder, or load the sample project to try the multi-file audit.",
      });
      return;
    }

    let normalizedUrl = "";
    if (mode === "url") {
      if (!url.trim()) {
        setError({
          message: "Add a URL to scan.",
          hint: "Try https://example.com, or a local app at http://localhost:3000.",
        });
        return;
      }
      normalizedUrl = url.trim();
      if (/\s/.test(normalizedUrl)) {
        setError({
          message: "That URL does not look right.",
          hint: "Use a full address such as https://your-app.vercel.app.",
        });
        return;
      }
      if (!/^https?:\/\//i.test(normalizedUrl)) {
        normalizedUrl = `https://${normalizedUrl}`;
      }
      try {
        const parsed = new URL(normalizedUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          throw new Error("Unsupported protocol");
        }
      } catch {
        setError({
          message: "That URL does not look right.",
          hint: "Use a full address such as https://your-app.vercel.app.",
        });
        return;
      }
      setUrl(normalizedUrl);
    }

    setLoading(true);
    setResult(null);

    try {
      const developerType = PERSONA_BY_ID[persona].apiValue;
      const data =
        mode === "code"
          ? await scanCode({ code, language, developer_type: developerType })
          : mode === "url"
            ? await scanUrl({ url: normalizedUrl, developer_type: developerType })
            : await scanProject({
                files: projectFiles,
                project_name: projectName.trim() || "local project",
                developer_type: developerType,
              });
      setResult(data);
    } catch (caught) {
      if (caught instanceof ScanApiError) {
        setError({
          message: caught.message,
          hint: caught.hint,
          upgrade: caught.upgradeUrl,
        });
      } else {
        setError({
          message: "Something went wrong while scanning.",
          hint: "Please try again in a moment.",
        });
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="relative isolate mx-auto w-full max-w-6xl px-4 pb-16 sm:px-6">
      <div aria-hidden className="pointer-events-none absolute inset-0 -z-10 overflow-hidden">
        <div className="absolute -top-48 left-1/2 h-[34rem] w-[60rem] -translate-x-1/2 rounded-full bg-acid/[0.045] blur-[120px]" />
        <div className="absolute right-[-14rem] top-[34rem] h-[26rem] w-[26rem] rounded-full bg-sky-400/[0.03] blur-[100px]" />
        <div className="absolute inset-0 bg-grid opacity-50" />
      </div>

      <Header onConnect={() => setConnectOpen(true)} />

      <section className="relative mt-8 max-w-3xl animate-fade-up">
        <div className="inline-flex items-center gap-2 rounded-full border border-acid/20 bg-acid/[0.06] px-3 py-1 font-mono text-[9.5px] uppercase tracking-[0.16em] text-acid/90">
          <Zap size={11} />
          Built for AI-speed shipping
        </div>
        <h1 className="mt-5 text-balance text-[42px] font-semibold leading-[1.02] tracking-[-0.04em] text-white sm:text-6xl">
          Ship fast.
          <br />
          <span className="text-zinc-600">Don&rsquo;t ship secrets.</span>
        </h1>
        <p className="mt-5 max-w-xl text-[13.5px] leading-relaxed text-zinc-400 sm:text-[14.5px]">
          Paste a suspicious snippet, scan your live app, or audit a whole folder. Get an A–F
          grade, jargon-free findings, dependency checks, and a fix prompt you can drop straight
          into Cursor, Claude, or Copilot.
        </p>
        <div className="mt-5 flex flex-wrap gap-1.5">
          {CHECKS.map((check) => (
            <span key={check} className="chip">
              {check}
            </span>
          ))}
        </div>
      </section>

      <ScanPanel
        mode={mode}
        onModeChange={handleModeChange}
        persona={persona}
        onPersonaChange={setPersona}
        language={language}
        onLanguageChange={setLanguage}
        code={code}
        onCodeChange={setCode}
        url={url}
        onUrlChange={setUrl}
        projectFiles={projectFiles}
        projectName={projectName}
        onProjectFilesChange={setProjectFiles}
        onProjectNameChange={setProjectName}
        onLoadProjectSample={handleLoadProjectSample}
        onClearProject={handleClearProject}
        loading={loading}
        onRun={runScan}
        onLoadSample={handleLoadSample}
        onConnect={() => setConnectOpen(true)}
      />

      {error && (
        <div
          role="alert"
          className="mt-5 flex items-start gap-3 rounded-2xl border border-rose-400/20 bg-rose-500/[0.06] p-4 animate-fade-up"
        >
          <CircleAlert size={18} className="mt-0.5 shrink-0 text-rose-300" />
          <div className="min-w-0 flex-1">
            <p className="text-[12.5px] font-medium text-rose-100">{error.message}</p>
            {error.hint && (
              <p className="mt-1 break-words font-mono text-[10px] leading-relaxed text-rose-200/55">
                {error.hint}
              </p>
            )}
            {error.upgrade && (
              <a
                href={error.upgrade}
                className="mt-2 inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-[0.12em] text-acid transition hover:text-acid-200"
              >
                See plans
              </a>
            )}
          </div>
          <button
            type="button"
            onClick={() => setError(null)}
            aria-label="Dismiss error"
            className="rounded-lg p-1 text-rose-200/50 transition hover:bg-white/[0.05] hover:text-rose-100"
          >
            <X size={15} />
          </button>
        </div>
      )}

      <div ref={resultsRef} className="mt-10 scroll-mt-6">
        {loading ? (
          <ScanLoading />
        ) : result ? (
          <ResultsView result={result} agentView={persona === "agent"} />
        ) : (
          <EmptyState />
        )}
      </div>

      <ConnectModal open={connectOpen} onClose={() => setConnectOpen(false)} />

      <footer className="mt-14 flex flex-col gap-4 border-t border-white/[0.06] pt-6 text-[11px] text-zinc-600 sm:flex-row sm:items-center sm:justify-between">
        <p className="flex items-center gap-2">
          <ShieldAlert size={13} className="text-zinc-700" />
          VibeGuard v0.2 — Semgrep, Bandit, OSV registry checks, plus optional LLM review.
        </p>
        <div className="flex flex-wrap items-center gap-4">
          <button
            type="button"
            onClick={() => setConnectOpen(true)}
            className="inline-flex items-center gap-1.5 transition hover:text-acid"
          >
            <GitBranch size={12} />
            CLI & MCP
          </button>
          <a
            href={API_DOCS_URL}
            target="_blank"
            rel="noreferrer"
            className="transition hover:text-zinc-300"
          >
            API docs
          </a>
          <a
            href={MCP_MANIFEST_URL}
            target="_blank"
            rel="noreferrer"
            className="transition hover:text-zinc-300"
          >
            MCP manifest
          </a>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400/80" />
            No code stored
          </span>
        </div>
      </footer>
    </main>
  );
}
