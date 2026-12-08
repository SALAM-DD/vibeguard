"use client";

import { useEffect, useState } from "react";
import { BadgeCheck, KeyRound, Loader2 } from "lucide-react";

import { ScanApiError, fetchLicense, getApiKey, setApiKey } from "@/lib/api";
import type { LicenseInfo } from "@/lib/types";

export function ApiKeyForm() {
  const [value, setValue] = useState("");
  const [license, setLicense] = useState<LicenseInfo | null>(null);
  const [status, setStatus] = useState<"idle" | "loading" | "error">("idle");
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    const saved = getApiKey();
    if (!saved) return;
    setValue(saved);
    fetchLicense(saved)
      .then(setLicense)
      .catch(() => undefined);
  }, []);

  async function activate() {
    const key = value.trim();
    if (!key) {
      setStatus("error");
      setMessage("Paste the API key you received after checkout.");
      return;
    }
    setStatus("loading");
    setMessage(null);
    try {
      const info = await fetchLicense(key);
      setApiKey(key);
      setLicense(info);
      setStatus("idle");
    } catch (error) {
      setStatus("error");
      setMessage(
        error instanceof ScanApiError ? error.message : "Could not validate that key.",
      );
    }
  }

  function clearKey() {
    setApiKey(null);
    setLicense(null);
    setValue("");
    setStatus("idle");
    setMessage(null);
  }

  const paid = license?.plan.tier === "pro" || license?.plan.tier === "team";

  return (
    <div className="panel p-6">
      <div className="flex items-center gap-2">
        <KeyRound size={15} className="text-acid" />
        <h2 className="text-sm font-semibold text-white">Activate a license</h2>
      </div>
      <p className="mt-1.5 text-[12px] leading-relaxed text-zinc-500">
        Paste the key you received after checkout. It is stored in this browser only and
        sent as an <span className="font-mono text-zinc-400">X-API-Key</span> header with
        every scan.
      </p>

      <div className="mt-4 flex flex-col gap-2 sm:flex-row">
        <input
          value={value}
          onChange={(event) => setValue(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") void activate();
          }}
          placeholder="vg_pro_..."
          spellCheck={false}
          autoComplete="off"
          aria-label="VibeGuard API key"
          className="h-10 min-w-0 flex-1 rounded-xl border border-white/[0.09] bg-black/40 px-3 font-mono text-[12px] text-zinc-100 outline-none transition placeholder:text-zinc-600 focus:border-acid/40 focus:bg-black/50"
        />
        <button
          type="button"
          onClick={() => void activate()}
          disabled={status === "loading"}
          className="inline-flex h-10 items-center justify-center gap-1.5 rounded-xl bg-acid px-4 text-[12px] font-semibold text-ink-950 transition hover:bg-acid-200 disabled:opacity-60"
        >
          {status === "loading" ? (
            <Loader2 size={14} className="animate-spin" />
          ) : (
            <BadgeCheck size={14} />
          )}
          Activate
        </button>
        {license && (
          <button
            type="button"
            onClick={clearKey}
            className="h-10 rounded-xl border border-white/[0.09] px-3 text-[12px] text-zinc-400 transition hover:border-white/20 hover:text-zinc-200"
          >
            Remove
          </button>
        )}
      </div>

      {message && (
        <p className="mt-2 font-mono text-[10px] leading-relaxed text-rose-300/80">
          {message}
        </p>
      )}

      {license && (
        <div className="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-acid/20 bg-acid/[0.05] px-3 py-2">
          <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-acid">
            {license.plan.label} active
          </span>
          <span className="text-[11px] text-zinc-400">
            {paid
              ? "Unlimited scans, project audits, URL checks, and dependency scans."
              : `Free tier — ${license.usage.remaining_today} of ${license.usage.limit_today} snippet scans left today.`}
          </span>
        </div>
      )}
    </div>
  );
}
