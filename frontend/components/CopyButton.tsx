"use client";

import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";

interface CopyButtonProps {
  text: string;
  label?: string;
  copiedLabel?: string;
  variant?: "primary" | "ghost";
  className?: string;
}

function fallbackCopy(text: string) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand("copy");
  document.body.removeChild(textarea);
}

export function CopyButton({
  text,
  label = "Copy",
  copiedLabel = "Copied",
  variant = "ghost",
  className = "",
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, []);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      fallbackCopy(text);
    }
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 2000);
  }

  const base =
    "inline-flex shrink-0 items-center justify-center gap-2 rounded-xl font-semibold transition active:scale-[0.98]";
  const styles =
    variant === "primary"
      ? "bg-acid text-ink-950 hover:bg-acid-200 px-4 py-2.5 text-xs shadow-[0_0_24px_-8px_rgba(216,255,122,0.55)]"
      : "border border-white/[0.09] bg-white/[0.03] px-3 py-2 text-[11px] text-zinc-300 hover:border-white/20 hover:bg-white/[0.06]";

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`${base} ${styles} ${className}`}
      aria-label={copied ? copiedLabel : label}
    >
      {copied ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  );
}
