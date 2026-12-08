import type { Metadata } from "next";
import Link from "next/link";
import { ArrowLeft, Check } from "lucide-react";

import { ApiKeyForm } from "@/components/ApiKeyForm";
import { LogoMark } from "@/components/LogoMark";

export const metadata: Metadata = {
  title: "Pricing — VibeGuard",
  description:
    "VibeGuard pricing: free daily snippet scans, Pro for unlimited project, URL, and dependency audits with the LLM review, and Team keys for squads.",
};

interface Plan {
  tier: "free" | "pro" | "team";
  label: string;
  price: number;
  tagline: string;
  features: string[];
  highlight?: boolean;
  checkout?: string;
  cta: string;
}

const plans: Plan[] = [
  {
    tier: "free",
    label: "Free",
    price: 0,
    tagline: "Kick the tires",
    cta: "Start scanning",
    features: [
      "10 snippet scans per day",
      "Regex + Semgrep + Bandit engines",
      "A–F grade, findings, and fix prompt",
      "Agent-ready JSON view",
      "Self-hosted CLI and MCP server",
    ],
  },
  {
    tier: "pro",
    label: "Pro",
    price: 19,
    tagline: "For solo builders shipping daily",
    highlight: true,
    cta: "Upgrade to Pro",
    checkout: process.env.NEXT_PUBLIC_STRIPE_LINK_PRO || undefined,
    features: [
      "Everything in Free",
      "Unlimited scans, no daily cap",
      "Whole-project audits (up to 50 files)",
      "Live URL header and .env checks",
      "Dependency, slopsquat, and typosquat audits",
      "LLM architectural review (bring your key)",
    ],
  },
  {
    tier: "team",
    label: "Team",
    price: 79,
    tagline: "For squads and agencies",
    cta: "Upgrade to Team",
    checkout: process.env.NEXT_PUBLIC_STRIPE_LINK_TEAM || undefined,
    features: [
      "Everything in Pro",
      "Separate API key per teammate",
      "Priority scanning capacity",
      "Invoice billing on request",
    ],
  },
];

export default function PricingPage() {
  return (
    <main className="relative isolate mx-auto w-full max-w-6xl px-4 pb-16 sm:px-6">
      <div className="bg-grid pointer-events-none absolute inset-x-0 top-0 -z-10 h-[420px]" />

      <header className="flex flex-wrap items-center justify-between gap-4 py-6">
        <Link href="/" className="flex items-center gap-3">
          <LogoMark className="h-10 w-10 shadow-glow" />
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
        </Link>
        <Link
          href="/"
          className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5 text-[11px] text-zinc-400 transition hover:border-white/20 hover:text-zinc-200"
        >
          <ArrowLeft size={13} />
          Back to scanner
        </Link>
      </header>

      <section className="mt-10 text-center">
        <p className="eyebrow">Pricing</p>
        <h1 className="mt-3 text-balance text-3xl font-semibold tracking-tight text-white sm:text-4xl">
          Free to start. Pay for the deep scans.
        </h1>
        <p className="mx-auto mt-3 max-w-2xl text-balance text-[13px] leading-relaxed text-zinc-500">
          The scanner and MCP server are open source — self-host for free, forever. Hosted
          plans add unlimited scans, whole-project audits, live URL checks, and the LLM
          architectural review.
        </p>
      </section>

      <section className="mt-10 grid gap-4 lg:grid-cols-3">
        {plans.map((plan) => (
          <article
            key={plan.tier}
            className={`panel relative flex flex-col p-6 ${
              plan.highlight
                ? "border-acid/30 shadow-glow"
                : "hover:border-white/[0.14]"
            } transition`}
          >
            {plan.highlight && (
              <span className="absolute right-4 top-4 rounded-full border border-acid/30 bg-acid/[0.08] px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.14em] text-acid">
                Most popular
              </span>
            )}
            <h2 className="text-sm font-semibold text-white">{plan.label}</h2>
            <p className="mt-0.5 text-[11px] text-zinc-500">{plan.tagline}</p>
            <div className="mt-4 flex items-end gap-1">
              <span className="text-3xl font-semibold tracking-tight text-white">
                ${plan.price}
              </span>
              <span className="pb-1 text-[11px] text-zinc-500">
                {plan.price === 0 ? "forever" : "/ month"}
              </span>
            </div>

            <ul className="mt-5 flex flex-1 flex-col gap-2">
              {plan.features.map((feature) => (
                <li key={feature} className="flex items-start gap-2 text-[12px] text-zinc-400">
                  <Check size={13} className="mt-0.5 shrink-0 text-acid" />
                  {feature}
                </li>
              ))}
            </ul>

            <div className="mt-6">
              {plan.tier === "free" ? (
                <Link
                  href="/"
                  className="flex h-10 items-center justify-center rounded-xl border border-white/[0.09] text-[12px] font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.04]"
                >
                  {plan.cta}
                </Link>
              ) : plan.checkout ? (
                <a
                  href={plan.checkout}
                  target="_blank"
                  rel="noreferrer"
                  className={`flex h-10 items-center justify-center rounded-xl text-[12px] font-semibold transition ${
                    plan.highlight
                      ? "bg-acid text-ink-950 hover:bg-acid-200"
                      : "border border-acid/30 bg-acid/[0.06] text-acid hover:bg-acid/[0.12]"
                  }`}
                >
                  {plan.cta}
                </a>
              ) : (
                <div
                  className="flex h-10 items-center justify-center rounded-xl border border-white/[0.07] text-[11px] text-zinc-600"
                  title="Set NEXT_PUBLIC_STRIPE_LINK_PRO / NEXT_PUBLIC_STRIPE_LINK_TEAM to enable checkout."
                >
                  Checkout not configured
                </div>
              )}
            </div>
          </article>
        ))}
      </section>

      <section className="mt-6 grid gap-4 lg:grid-cols-[1.1fr_1fr]">
        <ApiKeyForm />
        <div className="panel p-6">
          <h2 className="text-sm font-semibold text-white">How billing works</h2>
          <ol className="mt-3 flex list-decimal flex-col gap-2 pl-4 text-[12px] leading-relaxed text-zinc-500">
            <li>Checkout runs on a Stripe Payment Link set by the operator.</li>
            <li>
              After payment you receive an API key. Wire a Stripe webhook to{" "}
              <span className="font-mono text-zinc-400">VIBEGUARD_API_KEYS</span> to issue
              keys automatically.
            </li>
            <li>
              Paste the key above — the dashboard and API clients send it as{" "}
              <span className="font-mono text-zinc-400">X-API-Key</span>.
            </li>
            <li>
              Free usage is capped per day; Pro and Team keys are unlimited and unlock
              project, URL, and dependency scans.
            </li>
          </ol>
          <p className="mt-4 font-mono text-[10px] leading-relaxed text-zinc-600">
            Self-hosting is free. Plans only apply to the hosted API and dashboard.
          </p>
        </div>
      </section>

      <footer className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-6 font-mono text-[10px] text-zinc-600">
        <span>VibeGuard v0.2 — hybrid SAST, dependency audits, LLM review</span>
        <Link href="/" className="transition hover:text-zinc-300">
          Back to scanner
        </Link>
      </footer>
    </main>
  );
}
