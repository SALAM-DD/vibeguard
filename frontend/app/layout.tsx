import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import "./globals.css";

export const metadata: Metadata = {
  title: "VibeGuard — Universal code & app vulnerability scanner",
  description:
    "Security audits for vibe-coded apps: hardcoded keys, SQL injection, XSS, missing auth, live URL headers, and exposed .env files, with copy-paste AI fix prompts.",
  applicationName: "VibeGuard",
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: "#07080a",
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="min-h-screen bg-ink-950 font-sans text-zinc-300">{children}</body>
    </html>
  );
}
