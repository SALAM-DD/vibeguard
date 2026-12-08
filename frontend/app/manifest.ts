import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "VibeGuard — Universal code & app vulnerability scanner",
    short_name: "VibeGuard",
    description:
      "Hybrid security scanner for vibe-coded apps: Semgrep and Bandit SAST, dependency audits, live URL checks, and AI fix prompts.",
    start_url: "/",
    display: "standalone",
    background_color: "#07080a",
    theme_color: "#07080a",
    icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml" }],
  };
}
