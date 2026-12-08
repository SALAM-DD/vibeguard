import type { DeveloperType, PersonaId } from "@/lib/types";

export interface Persona {
  id: PersonaId;
  label: string;
  shortLabel: string;
  apiValue: DeveloperType;
  description: string;
}

export const PERSONAS: Persona[] = [
  {
    id: "vibe",
    label: "Vibe Coder",
    shortLabel: "Vibe",
    apiValue: "vibe",
    description: "Plain-English findings and fixes",
  },
  {
    id: "fullstack",
    label: "Full-Stack Dev",
    shortLabel: "Full-Stack",
    apiValue: "backend",
    description: "Server, data, and client boundaries",
  },
  {
    id: "agent",
    label: "AI Agent (JSON View)",
    shortLabel: "Agent",
    apiValue: "agent",
    description: "Raw machine-readable response",
  },
];

export const PERSONA_BY_ID = Object.fromEntries(
  PERSONAS.map((persona) => [persona.id, persona]),
) as Record<PersonaId, Persona>;

export const LANGUAGES = [
  { value: "auto", label: "Auto-detect" },
  { value: "typescript", label: "TypeScript" },
  { value: "javascript", label: "JavaScript" },
  { value: "python", label: "Python" },
  { value: "php", label: "PHP" },
  { value: "java", label: "Java" },
  { value: "go", label: "Go" },
  { value: "rust", label: "Rust" },
  { value: "ruby", label: "Ruby" },
  { value: "csharp", label: "C#" },
  { value: "sql", label: "SQL" },
  { value: "other", label: "Other" },
];

export const CHECKS = [
  "Hardcoded keys",
  "SQL injection",
  "XSS",
  "Missing auth",
  "Vulnerable deps",
  "Slopsquatting",
  "Security headers",
  ".env exposure",
];

export const URL_EXAMPLES = ["https://example.com", "http://localhost:3000"];
