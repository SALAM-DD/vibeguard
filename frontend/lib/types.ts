export type DeveloperType = "vibe" | "frontend" | "backend" | "agent";
export type PersonaId = "vibe" | "fullstack" | "agent";
export type Severity = "critical" | "high" | "medium";
export type SecurityGrade = "A" | "B" | "C" | "D" | "F";
export type ScanMode = "code" | "url" | "project";

export interface Vulnerability {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  cwe: string;
  owasp: string;
  line: number | null;
  evidence: string | null;
  explanation: string;
  remediation: string;
  file?: string | null;
  source?: string | null;
}

export interface ScanSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  score: number;
  headline: string;
}

export interface AIReview {
  verdict: string;
  architecture_notes: string[];
  priority_order: string[];
  simulated: boolean;
  model: string;
}

export interface SastMeta {
  available: Record<string, boolean>;
  notes: string[];
}

export interface LlmMeta {
  simulated: boolean;
  provider: string | null;
  model: string;
  reason?: string | null;
  hint?: string;
  additional_findings?: number;
}

export interface DependencyAdvisory {
  id: string;
  summary: string;
  severity: Severity;
  fixed: string[];
  aliases: string[];
}

export interface DependencyVulnerable {
  name: string;
  version: string | null;
  ecosystem: string;
  advisories: DependencyAdvisory[];
  manifest: string;
}

export interface DependencyMissing {
  name: string;
  version?: string | null;
  ecosystem: string;
  manifest: string;
}

export interface DependencyTyposquat {
  name: string;
  similar_to: string;
  ecosystem: string;
  manifest: string;
}

export interface DependencyPackage {
  name: string;
  version?: string | null;
  ecosystem: string;
  manifest: string;
  status: "ok" | "vulnerable" | "missing" | "typosquat" | "unchecked" | "unknown";
}

export interface DependencyReport {
  manifests: string[];
  packages_checked: number;
  offline: boolean;
  vulnerable: DependencyVulnerable[];
  hallucinated: DependencyMissing[];
  possible_typosquats: DependencyTyposquat[];
  packages: DependencyPackage[];
  errors: string[];
  note?: string;
}

export interface ScanPlanMeta {
  tier: "free" | "pro" | "team";
  label: string;
  scans_per_day: number;
  features: Record<string, boolean>;
  via: string;
}

export interface PlanUsage {
  via: string;
  limit_today: number;
  remaining_today: number;
  reset?: string;
}

export interface ScanMeta {
  language?: string;
  lines_scanned?: number;
  checks?: string[];
  truncated?: boolean;
  status_code?: number;
  requested_url?: string;
  missing_headers?: string[];
  env_check?: {
    url: string;
    status_code: number | null;
    accessible: boolean;
  };
  files_scanned?: number;
  files_skipped?: { path: string; reason: string }[];
  files_skipped_count?: number;
  languages?: string[];
  engines?: string[];
  sast?: SastMeta;
  llm?: LlmMeta;
  plan?: ScanPlanMeta;
  usage?: PlanUsage;
  dependency_summary?: {
    packages_checked: number;
    vulnerable: number;
    hallucinated: number;
    possible_typosquats: number;
    offline: boolean;
  };
  note?: string;
  [key: string]: unknown;
}

export interface ScannedFile {
  path: string;
  language: string;
  security_grade: SecurityGrade;
  score: number;
  summary: ScanSummary;
  vulnerabilities: Vulnerability[];
  lines_scanned: number;
  engines: string[];
}

export interface ScanResult {
  scan_id: string;
  scan_type: "code" | "url" | "project" | "dependencies";
  target: string;
  language: string | null;
  developer_type: DeveloperType;
  security_grade: SecurityGrade;
  score: number;
  summary: ScanSummary;
  vulnerabilities: Vulnerability[];
  ai_fix_prompt: string;
  ai_review: AIReview;
  generated_at: string;
  engine: string;
  meta: ScanMeta;
  files?: ScannedFile[];
  dependencies?: DependencyReport | null;
}

export interface CodeScanPayload {
  code: string;
  language: string;
  developer_type: DeveloperType;
}

export interface UrlScanPayload {
  url: string;
  developer_type: DeveloperType;
}

export interface ProjectFilePayload {
  path: string;
  content: string;
  language?: string;
}

export interface ProjectScanPayload {
  files: ProjectFilePayload[];
  project_name: string;
  developer_type: DeveloperType;
}

export interface LicenseInfo {
  valid: boolean;
  plan: ScanPlanMeta;
  limits: {
    tier: string;
    label: string;
    price_usd: number;
    scans_per_day: number;
    features: Record<string, boolean>;
  };
  usage: {
    limit_today: number;
    used_today: number;
    remaining_today: number;
  };
}

export interface PricingPlan {
  tier: "free" | "pro" | "team";
  label: string;
  price_usd: number;
  scans_per_day: number;
  features: Record<string, boolean>;
}

export interface PricingCatalog {
  currency: string;
  plans: PricingPlan[];
  checkout: { pro?: string; team?: string };
  upgrade_url: string;
  note?: string;
}
