import type {
  CodeScanPayload,
  LicenseInfo,
  PricingCatalog,
  ProjectScanPayload,
  ScanResult,
  UrlScanPayload,
} from "@/lib/types";

export const API_BASE = (
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"
).replace(/\/+$/, "");

export const MCP_MANIFEST_URL = `${API_BASE}/api/v1/mcp/manifest`;
export const API_DOCS_URL = `${API_BASE}/docs`;

const API_KEY_STORAGE = "vibeguard_api_key";

export function getApiKey(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(API_KEY_STORAGE);
}

export function setApiKey(key: string | null) {
  if (typeof window === "undefined") return;
  if (key && key.trim()) {
    window.localStorage.setItem(API_KEY_STORAGE, key.trim());
  } else {
    window.localStorage.removeItem(API_KEY_STORAGE);
  }
}

function authHeaders(): Record<string, string> {
  const key = getApiKey();
  return key ? { "X-API-Key": key } : {};
}

const REQUEST_TIMEOUT_MS = 90_000;

const API_PORT = (() => {
  try {
    return new URL(API_BASE).port || "8000";
  } catch {
    return "8000";
  }
})();

export class ScanApiError extends Error {
  status?: number;
  hint?: string;
  upgradeUrl?: string;

  constructor(
    message: string,
    options: { status?: number; hint?: string; upgradeUrl?: string } = {},
  ) {
    super(message);
    this.name = "ScanApiError";
    this.status = options.status;
    this.hint = options.hint;
    this.upgradeUrl = options.upgradeUrl;
  }
}

interface ApiErrorDetail {
  message?: string;
  hint?: string;
  upgradeUrl?: string;
}

function extractError(payload: unknown): ApiErrorDetail {
  if (!payload || typeof payload !== "object" || !("detail" in payload)) {
    return {};
  }
  const detail = (payload as { detail: unknown }).detail;
  if (typeof detail === "string") {
    return { message: detail };
  }
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (item && typeof item === "object" && "msg" in item) {
          return String((item as { msg: unknown }).msg);
        }
        return null;
      })
      .filter((message): message is string => Boolean(message));
    return { message: messages.length ? messages.join(" ") : undefined };
  }
  if (detail && typeof detail === "object") {
    const record = detail as Record<string, unknown>;
    return {
      message: record.message ? String(record.message) : undefined,
      hint: record.hint ? String(record.hint) : undefined,
      upgradeUrl: record.upgrade_url ? String(record.upgrade_url) : undefined,
    };
  }
  return {};
}

function throwForResponse(response: Response, payload: unknown): never {
  const detail = extractError(payload);
  const message =
    detail.message ??
    `The scanner returned HTTP ${response.status}. Check the backend logs for details.`;
  throw new ScanApiError(message, {
    status: response.status,
    hint: detail.hint,
    upgradeUrl: detail.upgradeUrl,
  });
}

async function readPayload(response: Response): Promise<unknown> {
  const raw = await response.text();
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function transportError(error: unknown): never {
  if (error instanceof ScanApiError) {
    throw error;
  }
  if (error instanceof Error && error.name === "AbortError") {
    throw new ScanApiError("The security audit timed out.", {
      hint: "Try a smaller snippet, or check that the scanned URL is reachable.",
    });
  }
  throw new ScanApiError("Could not reach the scanner API.", {
    hint: `Make sure the FastAPI server is running at ${API_BASE}. Start it with: cd backend && uvicorn main:app --reload --port ${API_PORT}`,
  });
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify(body),
      signal: controller.signal,
      cache: "no-store",
    });
    const payload = await readPayload(response);
    if (!response.ok) {
      throwForResponse(response, payload);
    }
    if (!payload) {
      throw new ScanApiError("The scanner returned an empty response.");
    }
    return payload as T;
  } catch (error) {
    transportError(error);
  } finally {
    clearTimeout(timer);
  }
}

async function getJson<T>(path: string, apiKey?: string): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      headers: {
        ...authHeaders(),
        ...(apiKey ? { "X-API-Key": apiKey } : {}),
      },
      signal: controller.signal,
      cache: "no-store",
    });
    const payload = await readPayload(response);
    if (!response.ok) {
      throwForResponse(response, payload);
    }
    if (!payload) {
      throw new ScanApiError("The scanner returned an empty response.");
    }
    return payload as T;
  } catch (error) {
    transportError(error);
  } finally {
    clearTimeout(timer);
  }
}

export function scanCode(payload: CodeScanPayload): Promise<ScanResult> {
  return postJson<ScanResult>("/api/v1/scan/code", payload);
}

export function scanUrl(payload: UrlScanPayload): Promise<ScanResult> {
  return postJson<ScanResult>("/api/v1/scan/url", payload);
}

export function scanProject(payload: ProjectScanPayload): Promise<ScanResult> {
  return postJson<ScanResult>("/api/v1/scan/project", payload);
}

export function fetchLicense(apiKey?: string): Promise<LicenseInfo> {
  return getJson<LicenseInfo>("/api/v1/license", apiKey);
}

export function fetchPricing(): Promise<PricingCatalog> {
  return getJson<PricingCatalog>("/api/v1/pricing");
}
