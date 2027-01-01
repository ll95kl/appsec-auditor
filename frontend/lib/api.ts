/**
 * The ONLY module that talks to the FastAPI backend. Types mirror backend/models.py (schema 1.x).
 * setAuthTokenProvider() is an optional hook for sending a Bearer token.
 */
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Profile = "quick_headers" | "full_audit";
export type Category = "edge_headers" | "client_bundle" | "api_database";

export interface Remediation { summary: string; file: string; language: string; before: string; after: string }
export interface Finding {
  rule_id: string; title: string; severity: Severity; category: Category; location: string;
  evidence: string; description: string; remediation: Remediation | null; fingerprint: string;
}
export interface ScanReport {
  schema_version: string; scan_id: string; profile: Profile; target: string; target_mode: "verified" | "local" | "demo";
  verification_method: string; ownership_acknowledged: boolean;
  started_at: string; finished_at: string | null; categories_covered: Category[]; modules_run: string[];
  notes: string[]; findings: Finding[]; scores: Record<string, number>;
}
export interface ReportSummary {
  scan_id: string; target: string; profile: Profile; started_at: string;
  scores: Record<string, number>; counts: Record<Severity, number>;
}
export interface FindingChange { fingerprint: string; rule_id: string; title: string; from_severity: Severity; to_severity: Severity }
export interface ReportDiff {
  from_scan_id: string; to_scan_id: string; target: string; comparable: boolean;
  new: Finding[]; resolved: Finding[]; unchanged: Finding[]; severity_changed: FindingChange[];
  score_delta: Record<string, number>; summary: string;
}
export interface Challenge {
  host: string; token: string;
  dns_txt: { name: string; value: string };
  well_known: { url: string; content: string };
}
export interface VerifyResult { verified: boolean; method?: string; origin?: string; detail?: string }
export interface ProfileInfo { description: string; modules: string[] }
export type ExportFormat = "markdown" | "sarif" | "patches";
export interface ExportFile { filename: string; content: string; mime: string }

declare global {
  interface Window { __APPSEC_API_URL__?: string; __APPSEC_API_TOKEN__?: string }
}

/** Desktop shell injects window.__APPSEC_API_URL__ (dynamic loopback port) before the page loads. */
function baseUrl(): string {
  const injected = typeof window !== "undefined" ? window.__APPSEC_API_URL__ : undefined;
  return (injected ?? process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/$/, "");
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

type TokenProvider = () => string | null | Promise<string | null>;
let tokenProvider: TokenProvider | null = null;
export function setAuthTokenProvider(fn: TokenProvider | null) { tokenProvider = fn; }

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const injected = typeof window !== "undefined" ? window.__APPSEC_API_TOKEN__ : undefined;
  if (injected) headers["X-AppSec-Token"] = injected; // per-launch token from the desktop shell
  const token = tokenProvider ? await tokenProvider() : null;
  const BASE = baseUrl();
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { ...init, headers: { ...headers, ...(init.headers as Record<string, string>) }, cache: "no-store" });
  } catch {
    throw new ApiError(0, `Cannot reach the API at ${BASE}. Is the backend running and is CORS configured?`);
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j); } catch { /* keep statusText */ }
    throw new ApiError(res.status, detail);
  }
  return res;
}
const json = async <T,>(path: string, init?: RequestInit): Promise<T> => (await request(path, init)).json() as Promise<T>;
const post = <T,>(path: string, body: unknown) => json<T>(path, { method: "POST", body: JSON.stringify(body) });

export const api = {
  get baseUrl() { return baseUrl(); },
  profiles: () => json<Record<Profile, ProfileInfo>>("/profiles"),
  challenge: (url: string) => post<Challenge>("/verify/challenge", { url }),
  checkVerification: (url: string) => post<VerifyResult>("/verify/check", { url }),
  scan: (p: { url?: string; profile: Profile; demo?: boolean; acknowledged?: boolean }) => post<ScanReport>("/scan", p),
  listReports: (target?: string) => json<ReportSummary[]>(`/reports${target ? `?target=${encodeURIComponent(target)}` : ""}`),
  getReport: (id: string) => json<ScanReport>(`/reports/${id}`),
  diff: (id: string, previousId?: string) =>
    json<ReportDiff>(`/reports/${id}/diff${previousId ? `?previous_id=${previousId}` : ""}`),
  async exportReport(id: string, format: ExportFormat): Promise<ExportFile> {
    const res = await request(`/reports/${id}/export?format=${format}`);
    if (format === "markdown") return { filename: `audit-${id.slice(0, 8)}.md`, content: await res.text(), mime: "text/markdown" };
    const name = format === "sarif" ? `audit-${id.slice(0, 8)}.sarif.json` : `patches-${id.slice(0, 8)}.json`;
    return { filename: name, content: JSON.stringify(await res.json(), null, 2), mime: "application/json" };
  },
};
