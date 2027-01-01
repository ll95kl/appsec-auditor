import type { ReportSummary } from "./api";

export interface HistoryRow extends ReportSummary { delta: number | null; prevId: string | null }

/** Newest first; delta = overall score change vs the previous run of the same target + profile. */
export function withDeltas(history: ReportSummary[]): HistoryRow[] {
  const sorted = [...history].sort((a, b) => a.started_at.localeCompare(b.started_at));
  const last = new Map<string, ReportSummary>();
  const rows = sorted.map((r) => {
    const key = `${r.target}|${r.profile}`;
    const prev = last.get(key);
    last.set(key, r);
    return { ...r, delta: prev ? (r.scores.overall ?? 0) - (prev.scores.overall ?? 0) : null, prevId: prev?.scan_id ?? null };
  });
  return rows.reverse();
}

export function download(name: string, content: string, mime: string) {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  URL.revokeObjectURL(url);
}
