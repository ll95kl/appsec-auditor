"use client";
import { useMemo } from "react";
import type { ReportSummary } from "@/lib/api";
import { withDeltas } from "@/lib/history";
import Delta from "./Delta";

export default function RunHistory({ history, activeId, target, showAll, onToggleAll, onSelect }: {
  history: ReportSummary[]; activeId: string | null; target: string | null; showAll: boolean;
  onToggleAll: () => void; onSelect: (id: string) => void;
}) {
  const rows = useMemo(() => withDeltas(target && !showAll ? history.filter((h) => h.target === target) : history), [history, target, showAll]);
  return (
    <aside className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-400">Run history</h2>
        {target && <button onClick={onToggleAll} className="text-xs text-slate-400 underline">{showAll ? "This target" : "All targets"}</button>}
      </div>
      {target && !showAll && <p className="truncate text-xs text-slate-500">{target}</p>}
      {rows.length === 0 && <p className="text-xs text-slate-500">No saved runs yet.</p>}
      <ul className="space-y-1.5">
        {rows.map((r) => (
          <li key={r.scan_id}>
            <button onClick={() => onSelect(r.scan_id)}
              className={`w-full rounded-lg border p-2 text-left ${r.scan_id === activeId ? "border-emerald-500 bg-emerald-500/10" : "border-slate-800 hover:border-slate-600"}`}>
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold tabular-nums">{r.scores.overall ?? "–"}<span className="text-xs font-normal text-slate-500">/100</span></span>
                <Delta value={r.delta} />
              </div>
              <div className="mt-0.5 flex items-center justify-between text-xs text-slate-400">
                <span>{r.profile}</span><span>{new Date(r.started_at).toLocaleString()}</span>
              </div>
              {(showAll || !target) && <div className="truncate text-xs text-slate-500">{r.target}</div>}
              <div className="mt-1 text-xs text-slate-500">C{r.counts.critical} H{r.counts.high} M{r.counts.medium} L{r.counts.low}</div>
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}
