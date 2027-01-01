import type { ReportDiff, ScanReport } from "@/lib/api";
import Delta from "./Delta";

const AREAS = [
  { key: "overall", label: "Overall" }, { key: "edge_headers", label: "Edge & Headers" },
  { key: "client_bundle", label: "Client Bundle" }, { key: "api_database", label: "API & Database" },
];
const tone = (n: number) => (n >= 80 ? "text-emerald-400" : n >= 50 ? "text-yellow-300" : "text-red-400");

export default function ScoreCards({ report, diff }: { report: ScanReport; diff: ReportDiff | null }) {
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {AREAS.map((a) => {
        const s = report.scores[a.key];
        return (
          <div key={a.key} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-xs uppercase tracking-wide text-slate-400">{a.label}</div>
            {s === undefined ? <div className="mt-2 text-sm text-slate-500">Not covered by this profile</div> : (
              <div className="mt-1 flex items-baseline gap-2">
                <span className={`text-3xl font-bold tabular-nums ${tone(s)}`}>{s}</span>
                <span className="text-xs text-slate-500">/100</span>
                {diff && <Delta value={diff.score_delta[a.key]} />}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
