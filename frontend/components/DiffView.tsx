"use client";
import type { Finding, ReportDiff, ReportSummary } from "@/lib/api";
import Delta from "./Delta";
import SeverityBadge from "./SeverityBadge";

function Group({ title, tone, items }: { title: string; tone: string; items: Finding[] }) {
  return (
    <div className={`rounded-lg border p-3 ${tone}`}>
      <h3 className="mb-2 text-sm font-semibold">{title} ({items.length})</h3>
      {items.length === 0 ? <p className="text-xs text-slate-500">None</p> : (
        <ul className="space-y-1.5">
          {items.map((f) => (
            <li key={f.fingerprint} className="flex items-center gap-2 text-sm"><SeverityBadge severity={f.severity} /><span className="flex-1">{f.title}</span><code className="text-xs text-slate-500">{f.location}</code></li>
          ))}
        </ul>
      )}
    </div>
  );
}

export default function DiffView({ diff, candidates, currentId, onCompare }: {
  diff: ReportDiff | null; candidates: ReportSummary[]; currentId: string; onCompare: (previousId?: string) => void;
}) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-slate-400">Compare with</span>
        <select onChange={(e) => onCompare(e.target.value || undefined)} defaultValue="" className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs">
          <option value="">Previous run (same profile)</option>
          {candidates.filter((c) => c.scan_id !== currentId).map((c) => (
            <option key={c.scan_id} value={c.scan_id}>{c.profile} · {new Date(c.started_at).toLocaleString()}</option>
          ))}
        </select>
      </div>
      {!diff ? <p className="py-6 text-center text-sm text-slate-500">No earlier run of this target and profile to compare against. Run another scan to see drift.</p> : (
        <>
          <div className="flex flex-wrap items-center gap-3 rounded-lg bg-slate-900/60 p-3 text-sm">
            <span>{diff.summary}</span>
            {Object.entries(diff.score_delta).map(([k, v]) => <span key={k} className="text-xs text-slate-400">{k.replace("_", " ")} <Delta value={v} /></span>)}
          </div>
          {!diff.comparable && <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-200">These runs used different profiles, so resolved findings are not computed. Newer deep findings appear as New.</p>}
          <div className="grid gap-3 lg:grid-cols-2">
            <Group title="New" tone="border-red-500/40 bg-red-500/5" items={diff.new} />
            <Group title="Resolved" tone="border-emerald-500/40 bg-emerald-500/5" items={diff.resolved} />
          </div>
          {diff.severity_changed.length > 0 && (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3">
              <h3 className="mb-2 text-sm font-semibold">Severity changed ({diff.severity_changed.length})</h3>
              <ul className="space-y-1.5 text-sm">{diff.severity_changed.map((c) => (
                <li key={c.fingerprint} className="flex items-center gap-2"><SeverityBadge severity={c.from_severity} />→<SeverityBadge severity={c.to_severity} /><span>{c.title}</span></li>
              ))}</ul>
            </div>
          )}
          <p className="text-xs text-slate-500">{diff.unchanged.length} finding(s) unchanged.</p>
        </>
      )}
    </div>
  );
}
