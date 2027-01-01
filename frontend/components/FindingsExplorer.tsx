"use client";
import { useMemo, useState } from "react";
import type { Category, Finding, Severity } from "@/lib/api";
import RemediationDiff from "./RemediationDiff";
import SeverityBadge, { SEVERITIES, SEV_STYLE } from "./SeverityBadge";

const CATS: { id: Category | "all"; label: string }[] = [
  { id: "all", label: "All areas" }, { id: "edge_headers", label: "Edge & Headers" },
  { id: "client_bundle", label: "Client Bundle" }, { id: "api_database", label: "API & Database" },
];

export default function FindingsExplorer({ findings }: { findings: Finding[] }) {
  const [sev, setSev] = useState<Set<Severity>>(new Set());
  const [cat, setCat] = useState<Category | "all">("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])) as Record<Severity, number>, [findings]);
  const shown = useMemo(() => findings
    .filter((f) => (sev.size === 0 || sev.has(f.severity)) && (cat === "all" || f.category === cat)
      && (!q || `${f.title} ${f.rule_id} ${f.location} ${f.evidence}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)), [findings, sev, cat, q]);

  const toggle = (s: Severity) => setSev((p) => { const n = new Set(p); n.has(s) ? n.delete(s) : n.add(s); return n; });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {SEVERITIES.map((s) => (
          <button key={s} onClick={() => toggle(s)} aria-pressed={sev.has(s)}
            className={`rounded-full px-3 py-1 text-xs font-medium ring-1 ${SEV_STYLE[s]} ${sev.has(s) ? "ring-2" : "opacity-70"}`}>{s} {counts[s]}</button>
        ))}
        <select value={cat} onChange={(e) => setCat(e.target.value as Category | "all")} className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs">
          {CATS.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
        </select>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search findings" className="min-w-[10rem] flex-1 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs" />
      </div>
      {shown.length === 0 && <p className="py-6 text-center text-sm text-slate-500">No findings match.</p>}
      <ul className="space-y-2">
        {shown.map((f) => (
          <li key={f.fingerprint} className="rounded-lg border border-slate-800 bg-slate-900/60">
            <button onClick={() => setOpen(open === f.fingerprint ? null : f.fingerprint)} className="flex w-full items-center gap-3 p-3 text-left">
              <SeverityBadge severity={f.severity} />
              <span className="flex-1 text-sm">{f.title}</span>
              <code className="hidden text-xs text-slate-500 sm:block">{f.location}</code>
            </button>
            {open === f.fingerprint && (
              <div className="space-y-3 border-t border-slate-800 p-3 text-sm">
                <p className="text-xs text-slate-400">Rule <code>{f.rule_id}</code> · Location <code>{f.location}</code></p>
                {f.evidence && <div><div className="mb-1 text-xs uppercase text-slate-500">Live evidence</div><pre className="overflow-auto whitespace-pre-wrap rounded bg-slate-950 p-2 font-mono text-xs">{f.evidence}</pre></div>}
                {f.description && <p className="text-slate-300">{f.description}</p>}
                {f.remediation ? <RemediationDiff fix={f.remediation} /> : <p className="text-xs text-slate-500">No automatic patch for this finding.</p>}
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
