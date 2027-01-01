"use client";
import { useState } from "react";
import type { Remediation } from "@/lib/api";

export default function RemediationDiff({ fix }: { fix: Remediation }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <p className="text-sm"><span className="font-medium text-emerald-300">Fix:</span> {fix.summary} <code className="text-xs text-slate-400">({fix.file})</code></p>
        <button onClick={async () => { await navigator.clipboard.writeText(fix.after); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
          className="shrink-0 rounded border border-slate-600 px-2 py-0.5 text-xs hover:bg-slate-800">{copied ? "Copied" : "Copy fix"}</button>
      </div>
      <div className="grid gap-2 md:grid-cols-2">
        <div><div className="mb-1 text-xs text-red-300">Before</div>
          <pre className="max-h-64 overflow-auto rounded bg-red-950/40 p-2 font-mono text-xs text-red-100">{fix.before || "(nothing configured)"}</pre></div>
        <div><div className="mb-1 text-xs text-emerald-300">After</div>
          <pre className="max-h-64 overflow-auto rounded bg-emerald-950/40 p-2 font-mono text-xs text-emerald-100">{fix.after}</pre></div>
      </div>
    </div>
  );
}
