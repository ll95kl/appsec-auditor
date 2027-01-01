"use client";
import { useState } from "react";
import type { Challenge } from "@/lib/api";

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" onClick={async () => { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}
      className="rounded border border-slate-600 px-2 py-0.5 text-xs hover:bg-slate-800">{done ? "Copied" : "Copy"}</button>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="mb-1 text-xs uppercase tracking-wide text-slate-400">{label}</div>
      <div className="flex items-center gap-2"><code className="flex-1 break-all rounded bg-slate-900 px-2 py-1 font-mono text-xs">{value}</code><Copy text={value} /></div>
    </div>
  );
}

export default function VerificationPanel({ challenge, polling, onResume }:
  { challenge: Challenge; polling: boolean; onResume: () => void }) {
  return (
    <div className="space-y-3 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4">
      <div>
        <h3 className="text-sm font-semibold text-amber-200">Prove you own {challenge.host}</h3>
        <p className="text-xs text-slate-400">One time only. Add either record below; the scan starts automatically once it is detected.</p>
      </div>
      <div className="space-y-3">
        <p className="text-xs font-medium text-slate-300">Option A: DNS TXT record</p>
        <Row label="Name" value={challenge.dns_txt.name} />
        <Row label="Value" value={challenge.dns_txt.value} />
        <p className="pt-1 text-xs font-medium text-slate-300">Option B: well-known file</p>
        <Row label="Serve at" value={challenge.well_known.url} />
        <Row label="File content" value={challenge.well_known.content} />
      </div>
      {polling ? (
        <p role="status" className="flex items-center gap-2 text-xs text-amber-200">
          <span className="h-3 w-3 animate-spin rounded-full border-2 border-amber-400 border-t-transparent" />
          Checking every 3 seconds. DNS changes can take a few minutes.
        </p>
      ) : (
        <button onClick={onResume} className="rounded-md bg-amber-500 px-3 py-1.5 text-sm font-medium text-slate-950 hover:bg-amber-400">Resume checking</button>
      )}
    </div>
  );
}
