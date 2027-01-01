"use client";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, Challenge, Profile, ProfileInfo, ScanReport, VerifyResult } from "@/lib/api";
import VerificationPanel from "./VerificationPanel";

type Mode = Profile | "demo";
const POLL_MS = 3000;
const MAX_POLLS = 200; // about 10 minutes, then the user resumes manually
const FALLBACK: Record<Profile, string> = {
  quick_headers: "HTTP headers, TLS hygiene, robots.txt / security.txt. No deep asset inspection.",
  full_audit: "All modules: edge, client bundles, API and Supabase surface.",
};
const message = (e: unknown) => (e instanceof ApiError ? e.message : "Unexpected error");

export default function ScanLauncher({ onComplete, profiles }: { onComplete: (r: ScanReport) => void; profiles: Record<Profile, ProfileInfo> | null }) {
  const [mode, setMode] = useState<Mode>("demo");
  const [demoProfile, setDemoProfile] = useState<Profile>("full_audit");
  const [url, setUrl] = useState("");
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [polling, setPolling] = useState(false);

  const reset = () => { setChallenge(null); setVerify(null); setError(null); setPolling(false); };
  const desc = (p: Profile) => profiles?.[p]?.description ?? FALLBACK[p];

  const scan = useCallback(async (p: Parameters<typeof api.scan>[0]) => {
    setBusy(true); setError(null);
    try { onComplete(await api.scan(p)); }
    catch (e) { setError(message(e)); }
    finally { setBusy(false); }
  }, [onComplete]);

  async function start() {
    reset();
    if (mode === "demo") return scan({ demo: true, profile: demoProfile });
    await scan({ url: url.trim(), profile: mode, acknowledged: ack });
  }

  // Auto-poll while the token is shown. Changing URL/mode or unchecking the box stops it.
  useEffect(() => {
    if (!polling || !ack || mode === "demo") return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    let count = 0;
    const tick = async () => {
      try {
        const v = await api.checkVerification(url.trim());
        if (cancelled) return;
        setVerify(v);
        if (v.verified) {
          setPolling(false); setChallenge(null);
          await scan({ url: url.trim(), profile: mode, acknowledged: true });
          return;
        }
      } catch { /* transient: keep polling */ }
      if (cancelled) return;
      if (++count >= MAX_POLLS) { setPolling(false); return; }
      timer = setTimeout(tick, POLL_MS); // next poll only after the previous one finished
    };
    timer = setTimeout(tick, POLL_MS);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [polling, ack, mode, url, scan]);

  const options: { id: Mode; label: string; sub: string }[] = [
    { id: "quick_headers", label: "Quick headers", sub: desc("quick_headers") },
    { id: "full_audit", label: "Full audit", sub: desc("full_audit") },
    { id: "demo", label: "Run demo target", sub: "Bundled intentionally vulnerable app. No external traffic." },
  ];

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-400">New scan</h2>
      <div className="grid gap-2 md:grid-cols-3">
        {options.map((o) => (
          <button key={o.id} onClick={() => { setMode(o.id); reset(); }} disabled={busy}
            className={`rounded-lg border p-3 text-left transition ${mode === o.id ? "border-emerald-500 bg-emerald-500/10" : "border-slate-700 hover:border-slate-500"}`}>
            <div className="text-sm font-medium">{o.label}</div>
            <div className="mt-1 text-xs text-slate-400">{o.sub}</div>
          </button>
        ))}
      </div>

      {mode === "demo" ? (
        <div className="flex items-center gap-2 text-sm">
          <span className="text-slate-400">Demo profile:</span>
          {(["quick_headers", "full_audit"] as Profile[]).map((p) => (
            <button key={p} onClick={() => setDemoProfile(p)}
              className={`rounded px-2 py-1 text-xs ${demoProfile === p ? "bg-slate-200 text-slate-900" : "bg-slate-800 text-slate-300"}`}>{p}</button>
          ))}
        </div>
      ) : (
        <>
          <input value={url} disabled={busy} onChange={(e) => { setUrl(e.target.value); setAck(false); reset(); }}
            placeholder="https://your-app.vercel.app or localhost:3000" inputMode="url"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-emerald-500" />
          <label className="flex items-start gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1 accent-emerald-500" />
            <span>I confirm that I own or have explicit authorization to audit this target and accept full legal responsibility.</span>
          </label>
        </>
      )}

      <button onClick={start} disabled={busy || (mode !== "demo" && (!url.trim() || !ack))}
        className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40">
        {busy ? "Working…" : mode === "demo" ? "Run demo scan" : "Start scan"}
      </button>
      {verify?.verified && <span className="ml-3 text-xs text-emerald-400">Authorized ({verify.method})</span>}

      {error && <p role="alert" className="rounded-md border border-red-500/40 bg-red-500/10 p-2 text-sm text-red-300">{error}</p>}
      {challenge && <VerificationPanel challenge={challenge} polling={polling && ack} onResume={() => { setError(null); setPolling(true); }} />}
    </section>
  );
}
