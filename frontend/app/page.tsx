"use client";
import { useCallback, useEffect, useState } from "react";
import DiffView from "@/components/DiffView";
import FindingsExplorer from "@/components/FindingsExplorer";
import RunHistory from "@/components/RunHistory";
import ScanLauncher from "@/components/ScanLauncher";
import ScoreCards from "@/components/ScoreCards";
import { api, ApiError, ExportFormat, Profile, ProfileInfo, ReportDiff, ReportSummary, ScanReport } from "@/lib/api";
import { download } from "@/lib/history";

export default function Home() {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [diff, setDiff] = useState<ReportDiff | null>(null);
  const [history, setHistory] = useState<ReportSummary[]>([]);
  const [profiles, setProfiles] = useState<Record<Profile, ProfileInfo> | null>(null);
  const [online, setOnline] = useState<boolean | null>(null);
  const [tab, setTab] = useState<"findings" | "drift">("findings");
  const [showAll, setShowAll] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [apiBase, setApiBase] = useState("");

  const refreshHistory = useCallback(async () => { try { setHistory(await api.listReports()); } catch { /* offline banner covers it */ } }, []);

  useEffect(() => {
    setApiBase(api.baseUrl); // read after mount: the desktop shell injects it at runtime
    api.profiles().then((p) => { setProfiles(p); setOnline(true); }).catch(() => setOnline(false));
    refreshHistory();
  }, [refreshHistory]);

  const open = useCallback(async (r: ScanReport, previousId?: string) => {
    setReport(r); setDiff(null); setError(null);
    try { setDiff(await api.diff(r.scan_id, previousId)); }
    catch (e) { if (!(e instanceof ApiError && e.status === 404)) setError(e instanceof ApiError ? e.message : "Diff failed"); }
    refreshHistory();
  }, [refreshHistory]);

  const select = async (id: string) => {
    try { await open(await api.getReport(id)); setTab("findings"); } catch (e) { setError(e instanceof ApiError ? e.message : "Load failed"); }
  };

  const exportAs = async (f: ExportFormat) => {
    if (!report) return;
    try { const x = await api.exportReport(report.scan_id, f); download(x.filename, x.content, x.mime); }
    catch (e) { setError(e instanceof ApiError ? e.message : "Export failed"); }
  };

  const sameTarget = report ? history.filter((h) => h.target === report.target) : [];

  return (
    <main className="mx-auto max-w-7xl space-y-4 p-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Posture Auditor</h1>
          <p className="flex items-center gap-2 text-xs text-slate-400">
            <span className={`h-2 w-2 rounded-full ${online === null ? "bg-slate-500" : online ? "bg-emerald-400" : "bg-red-500"}`} />
            {online === false ? `API offline (${apiBase})` : `Connected to ${apiBase}`}
          </p>
        </div>
      </header>

      <div className="grid gap-4 lg:grid-cols-[18rem_1fr]">
        <div className="order-2 lg:order-1">
          <RunHistory history={history} activeId={report?.scan_id ?? null} target={report?.target ?? null}
            showAll={showAll} onToggleAll={() => setShowAll((v) => !v)} onSelect={select} />
        </div>

        <div className="order-1 space-y-4 lg:order-2">
          <ScanLauncher profiles={profiles} onComplete={(r) => { setShowAll(false); setTab("findings"); open(r); }} />
          {error && <p role="alert" className="rounded-md border border-red-500/40 bg-red-500/10 p-2 text-sm text-red-300">{error}</p>}

          {report && (
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="break-all text-lg font-semibold">{report.target}</h2>
                  <p className="text-xs text-slate-400">{report.profile} · {report.target_mode} · {new Date(report.started_at).toLocaleString()} · schema {report.schema_version}</p>
                </div>
                <div className="flex gap-2">
                  {(["markdown", "sarif", "patches"] as ExportFormat[]).map((f) => (
                    <button key={f} onClick={() => exportAs(f)} className="rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800">{f === "patches" ? "Patch bundle" : f === "sarif" ? "SARIF" : "Markdown"}</button>
                  ))}
                </div>
              </div>
              <ScoreCards report={report} diff={diff} />
              <div className="flex gap-1 border-b border-slate-800">
                {([["findings", `Findings (${report.findings.length})`], ["drift", "Drift vs previous"]] as const).map(([id, label]) => (
                  <button key={id} onClick={() => setTab(id)} className={`px-3 py-2 text-sm ${tab === id ? "border-b-2 border-emerald-400 text-white" : "text-slate-400"}`}>{label}</button>
                ))}
              </div>
              {tab === "findings" ? <FindingsExplorer findings={report.findings} /> :
                <DiffView diff={diff} candidates={sameTarget} currentId={report.scan_id} onCompare={(pid) => open(report, pid)} />}
              {report.notes.length > 0 && (
                <details className="text-xs text-slate-400"><summary className="cursor-pointer">Scan notes</summary>
                  <ul className="mt-2 list-disc space-y-1 pl-5">{report.notes.map((n, i) => <li key={i}>{n}</li>)}</ul></details>
              )}
            </section>
          )}
        </div>
      </div>
    </main>
  );
}
