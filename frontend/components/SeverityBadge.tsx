import type { Severity } from "@/lib/api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-red-600/20 text-red-300 ring-red-500/40",
  high: "bg-orange-500/20 text-orange-300 ring-orange-500/40",
  medium: "bg-yellow-500/20 text-yellow-200 ring-yellow-500/40",
  low: "bg-sky-500/20 text-sky-300 ring-sky-500/40",
  info: "bg-slate-500/20 text-slate-300 ring-slate-500/40",
};

export default function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`inline-block rounded px-2 py-0.5 text-xs font-semibold uppercase ring-1 ${SEV_STYLE[severity]}`}>{severity}</span>;
}
