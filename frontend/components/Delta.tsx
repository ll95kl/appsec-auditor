export default function Delta({ value }: { value: number | null | undefined }) {
  if (value === null || value === undefined) return <span className="text-xs text-slate-500">first run</span>;
  const cls = value > 0 ? "text-emerald-400" : value < 0 ? "text-red-400" : "text-slate-400";
  return <span className={`text-xs font-semibold tabular-nums ${cls}`}>{value > 0 ? "+" : value < 0 ? "−" : "±"}{Math.abs(value)}</span>;
}
