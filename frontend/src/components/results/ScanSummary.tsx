import type {
  ScanSummary as ScanSummaryData,
} from "@supply-chain-scan/shared";

interface ScanSummaryProps {
  summary: ScanSummaryData;
}

export default function ScanSummary({
  summary,
}: ScanSummaryProps) {
  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
        <p className="text-xs uppercase tracking-wider text-slate-500">
          Total findings
        </p>
        <p className="mt-2 text-2xl font-semibold text-white">
          {summary.findings}
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Dependency–vulnerability matches
        </p>
      </div>

      <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4">
        <p className="text-xs uppercase tracking-wider text-red-200/70">
          Critical vulnerabilities
        </p>
        <p className="mt-2 text-2xl font-semibold text-red-100">
          {summary.criticalVulnerabilities}
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
        <p className="text-xs uppercase tracking-wider text-slate-500">
          Affected packages
        </p>
        <p className="mt-2 text-2xl font-semibold text-white">
          {summary.affectedPackages}
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
        <p className="text-xs uppercase tracking-wider text-slate-500">
          Dependencies checked
        </p>
        <p className="mt-2 text-2xl font-semibold text-white">
          {summary.dependenciesScanned}
        </p>
      </div>
    </div>
  );
}
