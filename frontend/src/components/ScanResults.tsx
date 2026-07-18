import type {
  ParseWarning,
  ScanSuccessResponse,
  ScanWarning,
} from "@supply-chain-scan/shared";

import DependencyList from "./DependencyList";

interface ScanResultsProps {
  result: ScanSuccessResponse;
}

function isParseWarning(
  warning: ScanWarning,
): warning is ParseWarning {
  return "path" in warning;
}

function pluralize(
  count: number,
  singular: string,
  plural = `${singular}s`,
): string {
  return count === 1 ? singular : plural;
}

export default function ScanResults({
  result,
}: ScanResultsProps) {
  const { summary } = result.scan;
  const isPartial =
    result.scan.completionStatus === "partial";

  return (
    <section
      className="mt-6 space-y-4 text-left"
      aria-labelledby="scan-results-title"
    >
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-500">
            Dependencies checked
          </p>
          <p className="mt-2 text-2xl font-semibold text-white">
            {summary.dependenciesScanned}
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
            Unique advisories
          </p>
          <p className="mt-2 text-2xl font-semibold text-white">
            {summary.uniqueVulnerabilities}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
          <p className="text-xs uppercase tracking-wider text-slate-500">
            Package findings
          </p>
          <p className="mt-2 text-2xl font-semibold text-white">
            {summary.findings}
          </p>
        </div>
      </div>

      {isPartial && (
        <div
          role="alert"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100"
        >
          <p className="font-semibold">
            Partial vulnerability scan
          </p>
          <p className="mt-1 text-amber-200/80">
            {summary.dependenciesUnchecked}{" "}
            {pluralize(
              summary.dependenciesUnchecked,
              "dependency",
              "dependencies",
            )}{" "}
            could not be checked. Do not treat this result as a clean scan.
          </p>
        </div>
      )}

      {result.warnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100">
          <p className="font-medium">
            {result.warnings.length}{" "}
            {pluralize(
              result.warnings.length,
              "warning",
            )}
          </p>

          <ul className="mt-2 space-y-1 text-amber-200/80">
            {result.warnings.map(
              (warning, index) => (
                <li
                  key={`${warning.code}-${index}`}
                >
                  {warning.message}
                  {isParseWarning(warning) && (
                    <>
                      {" "}
                      <code>{warning.path}</code>
                    </>
                  )}
                </li>
              ),
            )}
          </ul>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
        <div className="border-b border-slate-800 px-4 py-3">
          <h2
            id="scan-results-title"
            className="font-semibold text-slate-100"
          >
            Vulnerability matches
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            Results are grouped by the exact installed package version.
          </p>
        </div>

        {result.matches.length === 0 ? (
          <div className="px-4 py-10 text-center">
            <p className="font-medium text-slate-200">
              {isPartial
                ? "No vulnerabilities found in the checked dependencies"
                : "No known vulnerabilities found"}
            </p>
            <p className="mt-1 text-sm text-slate-500">
              {isPartial
                ? "Some dependencies were not checked, so this result is incomplete."
                : "OSV returned no advisories for the installed package versions."}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {result.matches.map((match) => (
              <article
                key={`${match.dependency.name}@${match.dependency.version}`}
                className="p-4"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <h3 className="font-semibold text-slate-100">
                      {match.dependency.name}
                    </h3>
                    <p className="mt-1 font-mono text-sm text-slate-400">
                      Installed version {match.dependency.version}
                    </p>
                  </div>

                  <span className="self-start rounded-full border border-red-500/30 bg-red-500/10 px-3 py-1 text-xs font-semibold text-red-200">
                    {match.vulnerabilities.length}{" "}
                    {pluralize(
                      match.vulnerabilities.length,
                      "advisory",
                      "advisories",
                    )}
                  </span>
                </div>

                <div className="mt-4">
                  <p className="text-xs uppercase tracking-wider text-slate-500">
                    Advisory IDs
                  </p>
                  <ul className="mt-2 flex flex-wrap gap-2">
                    {match.vulnerabilities.map(
                      (vulnerability) => (
                        <li key={vulnerability.id}>
                          <a
                            className="inline-flex rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-cyan-300 transition hover:border-cyan-400 hover:text-cyan-200"
                            href={`https://osv.dev/vulnerability/${encodeURIComponent(
                              vulnerability.id,
                            )}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {vulnerability.id}
                          </a>
                        </li>
                      ),
                    )}
                  </ul>
                </div>

                <details className="mt-4 text-sm text-slate-400">
                  <summary className="cursor-pointer font-medium text-slate-300">
                    Show install paths
                  </summary>
                  <ul className="mt-2 space-y-1 text-xs text-slate-500">
                    {match.dependency.paths.map(
                      (path) => (
                        <li key={path}>
                          <code>{path}</code>
                        </li>
                      ),
                    )}
                  </ul>
                </details>
              </article>
            ))}
          </div>
        )}
      </div>

      <details className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
        <summary className="cursor-pointer px-4 py-3 font-semibold text-slate-200">
            Show all extracted dependencies ({result.dependencies.length})
        </summary>

        <div className="border-t border-slate-800">
            <DependencyList result={result} />
        </div>
      </details>
    </section>
  );
}