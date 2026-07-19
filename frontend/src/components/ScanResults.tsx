import type {
  ParseWarning,
  ScanSuccessResponse,
  ScanWarning,
  SeverityLevel,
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

function severityClasses(
  level: SeverityLevel,
): string {
  switch (level) {
    case "critical":
      return "border-red-400/40 bg-red-500/15 text-red-200";
    case "high":
      return "border-orange-400/40 bg-orange-500/15 text-orange-200";
    case "medium":
      return "border-amber-400/40 bg-amber-500/15 text-amber-100";
    case "low":
      return "border-blue-400/40 bg-blue-500/15 text-blue-200";
    default:
      return "border-slate-600 bg-slate-800 text-slate-300";
  }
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
            Package findings
          </p>
          <p className="mt-2 text-2xl font-semibold text-white">
            {summary.findings}
          </p>
        </div>

        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4">
          <p className="text-xs uppercase tracking-wider text-red-200/70">
            Critical advisories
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

      {isPartial && (
        <div
          role="alert"
          className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100"
        >
          <p className="font-semibold">
            Partial vulnerability scan
          </p>

          <div className="mt-1 space-y-1 text-amber-200/80">
            {summary.dependenciesUnchecked > 0 && (
              <p>
                {summary.dependenciesUnchecked}{" "}
                {pluralize(
                  summary.dependenciesUnchecked,
                  "dependency",
                  "dependencies",
                )}{" "}
                could not be checked for vulnerabilities.
              </p>
            )}

            {summary.detailsUnavailable > 0 && (
              <p>
                Full details could not be retrieved for{" "}
                {summary.detailsUnavailable}{" "}
                {pluralize(
                  summary.detailsUnavailable,
                  "advisory",
                  "advisories",
                )}.
              </p>
            )}

            <p>
              The results below may be incomplete.
            </p>
          </div>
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
            {summary.uniqueVulnerabilities}{" "}
            {pluralize(
              summary.uniqueVulnerabilities,
              "unique advisory",
              "unique advisories",
            )}{" "}
            grouped by the exact installed package version.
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

                <div className="mt-4 space-y-3">
                  {match.vulnerabilities.map(
                    (vulnerability) => (
                      <div
                        key={vulnerability.id}
                        className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
                      >
                        {vulnerability.status ===
                        "unavailable" ? (
                          <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                            <div>
                              <a
                                className="font-mono text-sm text-cyan-300 underline decoration-slate-600 underline-offset-4 hover:text-cyan-200"
                                href={`https://osv.dev/vulnerability/${encodeURIComponent(
                                  vulnerability.id,
                                )}`}
                                target="_blank"
                                rel="noreferrer"
                              >
                                {vulnerability.id}
                              </a>
                              <p className="mt-2 text-sm text-amber-200">
                                Details temporarily unavailable.
                              </p>
                            </div>

                            <span className="self-start rounded-full border border-slate-600 bg-slate-800 px-3 py-1 text-xs font-semibold uppercase text-slate-300">
                              Unknown
                            </span>
                          </div>
                        ) : (
                          <>
                            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                              <div>
                                <a
                                  className="font-mono text-sm text-cyan-300 underline decoration-slate-600 underline-offset-4 hover:text-cyan-200"
                                  href={`https://osv.dev/vulnerability/${encodeURIComponent(
                                    vulnerability.id,
                                  )}`}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  {vulnerability.id}
                                </a>

                                <p className="mt-2 text-sm leading-6 text-slate-200">
                                  {vulnerability.summary ??
                                    "No summary provided by the advisory source."}
                                </p>
                              </div>

                              <span
                                className={`self-start rounded-full border px-3 py-1 text-xs font-semibold uppercase ${severityClasses(
                                  vulnerability.severity.level,
                                )}`}
                              >
                                {vulnerability.severity.level}
                              </span>
                            </div>

                            <div className="mt-4 grid gap-3 sm:grid-cols-2">
                              <div>
                                <p className="text-xs uppercase tracking-wider text-slate-500">
                                  Installed version
                                </p>
                                <p className="mt-1 font-mono text-sm text-slate-300">
                                  {match.dependency.version}
                                </p>
                              </div>

                              <div>
                                <p className="text-xs uppercase tracking-wider text-slate-500">
                                  Known fixed versions
                                </p>
                                {vulnerability.fixedVersions.length >
                                0 ? (
                                  <div className="mt-1 flex flex-wrap gap-2">
                                    {vulnerability.fixedVersions.map(
                                      (version) => (
                                        <code
                                          key={version}
                                          className="rounded bg-slate-800 px-2 py-1 text-xs text-emerald-200"
                                        >
                                          {version}
                                        </code>
                                      ),
                                    )}
                                  </div>
                                ) : (
                                  <p className="mt-1 text-sm text-slate-400">
                                    No fixed version listed
                                  </p>
                                )}
                              </div>
                            </div>

                            {vulnerability.severity.score && (
                              <div className="mt-4">
                                <p className="text-xs uppercase tracking-wider text-slate-500">
                                  Severity source
                                </p>
                                <p className="mt-1 break-all font-mono text-xs text-slate-400">
                                  {vulnerability.severity.source ??
                                    "OSV"}
                                  : {vulnerability.severity.score}
                                </p>
                              </div>
                            )}

                            {vulnerability.aliases.length > 0 && (
                              <div className="mt-4">
                                <p className="text-xs uppercase tracking-wider text-slate-500">
                                  Aliases
                                </p>
                                <div className="mt-2 flex flex-wrap gap-2">
                                  {vulnerability.aliases.map(
                                    (alias) => (
                                      <code
                                        key={alias}
                                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-300"
                                      >
                                        {alias}
                                      </code>
                                    ),
                                  )}
                                </div>
                              </div>
                            )}

                            {vulnerability.references.length > 0 && (
                              <details className="mt-4 text-sm">
                                <summary className="cursor-pointer font-medium text-slate-300">
                                  Show references ({vulnerability.references.length})
                                </summary>
                                <ul className="mt-2 space-y-2">
                                  {vulnerability.references.map(
                                    (reference) => (
                                      <li key={reference.url}>
                                        <a
                                          className="break-all text-cyan-300 underline decoration-slate-600 underline-offset-4 hover:text-cyan-200"
                                          href={reference.url}
                                          target="_blank"
                                          rel="noreferrer"
                                        >
                                          {reference.type}: {reference.url}
                                        </a>
                                      </li>
                                    ),
                                  )}
                                </ul>
                              </details>
                            )}
                          </>
                        )}
                      </div>
                    ),
                  )}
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