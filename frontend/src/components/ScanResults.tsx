import type {
  ParseWarning,
  ScanSuccessResponse,
  ScanWarning,
} from "@supply-chain-scan/shared";

import { sortDependencyMatches } from "../utils/scanPresentation";
import DependencyList from "./DependencyList";
import DependencyFindingGroup from "./results/DependencyFindingGroup";
import ScanSummary from "./results/ScanSummary";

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
  const parseWarnings = result.warnings.filter(
    isParseWarning,
  );
  const sortedMatches = sortDependencyMatches(
    result.matches,
  );

  return (
    <section
      className="mt-6 space-y-4 text-left"
      aria-labelledby="scan-results-title"
    >
      <ScanSummary summary={summary} />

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
                {summary.dependenciesUnchecked} {" "}
                {pluralize(
                  summary.dependenciesUnchecked,
                  "dependency",
                  "dependencies",
                )} {" "}
                could not be checked for vulnerabilities.
              </p>
            )}

            {summary.detailsUnavailable > 0 && (
              <p>
                Full details could not be retrieved for {" "}
                {summary.detailsUnavailable} {" "}
                {pluralize(
                  summary.detailsUnavailable,
                  "vulnerability",
                  "vulnerabilities",
                )}.
              </p>
            )}

            <p>The results below may be incomplete.</p>
          </div>
        </div>
      )}

      {parseWarnings.length > 0 && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100">
          <p className="font-medium">
            {parseWarnings.length} lockfile {" "}
            {pluralize(
              parseWarnings.length,
              "warning",
            )}
          </p>

          <ul className="mt-2 space-y-1 text-amber-200/80">
            {parseWarnings.map((warning, index) => (
              <li key={`${warning.code}-${index}`}>
                {warning.message} <code>{warning.path}</code>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4 sm:p-5">
        <div>
          <h2
            id="scan-results-title"
            className="font-semibold text-slate-100"
          >
            Vulnerability findings
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            {summary.uniqueVulnerabilities} {" "}
            {pluralize(
              summary.uniqueVulnerabilities,
              "unique vulnerability",
              "unique vulnerabilities",
            )} {" "}
            grouped by the exact installed package version.
          </p>
        </div>

        {sortedMatches.length === 0 ? (
          <div className="py-10 text-center">
            <p className="font-medium text-slate-200">
              {isPartial
                ? "No vulnerabilities found in the checked dependencies"
                : "No known vulnerabilities found"}
            </p>
            <p className="mt-1 text-sm text-slate-500">
              {isPartial
                ? "Some dependencies were not checked, so this result is incomplete."
                : "OSV returned no vulnerabilities for the installed package versions."}
            </p>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            {sortedMatches.map((match) => (
              <DependencyFindingGroup
                key={`${match.dependency.name}@${match.dependency.version}`}
                match={match}
              />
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