import type {
  DependencyVulnerabilityMatch,
} from "@supply-chain-scan/shared";

import {
  getHighestSeverity,
  sortVulnerabilities,
} from "../../utils/scanPresentation";
import SeverityBadge from "./SeverityBadge";
import VulnerabilityCard from "./VulnerabilityCard";

interface DependencyFindingGroupProps {
  match: DependencyVulnerabilityMatch;
}

function pluralize(
  count: number,
  singular: string,
  plural = `${singular}s`,
): string {
  return count === 1 ? singular : plural;
}

export default function DependencyFindingGroup({
  match,
}: DependencyFindingGroupProps) {
  const vulnerabilities = sortVulnerabilities(
    match.vulnerabilities,
  );
  const highestSeverity = getHighestSeverity(
    vulnerabilities,
  );

  return (
    <details className="group overflow-hidden rounded-xl border border-slate-800 bg-slate-950/60">
      <summary className="cursor-pointer list-none px-4 py-4 [&::-webkit-details-marker]:hidden">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <svg
                aria-hidden="true"
                className="h-4 w-4 shrink-0 text-slate-500 transition-transform group-open:rotate-90"
                fill="none"
                viewBox="0 0 24 24"
                stroke="currentColor"
                strokeWidth="2"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M9 5l7 7-7 7"
                />
              </svg>

              <h3 className="truncate font-semibold text-slate-100">
                {match.dependency.name}
              </h3>
            </div>

            <p className="mt-1 pl-6 font-mono text-sm text-slate-400">
              Installed version {match.dependency.version}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 pl-6 sm:justify-end sm:pl-0">
            <SeverityBadge level={highestSeverity} />
            <span className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs font-semibold text-slate-300">
              {vulnerabilities.length} {" "}
              {pluralize(
                vulnerabilities.length,
                "finding",
              )}
            </span>
          </div>
        </div>
      </summary>

      <div className="border-t border-slate-800 p-4">
        <div className="space-y-3">
          {vulnerabilities.map((vulnerability) => (
            <VulnerabilityCard
              key={vulnerability.id}
              installedVersion={match.dependency.version}
              vulnerability={vulnerability}
            />
          ))}
        </div>

        <details className="mt-4 text-sm text-slate-400">
          <summary className="cursor-pointer font-medium text-slate-300">
            Show install paths ({match.dependency.paths.length})
          </summary>
          <ul className="mt-2 space-y-1 text-xs text-slate-500">
            {match.dependency.paths.map((path) => (
              <li key={path}>
                <code>{path}</code>
              </li>
            ))}
          </ul>
        </details>
      </div>
    </details>
  );
}
