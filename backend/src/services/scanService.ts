import type {
  DependencyVulnerabilityMatch,
  InstalledDependency,
  OsvScanWarning,
  ScanCompletionStatus,
  ScanSummary,
} from "@supply-chain-scan/shared";

import {
  osvClient,
  type VulnerabilityQueryClient,
} from "../clients/osvClient.js";

export interface DependencyScanResult {
  completionStatus: ScanCompletionStatus;
  summary: ScanSummary;
  matches: DependencyVulnerabilityMatch[];
  warnings: OsvScanWarning[];
}

export class VulnerabilityScanUnavailableError extends Error {
  constructor() {
    super(
      "The vulnerability service is temporarily unavailable. Please try again.",
    );
    this.name = "VulnerabilityScanUnavailableError";
  }
}

export async function scanDependencies(
  dependencies: InstalledDependency[],
  client: VulnerabilityQueryClient = osvClient,
): Promise<DependencyScanResult> {
  if (dependencies.length === 0) {
    return {
      completionStatus: "complete",
      summary: {
        dependenciesScanned: 0,
        dependenciesUnchecked: 0,
        affectedPackages: 0,
        uniqueVulnerabilities: 0,
        findings: 0,
      },
      matches: [],
      warnings: [],
    };
  }

  const outcome =
    await client.queryDependencies(dependencies);

  if (
    outcome.results.length === 0 &&
    outcome.failedDependencies.length ===
      dependencies.length
  ) {
    throw new VulnerabilityScanUnavailableError();
  }

  const matches: DependencyVulnerabilityMatch[] =
    outcome.results
      .filter(
        ({ vulnerabilities }) =>
          vulnerabilities.length > 0,
      )
      .map(({ dependency, vulnerabilities }) => ({
        dependency,
        vulnerabilities,
      }));

  const uniqueVulnerabilityIds = new Set<string>();
  let findings = 0;

  for (const match of matches) {
    findings += match.vulnerabilities.length;

    for (const vulnerability of match.vulnerabilities) {
      uniqueVulnerabilityIds.add(vulnerability.id);
    }
  }

  const dependenciesUnchecked =
    outcome.failedDependencies.length;

  const completionStatus: ScanCompletionStatus =
    dependenciesUnchecked > 0
      ? "partial"
      : "complete";

  const warnings: OsvScanWarning[] =
    dependenciesUnchecked > 0
      ? [
          {
            code: "OSV_BATCH_FAILED",
            dependencyCount:
              dependenciesUnchecked,
            message: `OSV could not check ${dependenciesUnchecked} dependenc${
              dependenciesUnchecked === 1
                ? "y"
                : "ies"
            }. The results may be incomplete.`,
          },
        ]
      : [];

  return {
    completionStatus,
    summary: {
      dependenciesScanned:
        outcome.results.length,
      dependenciesUnchecked,
      affectedPackages: matches.length,
      uniqueVulnerabilities:
        uniqueVulnerabilityIds.size,
      findings,
    },
    matches,
    warnings,
  };
}