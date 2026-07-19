import type {
  DependencyVulnerabilityMatch,
  InstalledDependency,
  OsvScanWarning,
  ScanCompletionStatus,
  ScanSummary,
  VulnerabilityDetail,
} from "@supply-chain-scan/shared";

import {
  osvClient,
  type VulnerabilityQueryClient,
} from "../clients/osvClient.js";
import type {
  OsvVulnerabilityRecord,
} from "../clients/osvResponseParser.js";
import { groupVulnerabilityRecords } from "../vulnerabilities/groupVulnerabilityRecords.js";
import { normalizeVulnerabilityGroup } from "../vulnerabilities/normalizeVulnerabilityGroup.js";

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

function createEmptySummary(): ScanSummary {
  return {
    dependenciesScanned: 0,
    dependenciesUnchecked: 0,
    affectedPackages: 0,
    uniqueVulnerabilities: 0,
    criticalVulnerabilities: 0,
    detailsUnavailable: 0,
    findings: 0,
  };
}

export async function scanDependencies(
  dependencies: InstalledDependency[],
  client: VulnerabilityQueryClient = osvClient,
): Promise<DependencyScanResult> {
  if (dependencies.length === 0) {
    return {
      completionStatus: "complete",
      summary: createEmptySummary(),
      matches: [],
      warnings: [],
    };
  }

  const queryOutcome =
    await client.queryDependencies(dependencies);

  if (
    queryOutcome.results.length === 0 &&
    queryOutcome.failedDependencies.length ===
      dependencies.length
  ) {
    throw new VulnerabilityScanUnavailableError();
  }

  const affectedQueryResults =
    queryOutcome.results.filter(
      ({ vulnerabilities }) =>
        vulnerabilities.length > 0,
    );

  const uniqueVulnerabilityIds = Array.from(
    new Set(
      affectedQueryResults.flatMap(({ vulnerabilities }) =>
        vulnerabilities.map(({ id }) => id),
      ),
    ),
  );

  const detailOutcome =
    uniqueVulnerabilityIds.length === 0
      ? {
          records: [] as OsvVulnerabilityRecord[],
          failedVulnerabilityIds: [] as string[],
        }
      : await client.getVulnerabilityDetails(
          uniqueVulnerabilityIds,
        );

  const {
    groupByIdentifier,
  } = groupVulnerabilityRecords(detailOutcome.records);

  const failedDetailIds = new Set(
    detailOutcome.failedVulnerabilityIds,
  );

  const representedGroupKeys = new Set<string>();
  const unavailableVulnerabilityIds = new Set<string>();
  const criticalGroupKeys = new Set<string>();

  const matches: DependencyVulnerabilityMatch[] =
    affectedQueryResults.map(
      ({ dependency, vulnerabilities }) => {
        const dependencyGroupKeys = new Set<string>();
        const dependencyUnavailableIds = new Set<string>();
        const details: VulnerabilityDetail[] = [];

        for (const vulnerability of vulnerabilities) {
          const group = groupByIdentifier.get(
            vulnerability.id,
          );

          if (!group) {
            failedDetailIds.add(vulnerability.id);
            unavailableVulnerabilityIds.add(
              vulnerability.id,
            );

            if (
              dependencyUnavailableIds.has(
                vulnerability.id,
              )
            ) {
              continue;
            }

            dependencyUnavailableIds.add(
              vulnerability.id,
            );
            details.push({
              status: "unavailable",
              id: vulnerability.id,
              modified: vulnerability.modified,
            });
            continue;
          }

          failedDetailIds.delete(vulnerability.id);

          if (dependencyGroupKeys.has(group.key)) {
            continue;
          }

          dependencyGroupKeys.add(group.key);
          representedGroupKeys.add(group.key);

          const detail = normalizeVulnerabilityGroup(
            group,
            dependency,
          );

          if (detail.severity.level === "critical") {
            criticalGroupKeys.add(group.key);
          }

          details.push(detail);
        }

        return {
          dependency,
          vulnerabilities: details,
        };
      },
    );

  const dependenciesUnchecked =
    queryOutcome.failedDependencies.length;
  const detailsUnavailable = failedDetailIds.size;

  const completionStatus: ScanCompletionStatus =
    dependenciesUnchecked > 0 ||
    detailsUnavailable > 0
      ? "partial"
      : "complete";

  const warnings: OsvScanWarning[] = [];

  if (dependenciesUnchecked > 0) {
    warnings.push({
      code: "OSV_BATCH_FAILED",
      dependencyCount: dependenciesUnchecked,
      message: `OSV could not check ${dependenciesUnchecked} dependenc${
        dependenciesUnchecked === 1 ? "y" : "ies"
      }. The results may be incomplete.`,
    });
  }

  if (detailsUnavailable > 0) {
    warnings.push({
      code: "OSV_DETAIL_FETCH_FAILED",
      vulnerabilityCount: detailsUnavailable,
      message: `Details could not be retrieved for ${detailsUnavailable} vulnerabilit${
        detailsUnavailable === 1 ? "y" : "ies"
      }. Matching advisory IDs are still shown.`,
    });
  }

  return {
    completionStatus,
    summary: {
      dependenciesScanned:
        queryOutcome.results.length,
      dependenciesUnchecked,
      affectedPackages: matches.length,
      uniqueVulnerabilities:
        representedGroupKeys.size +
        unavailableVulnerabilityIds.size,
      criticalVulnerabilities:
        criticalGroupKeys.size,
      detailsUnavailable,
      findings: matches.reduce(
        (total, match) =>
          total + match.vulnerabilities.length,
        0,
      ),
    },
    matches,
    warnings,
  };
}