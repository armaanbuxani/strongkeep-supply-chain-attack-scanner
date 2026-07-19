import type {
  DependencyVulnerabilityMatch,
  SeverityLevel,
  VulnerabilityDetail,
} from "@supply-chain-scan/shared";

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  unknown: 1,
};

function vulnerabilityRank(
  vulnerability: VulnerabilityDetail,
): number {
  if (vulnerability.status === "unavailable") {
    return 0;
  }

  return SEVERITY_RANK[vulnerability.severity.level];
}

export function sortVulnerabilities(
  vulnerabilities: VulnerabilityDetail[],
): VulnerabilityDetail[] {
  return vulnerabilities.slice().sort((left, right) => {
    return (
      vulnerabilityRank(right) -
        vulnerabilityRank(left) ||
      left.id.localeCompare(right.id)
    );
  });
}

export function getHighestSeverity(
  vulnerabilities: VulnerabilityDetail[],
): SeverityLevel {
  const availableVulnerabilities = vulnerabilities.filter(
    (vulnerability) =>
      vulnerability.status === "available",
  );

  if (availableVulnerabilities.length === 0) {
    return "unknown";
  }

  return availableVulnerabilities.reduce<SeverityLevel>(
    (highest, vulnerability) =>
      SEVERITY_RANK[vulnerability.severity.level] >
      SEVERITY_RANK[highest]
        ? vulnerability.severity.level
        : highest,
    "unknown",
  );
}

export function sortDependencyMatches(
  matches: DependencyVulnerabilityMatch[],
): DependencyVulnerabilityMatch[] {
  return matches
    .map((match) => ({
      ...match,
      vulnerabilities: sortVulnerabilities(
        match.vulnerabilities,
      ),
    }))
    .sort((left, right) => {
      const leftSeverity = getHighestSeverity(
        left.vulnerabilities,
      );
      const rightSeverity = getHighestSeverity(
        right.vulnerabilities,
      );

      return (
        SEVERITY_RANK[rightSeverity] -
          SEVERITY_RANK[leftSeverity] ||
        right.vulnerabilities.length -
          left.vulnerabilities.length ||
        left.dependency.name.localeCompare(
          right.dependency.name,
        ) ||
        left.dependency.version.localeCompare(
          right.dependency.version,
        )
      );
    });
}
