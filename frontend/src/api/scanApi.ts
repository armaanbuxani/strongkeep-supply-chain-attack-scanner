import type {
  ApiErrorResponse,
  DependencyVulnerabilityMatch,
  InstalledDependency,
  ScanSuccessResponse,
  ScanWarning,
  SeverityLevel,
  VulnerabilityDetail,
  VulnerabilityLink,
  VulnerabilitySeverity,
  VulnerabilitySourceFix,
} from "@supply-chain-scan/shared";

function isRecord(
  value: unknown,
): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function isApiErrorResponse(
  value: unknown,
): value is ApiErrorResponse {
  return (
    isRecord(value) &&
    isRecord(value.error) &&
    typeof value.error.message === "string"
  );
}

function isInstalledDependency(
  value: unknown,
): value is InstalledDependency {
  return (
    isRecord(value) &&
    typeof value.name === "string" &&
    typeof value.version === "string" &&
    Array.isArray(value.paths) &&
    value.paths.every(
      (path) => typeof path === "string",
    )
  );
}

function isSeverityLevel(
  value: unknown,
): value is SeverityLevel {
  return (
    value === "critical" ||
    value === "high" ||
    value === "medium" ||
    value === "low" ||
    value === "unknown"
  );
}

function isVulnerabilitySeverity(
  value: unknown,
): value is VulnerabilitySeverity {
  return (
    isRecord(value) &&
    isSeverityLevel(value.level) &&
    (value.source === null ||
      typeof value.source === "string") &&
    (value.score === null ||
      typeof value.score === "string")
  );
}

function isVulnerabilityLink(
  value: unknown,
): value is VulnerabilityLink {
  return (
    isRecord(value) &&
    typeof value.type === "string" &&
    typeof value.url === "string"
  );
}

function isVulnerabilitySourceFix(
  value: unknown,
): value is VulnerabilitySourceFix {
  return (
    isRecord(value) &&
    typeof value.advisoryId === "string" &&
    Array.isArray(value.fixedVersions) &&
    value.fixedVersions.every(
      (version) => typeof version === "string",
    )
  );
}

function isVulnerabilityDetail(
  value: unknown,
): value is VulnerabilityDetail {
  if (
    !isRecord(value) ||
    typeof value.id !== "string" ||
    typeof value.modified !== "string"
  ) {
    return false;
  }

  if (value.status === "unavailable") {
    return true;
  }

  if (value.status !== "available") {
    return false;
  }

  return (
    (value.summary === null ||
      typeof value.summary === "string") &&
    Array.isArray(value.aliases) &&
    value.aliases.every(
      (alias) => typeof alias === "string",
    ) &&
    isVulnerabilitySeverity(value.severity) &&
    Array.isArray(value.references) &&
    value.references.every(isVulnerabilityLink) &&
    (value.recommendedFixedVersion === null ||
      typeof value.recommendedFixedVersion ===
        "string") &&
    Array.isArray(value.sourceFixes) &&
    value.sourceFixes.every(
      isVulnerabilitySourceFix,
    )
  );
}

function isDependencyVulnerabilityMatch(
  value: unknown,
): value is DependencyVulnerabilityMatch {
  return (
    isRecord(value) &&
    isInstalledDependency(value.dependency) &&
    Array.isArray(value.vulnerabilities) &&
    value.vulnerabilities.every(
      isVulnerabilityDetail,
    )
  );
}

function isScanWarning(
  value: unknown,
): value is ScanWarning {
  if (
    !isRecord(value) ||
    typeof value.code !== "string" ||
    typeof value.message !== "string"
  ) {
    return false;
  }

  if (value.code === "OSV_BATCH_FAILED") {
    return typeof value.dependencyCount === "number";
  }

  if (value.code === "OSV_DETAIL_FETCH_FAILED") {
    return (
      typeof value.vulnerabilityCount === "number"
    );
  }

  return typeof value.path === "string";
}

function isScanSuccessResponse(
  value: unknown,
): value is ScanSuccessResponse {
  if (
    !isRecord(value) ||
    !isRecord(value.file) ||
    !isRecord(value.lockfile) ||
    !isRecord(value.scan) ||
    !isRecord(value.scan.summary) ||
    !Array.isArray(value.dependencies) ||
    !Array.isArray(value.matches) ||
    !Array.isArray(value.warnings)
  ) {
    return false;
  }

  const summary = value.scan.summary;

  return (
    typeof value.message === "string" &&
    typeof value.file.name === "string" &&
    typeof value.file.sizeBytes === "number" &&
    (value.lockfile.version === 2 ||
      value.lockfile.version === 3) &&
    typeof value.lockfile.dependencyCount ===
      "number" &&
    typeof value.lockfile.installationCount ===
      "number" &&
    (value.scan.completionStatus === "complete" ||
      value.scan.completionStatus === "partial") &&
    typeof summary.dependenciesScanned ===
      "number" &&
    typeof summary.dependenciesUnchecked ===
      "number" &&
    typeof summary.affectedPackages === "number" &&
    typeof summary.uniqueVulnerabilities ===
      "number" &&
    typeof summary.criticalVulnerabilities ===
      "number" &&
    typeof summary.detailsUnavailable ===
      "number" &&
    typeof summary.findings === "number" &&
    value.dependencies.every(
      isInstalledDependency,
    ) &&
    value.matches.every(
      isDependencyVulnerabilityMatch,
    ) &&
    value.warnings.every(isScanWarning)
  );
}

export async function uploadPackageLock(
  fileName: string,
  fileContents: string,
): Promise<ScanSuccessResponse> {
  let response: Response;

  try {
    response = await fetch("/api/scan", {
      method: "POST",
      headers: {
        "Content-Type":
          "text/plain; charset=utf-8",
        "X-File-Name":
          encodeURIComponent(fileName),
      },
      body: fileContents,
    });
  } catch {
    throw new Error(
      "Could not reach the backend. Make sure both development servers are running.",
    );
  }

  const responseBody: unknown =
    await response.json().catch(() => null);

  if (!response.ok) {
    if (isApiErrorResponse(responseBody)) {
      throw new Error(
        responseBody.error.message,
      );
    }

    throw new Error(
      `Scan failed with status ${response.status}.`,
    );
  }

  if (!isScanSuccessResponse(responseBody)) {
    throw new Error(
      "The backend returned an unexpected response.",
    );
  }

  return responseBody;
}