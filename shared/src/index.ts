export type SupportedLockfileVersion = 2 | 3;

export interface InstalledDependency {
  name: string;
  version: string;
  paths: string[];
}

export type ParseWarningCode =
  | "INVALID_PACKAGE_ENTRY"
  | "MISSING_PACKAGE_NAME"
  | "MISSING_PACKAGE_VERSION";

export interface ParseWarning {
  code: ParseWarningCode;
  message: string;
  path: string;
}

export interface OsvScanWarning {
  code: "OSV_BATCH_FAILED";
  message: string;
  dependencyCount: number;
}

export type ScanWarning = ParseWarning | OsvScanWarning;

export interface VulnerabilityMatch {
  id: string;
  modified: string;
}

export interface DependencyVulnerabilityMatch {
  dependency: InstalledDependency;
  vulnerabilities: VulnerabilityMatch[];
}

export type ScanCompletionStatus = "complete" | "partial";

export interface ScanSummary {
  dependenciesScanned: number;
  dependenciesUnchecked: number;
  affectedPackages: number;
  uniqueVulnerabilities: number;
  findings: number;
}

export interface ScanSuccessResponse {
  message: string;

  file: {
    name: string;
    sizeBytes: number;
  };

  lockfile: {
    version: SupportedLockfileVersion;
    dependencyCount: number;
    installationCount: number;
  };

  scan: {
    completionStatus: ScanCompletionStatus;
    summary: ScanSummary;
  };

  dependencies: InstalledDependency[];
  matches: DependencyVulnerabilityMatch[];
  warnings: ScanWarning[];
}

export type ApiErrorCode =
  | "MISSING_FILE_NAME"
  | "INVALID_FILE_NAME"
  | "EMPTY_FILE"
  | "INVALID_JSON"
  | "INVALID_LOCKFILE"
  | "UNSUPPORTED_LOCKFILE_VERSION"
  | "PAYLOAD_TOO_LARGE"
  | "UNSUPPORTED_MEDIA_TYPE"
  | "OSV_UNAVAILABLE"
  | "INTERNAL_ERROR";

export interface ApiErrorResponse {
  error: {
    code: ApiErrorCode;
    message: string;
  };
}