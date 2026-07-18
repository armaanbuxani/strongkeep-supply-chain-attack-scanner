import type {
  ApiErrorResponse,
  InstalledDependency,
  ParseWarning,
  ScanSuccessResponse,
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

function isParseWarning(
  value: unknown,
): value is ParseWarning {
  return (
    isRecord(value) &&
    typeof value.code === "string" &&
    typeof value.message === "string" &&
    typeof value.path === "string"
  );
}

function isScanSuccessResponse(
  value: unknown,
): value is ScanSuccessResponse {
  if (
    !isRecord(value) ||
    !isRecord(value.file) ||
    !isRecord(value.lockfile) ||
    !Array.isArray(value.dependencies) ||
    !Array.isArray(value.warnings)
  ) {
    return false;
  }

  return (
    typeof value.message === "string" &&
    typeof value.file.name === "string" &&
    typeof value.file.sizeBytes === "number" &&
    (
      value.lockfile.version === 2 ||
      value.lockfile.version === 3
    ) &&
    typeof value.lockfile.dependencyCount ===
      "number" &&
    typeof value.lockfile.installationCount ===
      "number" &&
    value.dependencies.every(
      isInstalledDependency,
    ) &&
    value.warnings.every(isParseWarning)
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

  if (
    !isScanSuccessResponse(responseBody)
  ) {
    throw new Error(
      "The backend returned an unexpected response.",
    );
  }

  return responseBody;
}