import type {
  ApiErrorCode,
  InstalledDependency,
  ParseWarning,
  SupportedLockfileVersion,
} from "@supply-chain-scan/shared";

type JsonObject = Record<string, unknown>;

type LockfileErrorCode = Extract<
  ApiErrorCode,
  "INVALID_JSON" | "INVALID_LOCKFILE" | "UNSUPPORTED_LOCKFILE_VERSION"
>;

export interface ParsedPackageLock {
  lockfileVersion: SupportedLockfileVersion;
  dependencies: InstalledDependency[];
  installationCount: number;
  warnings: ParseWarning[];
}

export class PackageLockParseError extends Error {
  constructor(
    public readonly code: LockfileErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "PackageLockParseError";
  }
}

function isJsonObject(value: unknown): value is JsonObject {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function getPackageName(
  packagePath: string,
  packageEntry: JsonObject,
): string | null {
  /*
   * Workspace package entries may contain their own name.
   * Normal npm dependency entries usually require deriving the
   * name from their node_modules path.
   */
  if (
    typeof packageEntry.name === "string" &&
    packageEntry.name.trim().length > 0
  ) {
    return packageEntry.name.trim();
  }

  const normalizedPath = packagePath.replaceAll("\\", "/");
  const nodeModulesMarker = "node_modules/";
  const markerIndex =
    normalizedPath.lastIndexOf(nodeModulesMarker);

  if (markerIndex === -1) {
    return null;
  }

  const packagePathAfterMarker = normalizedPath.slice(
    markerIndex + nodeModulesMarker.length,
  );

  const segments = packagePathAfterMarker
    .split("/")
    .filter(Boolean);

  if (segments.length === 0) {
    return null;
  }

  /*
   * Scoped packages occupy two path segments:
   * node_modules/@scope/package
   */
  if (segments[0]?.startsWith("@")) {
    return segments.length >= 2
      ? `${segments[0]}/${segments[1]}`
      : null;
  }

  return segments[0] ?? null;
}

export function parsePackageLock(
  rawContents: string,
): ParsedPackageLock {
  let parsedJson: unknown;

  try {
    // Remove a possible UTF-8 byte-order marker before parsing.
    parsedJson = JSON.parse(
      rawContents.replace(/^\uFEFF/, ""),
    );
  } catch {
    throw new PackageLockParseError(
      "INVALID_JSON",
      "The uploaded file does not contain valid JSON.",
    );
  }

  if (!isJsonObject(parsedJson)) {
    throw new PackageLockParseError(
      "INVALID_LOCKFILE",
      "The uploaded JSON must contain a package-lock object.",
    );
  }

  const lockfileVersion = parsedJson.lockfileVersion;

  if (lockfileVersion !== 2 && lockfileVersion !== 3) {
    if (typeof lockfileVersion === "number") {
      throw new PackageLockParseError(
        "UNSUPPORTED_LOCKFILE_VERSION",
        `Lockfile version ${lockfileVersion} is not supported. Please upload a lockfile v2 or v3.`,
      );
    }

    throw new PackageLockParseError(
      "INVALID_LOCKFILE",
      "The file is missing a valid lockfileVersion. Please upload an npm package-lock.json v2 or v3.",
    );
  }

  if (!isJsonObject(parsedJson.packages)) {
    throw new PackageLockParseError(
      "INVALID_LOCKFILE",
      "The file is missing the packages map required by package-lock.json v2 and v3.",
    );
  }

  /*
   * Querying the same name and exact version more than once would
   * waste OSV requests later. We therefore combine identical
   * name/version installations while retaining every install path.
   */
  const dependenciesByNameAndVersion = new Map<
    string,
    InstalledDependency
  >();

  const warnings: ParseWarning[] = [];
  let installationCount = 0;

  for (const [packagePath, packageEntry] of Object.entries(
    parsedJson.packages,
  )) {
    if (packagePath === "") {
      continue;
    }

    if (!isJsonObject(packageEntry)) {
      warnings.push({
        code: "INVALID_PACKAGE_ENTRY",
        message:
          "Skipped a package entry because it is not an object.",
        path: packagePath,
      });

      continue;
    }

    const normalizedPath =
      packagePath.replaceAll("\\", "/");

    if (
      packageEntry.link === true ||
      !normalizedPath.includes("node_modules/")
    ) {
      continue;
    }

    const name = getPackageName(
      normalizedPath,
      packageEntry,
    );

    if (!name) {
      warnings.push({
        code: "MISSING_PACKAGE_NAME",
        message:
          "Skipped a package entry because its name could not be determined.",
        path: packagePath,
      });
      continue;
    }

    const version = packageEntry.version;

    if (
      typeof version !== "string" ||
      version.trim().length === 0
    ) {
      warnings.push({
        code: "MISSING_PACKAGE_VERSION",
        message: `Skipped ${name} because it does not have an exact installed version.`,
        path: packagePath,
      });
      continue;
    }

    installationCount += 1;

    const normalizedVersion = version.trim();

    const key = JSON.stringify([
      name,
      normalizedVersion,
    ]);

    const existingDependency =
      dependenciesByNameAndVersion.get(key);

    if (existingDependency) {
      existingDependency.paths.push(normalizedPath);
      continue;
    }

    dependenciesByNameAndVersion.set(key, {
      name,
      version: normalizedVersion,
      paths: [normalizedPath],
    });
  }

  const dependencies = Array.from(
    dependenciesByNameAndVersion.values(),
  )
    .map((dependency) => ({
      ...dependency,

      paths: [...dependency.paths].sort(
        (left, right) =>
          left.localeCompare(right),
      ),
    }))
    .sort((left, right) => {
      const nameComparison =
        left.name.localeCompare(right.name);

      return nameComparison !== 0
        ? nameComparison
        : left.version.localeCompare(
            right.version,
          );
    });

  return {
    lockfileVersion,
    dependencies,
    installationCount,
    warnings,
  };
}