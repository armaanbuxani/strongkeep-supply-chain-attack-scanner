import semver from "semver";

import type {
  InstalledDependency,
} from "@supply-chain-scan/shared";

import type {
  OsvRange,
  OsvRangeEvent,
  OsvVulnerabilityRecord,
} from "../clients/osvResponseParser.js";

function eventVersion(
  event: OsvRangeEvent,
): string | null {
  return (
    event.introduced ??
    event.fixed ??
    event.last_affected ??
    event.limit ??
    null
  );
}

function isComparableEvent(
  event: OsvRangeEvent,
): boolean {
  const version = eventVersion(event)?.trim();

  if (!version) {
    return false;
  }

  if (
    event.introduced !== undefined &&
    version === "0"
  ) {
    return true;
  }

  if (
    event.limit !== undefined &&
    version === "*"
  ) {
    return true;
  }

  return semver.valid(version) !== null;
}

function isComparableRange(range: OsvRange): boolean {
  return (
    (range.type === "SEMVER" ||
      range.type === "ECOSYSTEM") &&
    range.events.length > 0 &&
    range.events.every(isComparableEvent)
  );
}

function compareEvents(
  left: OsvRangeEvent,
  right: OsvRangeEvent,
): number {
  const leftVersion = eventVersion(left)?.trim();
  const rightVersion = eventVersion(right)?.trim();

  if (leftVersion === rightVersion) {
    return 0;
  }

  if (leftVersion === "0") {
    return -1;
  }

  if (rightVersion === "0") {
    return 1;
  }

  if (leftVersion === "*") {
    return 1;
  }

  if (rightVersion === "*") {
    return -1;
  }

  return semver.compare(leftVersion!, rightVersion!);
}

function isAffectedByRange(
  range: OsvRange,
  version: string,
): boolean {
  let affected = false;

  for (const event of range.events
    .slice()
    .sort(compareEvents)) {
    const introduced = event.introduced?.trim();

    if (
      introduced !== undefined &&
      (introduced === "0" ||
        semver.gte(version, introduced))
    ) {
      affected = true;
      continue;
    }

    const fixed = event.fixed?.trim();

    if (
      fixed !== undefined &&
      semver.gte(version, fixed)
    ) {
      affected = false;
      continue;
    }

    const lastAffected =
      event.last_affected?.trim();

    if (
      lastAffected !== undefined &&
      semver.gt(version, lastAffected)
    ) {
      affected = false;
      continue;
    }

    const limit = event.limit?.trim();

    if (
      limit !== undefined &&
      limit !== "*" &&
      semver.gte(version, limit)
    ) {
      affected = false;
    }
  }

  return affected;
}

function comparableRangesForRecord(
  record: OsvVulnerabilityRecord,
  dependency: InstalledDependency,
): OsvRange[] {
  const ranges = (record.affected ?? [])
    .filter(
      (affected) =>
        affected.package.ecosystem.toLowerCase() ===
          "npm" &&
        affected.package.name === dependency.name,
    )
    .flatMap((affected) => affected.ranges ?? [])
    .filter(
      (range) =>
        range.type === "SEMVER" ||
        range.type === "ECOSYSTEM",
    );

  if (
    ranges.length === 0 ||
    ranges.some((range) => !isComparableRange(range))
  ) {
    return [];
  }

  return ranges;
}

export function findRecommendedFixedVersion(
  records: OsvVulnerabilityRecord[],
  dependency: InstalledDependency,
): string | null {
  if (!semver.valid(dependency.version)) {
    return null;
  }

  const comparableRecords = records
    .map((record) => ({
      ranges: comparableRangesForRecord(
        record,
        dependency,
      ),
    }))
    .filter(({ ranges }) => ranges.length > 0);

  if (comparableRecords.length === 0) {
    return null;
  }

  const candidates = Array.from(
    new Set(
      comparableRecords.flatMap(({ ranges }) =>
        ranges.flatMap((range) =>
          range.events
            .map((event) => event.fixed?.trim())
            .filter(
              (version): version is string =>
                typeof version === "string" &&
                version.length > 0 &&
                semver.valid(version) !== null &&
                semver.gt(
                  version,
                  dependency.version,
                ),
            ),
        ),
      ),
    ),
  ).sort(semver.compare);

  return (
    candidates.find((candidate) =>
      comparableRecords.every(({ ranges }) =>
        ranges.every(
          (range) =>
            !isAffectedByRange(range, candidate),
        ),
      ),
    ) ?? null
  );
}
