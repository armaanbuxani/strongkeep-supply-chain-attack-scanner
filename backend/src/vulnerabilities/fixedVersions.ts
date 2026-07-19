import semver from "semver";

import type {
  OsvAffectedPackage,
  OsvRange,
  OsvRangeEvent,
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

function isComparableRange(
  range: OsvRange,
  installedVersion: string,
): boolean {
  if (
    range.type !== "SEMVER" &&
    range.type !== "ECOSYSTEM"
  ) {
    return false;
  }

  if (!semver.valid(installedVersion)) {
    return false;
  }

  return range.events.every((event) => {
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
  });
}

function isBeforeRangeLimit(
  range: OsvRange,
  installedVersion: string,
): boolean {
  const limits = range.events
    .map((event) => event.limit?.trim())
    .filter((limit): limit is string => Boolean(limit));

  if (limits.length === 0) {
    return true;
  }

  return limits.some(
    (limit) =>
      limit === "*" ||
      semver.lt(installedVersion, limit),
  );
}

function compareRangeEvents(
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

function fixedVersionForRange(
  range: OsvRange,
  installedVersion: string,
): string | null {
  if (
    !isComparableRange(range, installedVersion) ||
    !isBeforeRangeLimit(range, installedVersion)
  ) {
    return null;
  }

  const timeline = range.events
    .filter((event) => event.limit === undefined)
    .slice()
    .sort(compareRangeEvents);

  let vulnerable = false;

  for (const event of timeline) {
    const introduced = event.introduced?.trim();

    if (introduced !== undefined) {
      if (
        introduced === "0" ||
        semver.gte(installedVersion, introduced)
      ) {
        vulnerable = true;
      }

      continue;
    }

    const fixed = event.fixed?.trim();

    if (fixed !== undefined) {
      if (vulnerable && semver.lt(installedVersion, fixed)) {
        return fixed;
      }

      if (semver.gte(installedVersion, fixed)) {
        vulnerable = false;
      }

      continue;
    }

    const lastAffected = event.last_affected?.trim();

    if (lastAffected !== undefined) {
      if (
        vulnerable &&
        semver.lte(installedVersion, lastAffected)
      ) {
        return null;
      }

      if (semver.gt(installedVersion, lastAffected)) {
        vulnerable = false;
      }
    }
  }

  return null;
}

export function normalizeFixedVersions(
  affectedPackages: OsvAffectedPackage[],
  installedVersion: string,
): string[] {
  const fixedVersions = new Set<string>();

  for (const affected of affectedPackages) {
    for (const range of affected.ranges ?? []) {
      const fixedVersion = fixedVersionForRange(
        range,
        installedVersion,
      );

      if (fixedVersion) {
        fixedVersions.add(fixedVersion);
      }
    }
  }

  return Array.from(fixedVersions).sort((left, right) =>
    semver.compare(left, right),
  );
}
