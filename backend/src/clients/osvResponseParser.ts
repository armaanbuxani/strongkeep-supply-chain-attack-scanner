import type {
  VulnerabilityMatch,
} from "@supply-chain-scan/shared";

export interface OsvBatchResult {
  vulns?: VulnerabilityMatch[];
  next_page_token?: string;
}

export interface OsvBatchResponse {
  results: OsvBatchResult[];
}

export interface OsvSeverity {
  type: string;
  score: string;
}

export interface OsvReference {
  type: string;
  url: string;
}

export interface OsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type: string;
  events: OsvRangeEvent[];
}

export interface OsvAffectedPackage {
  package: {
    ecosystem: string;
    name: string;
    purl?: string;
  };
  severity?: OsvSeverity[];
  ranges?: OsvRange[];
  ecosystem_specific?: unknown;
  database_specific?: unknown;
}

export interface OsvVulnerabilityRecord {
  id: string;
  modified: string;
  summary?: string;
  aliases?: string[];
  severity?: OsvSeverity[];
  references?: OsvReference[];
  affected?: OsvAffectedPackage[];
  database_specific?: unknown;
}

export class OsvResponseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OsvResponseError";
  }
}

function isRecord(
  value: unknown,
): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function isVulnerabilityMatch(
  value: unknown,
): value is VulnerabilityMatch {
  return (
    isRecord(value) &&
    typeof value.id === "string" &&
    typeof value.modified === "string"
  );
}

export function parseBatchResponse(
  value: unknown,
  expectedResultCount: number,
): OsvBatchResponse {
  if (
    !isRecord(value) ||
    !Array.isArray(value.results)
  ) {
    throw new OsvResponseError(
      "OSV returned a response without a results array.",
    );
  }

  if (value.results.length !== expectedResultCount) {
    throw new OsvResponseError(
      "OSV returned a different number of results than queries.",
    );
  }

  const results = value.results.map(
    (result, index): OsvBatchResult => {
      if (!isRecord(result)) {
        throw new OsvResponseError(
          `OSV result ${index} is not an object.`,
        );
      }

      const vulns = result.vulns;
      const nextPageToken = result.next_page_token;

      if (
        vulns !== undefined &&
        (!Array.isArray(vulns) ||
          !vulns.every(isVulnerabilityMatch))
      ) {
        throw new OsvResponseError(
          `OSV result ${index} contains invalid vulnerability matches.`,
        );
      }

      if (
        nextPageToken !== undefined &&
        typeof nextPageToken !== "string"
      ) {
        throw new OsvResponseError(
          `OSV result ${index} contains an invalid page token.`,
        );
      }

      return {
        ...(vulns === undefined ? {} : { vulns }),
        ...(nextPageToken === undefined
          ? {}
          : { next_page_token: nextPageToken }),
      };
    },
  );

  return { results };
}

function parseOptionalStringArray(
  value: unknown,
  fieldName: string,
): string[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (
    !Array.isArray(value) ||
    !value.every((item) => typeof item === "string")
  ) {
    throw new OsvResponseError(
      `OSV returned an invalid ${fieldName} field.`,
    );
  }

  return value;
}

function parseSeverityArray(
  value: unknown,
  fieldName: string,
): OsvSeverity[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    throw new OsvResponseError(
      `OSV returned an invalid ${fieldName} field.`,
    );
  }

  return value.map((item, index) => {
    if (
      !isRecord(item) ||
      typeof item.type !== "string" ||
      typeof item.score !== "string"
    ) {
      throw new OsvResponseError(
        `OSV returned an invalid ${fieldName}[${index}] entry.`,
      );
    }

    return {
      type: item.type,
      score: item.score,
    };
  });
}

function parseReferences(
  value: unknown,
): OsvReference[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    throw new OsvResponseError(
      "OSV returned an invalid references field.",
    );
  }

  return value.map((item, index) => {
    if (
      !isRecord(item) ||
      typeof item.type !== "string" ||
      typeof item.url !== "string"
    ) {
      throw new OsvResponseError(
        `OSV returned an invalid references[${index}] entry.`,
      );
    }

    return {
      type: item.type,
      url: item.url,
    };
  });
}

function parseRangeEvents(
  value: unknown,
  fieldName: string,
): OsvRangeEvent[] {
  if (!Array.isArray(value)) {
    throw new OsvResponseError(
      `OSV returned an invalid ${fieldName} field.`,
    );
  }

  return value.map((item, index) => {
    if (!isRecord(item)) {
      throw new OsvResponseError(
        `OSV returned an invalid ${fieldName}[${index}] entry.`,
      );
    }

    const event: OsvRangeEvent = {};

    for (const key of [
      "introduced",
      "fixed",
      "last_affected",
      "limit",
    ] as const) {
      const eventValue = item[key];

      if (
        eventValue !== undefined &&
        typeof eventValue !== "string"
      ) {
        throw new OsvResponseError(
          `OSV returned an invalid ${fieldName}[${index}].${key} value.`,
        );
      }

      if (eventValue !== undefined) {
        event[key] = eventValue;
      }
    }

    return event;
  });
}

function parseRanges(
  value: unknown,
  fieldName: string,
): OsvRange[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    throw new OsvResponseError(
      `OSV returned an invalid ${fieldName} field.`,
    );
  }

  return value.map((item, index) => {
    if (
      !isRecord(item) ||
      typeof item.type !== "string"
    ) {
      throw new OsvResponseError(
        `OSV returned an invalid ${fieldName}[${index}] entry.`,
      );
    }

    return {
      type: item.type,
      events: parseRangeEvents(
        item.events,
        `${fieldName}[${index}].events`,
      ),
    };
  });
}

function parseAffectedPackages(
  value: unknown,
): OsvAffectedPackage[] | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (!Array.isArray(value)) {
    throw new OsvResponseError(
      "OSV returned an invalid affected field.",
    );
  }

  return value.map((item, index) => {
    if (
      !isRecord(item) ||
      !isRecord(item.package) ||
      typeof item.package.ecosystem !== "string" ||
      typeof item.package.name !== "string"
    ) {
      throw new OsvResponseError(
        `OSV returned an invalid affected[${index}] entry.`,
      );
    }

    const purl = item.package.purl;

    if (
      purl !== undefined &&
      typeof purl !== "string"
    ) {
      throw new OsvResponseError(
        `OSV returned an invalid affected[${index}].package.purl field.`,
      );
    }

    return {
      package: {
        ecosystem: item.package.ecosystem,
        name: item.package.name,
        ...(purl === undefined ? {} : { purl }),
      },
      ...(item.severity === undefined
        ? {}
        : {
            severity: parseSeverityArray(
              item.severity,
              `affected[${index}].severity`,
            ),
          }),
      ...(item.ranges === undefined
        ? {}
        : {
            ranges: parseRanges(
              item.ranges,
              `affected[${index}].ranges`,
            ),
          }),
      ...(item.ecosystem_specific === undefined
        ? {}
        : {
            ecosystem_specific:
              item.ecosystem_specific,
          }),
      ...(item.database_specific === undefined
        ? {}
        : {
            database_specific:
              item.database_specific,
          }),
    };
  });
}

export function parseVulnerabilityRecord(
  value: unknown,
  requestedId: string,
): OsvVulnerabilityRecord {
  if (
    !isRecord(value) ||
    typeof value.id !== "string" ||
    typeof value.modified !== "string"
  ) {
    throw new OsvResponseError(
      `OSV returned an invalid record for ${requestedId}.`,
    );
  }

  if (value.id !== requestedId) {
    throw new OsvResponseError(
      `OSV returned ${value.id} when ${requestedId} was requested.`,
    );
  }

  if (
    value.summary !== undefined &&
    typeof value.summary !== "string"
  ) {
    throw new OsvResponseError(
      `OSV returned an invalid summary for ${requestedId}.`,
    );
  }

  return {
    id: value.id,
    modified: value.modified,
    ...(value.summary === undefined
      ? {}
      : { summary: value.summary }),
    ...(value.aliases === undefined
      ? {}
      : {
          aliases: parseOptionalStringArray(
            value.aliases,
            "aliases",
          ),
        }),
    ...(value.severity === undefined
      ? {}
      : {
          severity: parseSeverityArray(
            value.severity,
            "severity",
          ),
        }),
    ...(value.references === undefined
      ? {}
      : { references: parseReferences(value.references) }),
    ...(value.affected === undefined
      ? {}
      : {
          affected: parseAffectedPackages(
            value.affected,
          ),
        }),
    ...(value.database_specific === undefined
      ? {}
      : {
          database_specific: value.database_specific,
        }),
  };
}