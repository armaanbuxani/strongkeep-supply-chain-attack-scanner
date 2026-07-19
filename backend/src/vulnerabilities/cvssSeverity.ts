import cvssCalculator from "ae-cvss-calculator";

import type {
  SeverityLevel,
  VulnerabilitySeverity,
} from "@supply-chain-scan/shared";

import type { OsvSeverity } from "../clients/osvResponseParser.js";

const { fromVector } = cvssCalculator;

const SUPPORTED_CVSS_TYPES = new Set([
  "CVSS_V2",
  "CVSS_V3",
  "CVSS_V4",
]);

interface ParsedCvssVector {
  getVectorName(): string;
  calculateScores(): {
    overall: number;
  };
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

function isParsedCvssVector(
  value: unknown,
): value is ParsedCvssVector {
  return (
    isRecord(value) &&
    typeof value.getVectorName === "function" &&
    typeof value.calculateScores === "function"
  );
}

function vectorNameMatchesType(
  vectorName: string,
  severityType: string,
): boolean {
  switch (severityType) {
    case "CVSS_V2":
      return vectorName === "CVSS:2.0";
    case "CVSS_V3":
      return (
        vectorName === "CVSS:3.0" ||
        vectorName === "CVSS:3.1"
      );
    case "CVSS_V4":
      return vectorName === "CVSS:4.0";
    default:
      return false;
  }
}

function severityLevelFromScore(
  score: number,
  severityType: string,
): SeverityLevel {
  if (score <= 0) {
    return "unknown";
  }

  // CVSS v2 has Low, Medium, and High bands only.
  if (severityType === "CVSS_V2") {
    if (score >= 7) {
      return "high";
    }

    if (score >= 4) {
      return "medium";
    }

    return "low";
  }

  if (score >= 9) {
    return "critical";
  }

  if (score >= 7) {
    return "high";
  }

  if (score >= 4) {
    return "medium";
  }

  return "low";
}

function calculateCvssScore(
  severity: OsvSeverity,
): number | null {
  const severityType = severity.type
    .trim()
    .toUpperCase();
  const vector = severity.score.trim();

  if (
    !SUPPORTED_CVSS_TYPES.has(severityType) ||
    vector.length === 0
  ) {
    return null;
  }

  try {
    const parsedVector: unknown = fromVector(vector);

    if (!isParsedCvssVector(parsedVector)) {
      return null;
    }

    if (
      !vectorNameMatchesType(
        parsedVector.getVectorName(),
        severityType,
      )
    ) {
      return null;
    }

    const score = parsedVector.calculateScores().overall;

    if (
      !Number.isFinite(score) ||
      score < 0 ||
      score > 10
    ) {
      return null;
    }

    return score;
  } catch {
    return null;
  }
}

export function normalizeCvssSeverity(
  severities: OsvSeverity[] | undefined,
): VulnerabilitySeverity | null {
  let strongest:
    | {
        numericScore: number;
        severity: VulnerabilitySeverity;
      }
    | null = null;

  for (const severity of severities ?? []) {
    const numericScore = calculateCvssScore(severity);

    if (numericScore === null) {
      continue;
    }

    const severityType = severity.type
      .trim()
      .toUpperCase();
    const normalized: VulnerabilitySeverity = {
      level: severityLevelFromScore(
        numericScore,
        severityType,
      ),
      source: severityType,
      score: severity.score.trim(),
    };

    if (
      strongest === null ||
      numericScore > strongest.numericScore
    ) {
      strongest = {
        numericScore,
        severity: normalized,
      };
    }
  }

  return strongest?.severity ?? null;
}
