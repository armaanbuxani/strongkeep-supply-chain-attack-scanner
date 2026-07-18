import type {
  InstalledDependency,
  VulnerabilityMatch,
} from "@supply-chain-scan/shared";

const DEFAULT_BASE_URL = "https://api.osv.dev";
const DEFAULT_BATCH_SIZE = 100;
const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_RETRY_DELAYS_MS = [250, 750];
const MAX_PAGINATION_REQUESTS = 25;

const RETRYABLE_STATUS_CODES = new Set([
  408,
  429,
  500,
  502,
  503,
  504,
]);

type FetchImplementation = typeof fetch;
type SleepImplementation = (delayMs: number) => Promise<void>;

interface OsvBatchQuery {
  package: {
    ecosystem: "npm";
    name: string;
  };
  version: string;
  page_token?: string;
}

interface OsvBatchRequest {
  queries: OsvBatchQuery[];
}

interface OsvBatchResult {
  vulns?: VulnerabilityMatch[];
  next_page_token?: string;
}

interface OsvBatchResponse {
  results: OsvBatchResult[];
}

interface PendingQuery {
  originalIndex: number;
  query: OsvBatchQuery;
}

export interface OsvDependencyQueryResult {
  dependency: InstalledDependency;
  vulnerabilities: VulnerabilityMatch[];
}

export interface OsvQueryOutcome {
  results: OsvDependencyQueryResult[];
  failedDependencies: InstalledDependency[];
}

export interface VulnerabilityQueryClient {
  queryDependencies(
    dependencies: InstalledDependency[],
  ): Promise<OsvQueryOutcome>;
}

export interface OsvClientOptions {
  baseUrl?: string;
  batchSize?: number;
  timeoutMs?: number;
  retryDelaysMs?: number[];
  fetchImplementation?: FetchImplementation;
  sleepImplementation?: SleepImplementation;
  random?: () => number;
}

export class OsvClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OsvClientError";
  }
}

export class OsvResponseError extends OsvClientError {
  constructor(message: string) {
    super(message);
    this.name = "OsvResponseError";
  }
}

class OsvHttpError extends OsvClientError {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "OsvHttpError";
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

function parseBatchResponse(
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
          `OSV result ${index} contains invalid vulnerability references.`,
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

function chunkDependencies(
  dependencies: InstalledDependency[],
  batchSize: number,
): InstalledDependency[][] {
  const chunks: InstalledDependency[][] = [];

  for (
    let startIndex = 0;
    startIndex < dependencies.length;
    startIndex += batchSize
  ) {
    chunks.push(
      dependencies.slice(
        startIndex,
        startIndex + batchSize,
      ),
    );
  }

  return chunks;
}

function defaultSleep(delayMs: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, delayMs);
  });
}

export class OsvClient
  implements VulnerabilityQueryClient
{
  private readonly baseUrl: string;
  private readonly batchSize: number;
  private readonly timeoutMs: number;
  private readonly retryDelaysMs: number[];
  private readonly fetchImplementation: FetchImplementation;
  private readonly sleepImplementation: SleepImplementation;
  private readonly random: () => number;

  constructor(options: OsvClientOptions = {}) {
    this.baseUrl = (
      options.baseUrl ?? DEFAULT_BASE_URL
    ).replace(/\/$/, "");

    this.batchSize =
      options.batchSize ?? DEFAULT_BATCH_SIZE;

    this.timeoutMs =
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

    this.retryDelaysMs =
      options.retryDelaysMs ??
      DEFAULT_RETRY_DELAYS_MS;

    this.fetchImplementation =
      options.fetchImplementation ?? fetch;

    this.sleepImplementation =
      options.sleepImplementation ?? defaultSleep;

    this.random = options.random ?? Math.random;

    if (
      !Number.isInteger(this.batchSize) ||
      this.batchSize <= 0
    ) {
      throw new Error(
        "OSV batchSize must be a positive integer.",
      );
    }

    if (this.timeoutMs <= 0) {
      throw new Error(
        "OSV timeoutMs must be greater than zero.",
      );
    }
  }

  async queryDependencies(
    dependencies: InstalledDependency[],
  ): Promise<OsvQueryOutcome> {
    const results: OsvDependencyQueryResult[] = [];
    const failedDependencies: InstalledDependency[] = [];

    const chunks = chunkDependencies(
      dependencies,
      this.batchSize,
    );

    for (const chunk of chunks) {
      try {
        results.push(
          ...(await this.queryChunk(chunk)),
        );
      } catch (error) {
        console.warn(
          `OSV batch failed for ${chunk.length} dependencies.`,
          error,
        );

        failedDependencies.push(...chunk);
      }
    }

    return {
      results,
      failedDependencies,
    };
  }

  private async queryChunk(
    dependencies: InstalledDependency[],
  ): Promise<OsvDependencyQueryResult[]> {
    const vulnerabilitiesByDependency = dependencies.map(
      () => new Map<string, VulnerabilityMatch>(),
    );

    let pendingQueries: PendingQuery[] = dependencies.map(
      (dependency, originalIndex) => ({
        originalIndex,
        query: {
          package: {
            ecosystem: "npm",
            name: dependency.name,
          },
          version: dependency.version,
        },
      }),
    );

    let paginationRequestCount = 0;

    while (pendingQueries.length > 0) {
      paginationRequestCount += 1;

      if (
        paginationRequestCount >
        MAX_PAGINATION_REQUESTS
      ) {
        throw new OsvResponseError(
          "OSV returned too many pagination tokens.",
        );
      }

      const response = await this.postBatch(
        pendingQueries.map(({ query }) => query),
      );

      const nextQueries: PendingQuery[] = [];

      response.results.forEach((result, resultIndex) => {
        const pendingQuery =
          pendingQueries[resultIndex];

        if (!pendingQuery) {
          throw new OsvResponseError(
            "OSV response could not be mapped to its query.",
          );
        }

        const collectedVulnerabilities =
          vulnerabilitiesByDependency[
            pendingQuery.originalIndex
          ];

        if (!collectedVulnerabilities) {
          throw new OsvResponseError(
            "OSV response referenced an unknown dependency.",
          );
        }

        for (const vulnerability of result.vulns ?? []) {
          collectedVulnerabilities.set(
            vulnerability.id,
            vulnerability,
          );
        }

        if (result.next_page_token) {
          nextQueries.push({
            originalIndex:
              pendingQuery.originalIndex,
            query: {
              ...pendingQuery.query,
              page_token:
                result.next_page_token,
            },
          });
        }
      });

      pendingQueries = nextQueries;
    }

    return dependencies.map(
      (dependency, dependencyIndex) => ({
        dependency,
        vulnerabilities: Array.from(
          vulnerabilitiesByDependency[
            dependencyIndex
          ]?.values() ?? [],
        ).sort((left, right) =>
          left.id.localeCompare(right.id),
        ),
      }),
    );
  }

  private async postBatch(
    queries: OsvBatchQuery[],
  ): Promise<OsvBatchResponse> {
    const requestBody: OsvBatchRequest = {
      queries,
    };

    for (
      let attempt = 0;
      attempt <= this.retryDelaysMs.length;
      attempt += 1
    ) {
      try {
        const response = await this.fetchWithTimeout(
          `${this.baseUrl}/v1/querybatch`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify(requestBody),
          },
        );

        if (!response.ok) {
          throw new OsvHttpError(
            response.status,
            `OSV returned HTTP ${response.status}.`,
          );
        }

        const responseBody: unknown =
          await response.json();

        return parseBatchResponse(
          responseBody,
          queries.length,
        );
      } catch (error) {
        if (error instanceof OsvResponseError) {
          throw error;
        }

        const shouldRetry =
          this.shouldRetry(error) &&
          attempt < this.retryDelaysMs.length;

        if (!shouldRetry) {
          throw error instanceof OsvClientError
            ? error
            : new OsvClientError(
                error instanceof Error
                  ? error.message
                  : "OSV request failed.",
              );
        }

        const baseDelay =
          this.retryDelaysMs[attempt] ?? 0;

        const jitter = Math.floor(
          baseDelay * 0.2 * this.random(),
        );

        await this.sleepImplementation(
          baseDelay + jitter,
        );
      }
    }

    throw new OsvClientError(
      "OSV request failed after all retry attempts.",
    );
  }

  private async fetchWithTimeout(
    url: string,
    options: RequestInit,
  ): Promise<Response> {
    const controller = new AbortController();

    const timeout = setTimeout(() => {
      controller.abort();
    }, this.timeoutMs);

    try {
      return await this.fetchImplementation(url, {
        ...options,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }
  }

  private shouldRetry(error: unknown): boolean {
    if (error instanceof OsvHttpError) {
      return RETRYABLE_STATUS_CODES.has(
        error.status,
      );
    }

    return (
      error instanceof TypeError ||
      (error instanceof Error &&
        error.name === "AbortError")
    );
  }
}

export const osvClient = new OsvClient();