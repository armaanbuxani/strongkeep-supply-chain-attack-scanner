import {
  describe,
  expect,
  it,
  vi,
} from "vitest";

import type {
  InstalledDependency,
} from "@supply-chain-scan/shared";

import { OsvClient } from "../src/clients/osvClient.js";

type FetchFunction = (
  input: URL | RequestInfo,
  init?: RequestInit,
) => Promise<Response>;

const axiosDependency: InstalledDependency = {
  name: "axios",
  version: "0.21.1",
  paths: ["node_modules/axios"],
};

const lodashDependency: InstalledDependency = {
  name: "lodash",
  version: "4.17.11",
  paths: ["node_modules/lodash"],
};

function jsonResponse(
  body: unknown,
  status = 200,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
    },
  });
}

describe("OsvClient", () => {
  it("builds npm batch queries and maps results by index", async () => {
    const fetchMock = vi.fn<FetchFunction>(async () =>
        jsonResponse({
            results: [
            {
                vulns: [
                {
                    id: "GHSA-test-axios",
                    modified: "2026-01-01T00:00:00Z",
                },
                ],
            },
            {},
            ],
        }),
    );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      retryDelaysMs: [],
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
      lodashDependency,
    ]);

    expect(outcome.failedDependencies).toEqual([]);
    expect(outcome.results).toEqual([
      {
        dependency: axiosDependency,
        vulnerabilities: [
          {
            id: "GHSA-test-axios",
            modified: "2026-01-01T00:00:00Z",
          },
        ],
      },
      {
        dependency: lodashDependency,
        vulnerabilities: [],
      },
    ]);

    const requestBody = JSON.parse(
      String(fetchMock.mock.calls[0]?.[1]?.body),
    );

    expect(requestBody).toEqual({
      queries: [
        {
          package: {
            ecosystem: "npm",
            name: "axios",
          },
          version: "0.21.1",
        },
        {
          package: {
            ecosystem: "npm",
            name: "lodash",
          },
          version: "4.17.11",
        },
      ],
    });
  });

  it("follows query-specific page tokens and deduplicates advisory IDs", async () => {
    const fetchMock = vi
      .fn<FetchFunction>()
      .mockResolvedValueOnce(
        jsonResponse({
          results: [
            {
              vulns: [
                {
                  id: "GHSA-first",
                  modified: "2026-01-01T00:00:00Z",
                },
              ],
              next_page_token: "next-page",
            },
            {},
          ],
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          results: [
            {
              vulns: [
                {
                  id: "GHSA-first",
                  modified: "2026-01-01T00:00:00Z",
                },
                {
                  id: "GHSA-second",
                  modified: "2026-01-02T00:00:00Z",
                },
              ],
            },
          ],
        }),
      );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      retryDelaysMs: [],
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
      lodashDependency,
    ]);

    expect(fetchMock).toHaveBeenCalledTimes(2);

    const secondRequestBody = JSON.parse(
      String(fetchMock.mock.calls[1]?.[1]?.body),
    );

    expect(secondRequestBody).toEqual({
      queries: [
        {
          package: {
            ecosystem: "npm",
            name: "axios",
          },
          version: "0.21.1",
          page_token: "next-page",
        },
      ],
    });

    expect(
      outcome.results[0]?.vulnerabilities,
    ).toEqual([
      {
        id: "GHSA-first",
        modified: "2026-01-01T00:00:00Z",
      },
      {
        id: "GHSA-second",
        modified: "2026-01-02T00:00:00Z",
      },
    ]);
  });

  it("retries a temporary 503 response", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({}, 503),
      )
      .mockResolvedValueOnce(
        jsonResponse({ results: [{}] }),
      );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      retryDelaysMs: [0],
      sleepImplementation: async () => undefined,
      random: () => 0,
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
    ]);

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(outcome.failedDependencies).toEqual([]);
  });

  it("does not retry a permanent 400 response", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({}, 400),
    );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      retryDelaysMs: [0, 0],
      sleepImplementation: async () => undefined,
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
    ]);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(outcome.results).toEqual([]);
    expect(outcome.failedDependencies).toEqual([
      axiosDependency,
    ]);
  });

  it("marks a batch as failed when OSV returns the wrong result count", async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse({ results: [] }),
    );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      retryDelaysMs: [],
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
    ]);

    expect(outcome.results).toEqual([]);
    expect(outcome.failedDependencies).toEqual([
      axiosDependency,
    ]);
  });

  it("aborts a request that exceeds the configured timeout", async () => {
    const fetchMock = vi.fn(
      async (
        _input: URL | RequestInfo,
        init?: RequestInit,
      ) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            const error = new Error("aborted");
            error.name = "AbortError";
            reject(error);
          });
        }),
    );

    const client = new OsvClient({
      fetchImplementation:
        fetchMock as unknown as typeof fetch,
      timeoutMs: 5,
      retryDelaysMs: [],
    });

    const outcome = await client.queryDependencies([
      axiosDependency,
    ]);

    expect(outcome.results).toEqual([]);
    expect(outcome.failedDependencies).toEqual([
      axiosDependency,
    ]);
  });
});