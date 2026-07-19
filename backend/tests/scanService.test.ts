import {
  describe,
  expect,
  it,
} from "vitest";

import type {
  InstalledDependency,
} from "@supply-chain-scan/shared";

import type {
  VulnerabilityQueryClient,
} from "../src/clients/osvClient.js";
import {
  scanDependencies,
  VulnerabilityScanUnavailableError,
} from "../src/services/scanService.js";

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

const multiPathLodashDependency: InstalledDependency = {
  name: "lodash",
  version: "4.17.11",
  paths: [
    "node_modules/lodash",
    "node_modules/example/node_modules/lodash",
  ],
};

describe("scanDependencies", () => {
  it("fetches unique details once, maps them back to dependencies, and calculates counts", async () => {
    let requestedDetailIds: string[] = [];

    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [
            {
              dependency: axiosDependency,
              vulnerabilities: [
                {
                  id: "GHSA-shared",
                  modified: "2026-01-01T00:00:00Z",
                },
                {
                  id: "GHSA-axios-only",
                  modified: "2026-01-02T00:00:00Z",
                },
              ],
            },
            {
              dependency: lodashDependency,
              vulnerabilities: [
                {
                  id: "GHSA-shared",
                  modified: "2026-01-01T00:00:00Z",
                },
              ],
            },
          ],
          failedDependencies: [],
        };
      },

      async getVulnerabilityDetails(ids) {
        requestedDetailIds = ids;

        return {
          records: [
            {
              id: "GHSA-shared",
              modified: "2026-01-01T00:00:00Z",
              summary: "Shared vulnerability",
              database_specific: {
                severity: "CRITICAL",
              },
              affected: [
                {
                  package: {
                    ecosystem: "npm",
                    name: "axios",
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [
                        { introduced: "0" },
                        { fixed: "0.21.2" },
                      ],
                    },
                  ],
                },
                {
                  package: {
                    ecosystem: "npm",
                    name: "lodash",
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [
                        { introduced: "0" },
                        { fixed: "4.17.12" },
                      ],
                    },
                  ],
                },
              ],
            },
            {
              id: "GHSA-axios-only",
              modified: "2026-01-02T00:00:00Z",
              database_specific: {
                severity: "HIGH",
              },
              affected: [
                {
                  package: {
                    ecosystem: "npm",
                    name: "axios",
                  },
                },
              ],
            },
          ],
          failedVulnerabilityIds: [],
        };
      },
    };

    const result = await scanDependencies(
      [axiosDependency, lodashDependency],
      client,
    );

    expect(new Set(requestedDetailIds)).toEqual(
      new Set(["GHSA-shared", "GHSA-axios-only"]),
    );
    expect(result.completionStatus).toBe(
      "complete",
    );
    expect(result.summary).toEqual({
      dependenciesScanned: 2,
      dependenciesUnchecked: 0,
      affectedPackages: 2,
      uniqueVulnerabilities: 2,
      criticalVulnerabilities: 1,
      detailsUnavailable: 0,
      findings: 3,
    });
    expect(
      result.matches[0]?.vulnerabilities[0],
    ).toMatchObject({
      status: "available",
      id: "GHSA-shared",
      recommendedFixedVersion: "0.21.2",
      sourceFixes: [
        {
          advisoryId: "GHSA-shared",
          fixedVersions: ["0.21.2"],
        },
      ],
    });
    expect(
      result.matches[1]?.vulnerabilities[0],
    ).toMatchObject({
      status: "available",
      id: "GHSA-shared",
      recommendedFixedVersion: "4.17.12",
      sourceFixes: [
        {
          advisoryId: "GHSA-shared",
          fixedVersions: ["4.17.12"],
        },
      ],
    });
    expect(result.warnings).toEqual([]);
  });

  it("groups alias-equivalent advisory records into one finding", async () => {
    let requestedDetailIds: string[] = [];

    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [
            {
              dependency: axiosDependency,
              vulnerabilities: [
                {
                  id: "GHSA-alias-example",
                  modified: "2026-01-01T00:00:00Z",
                },
                {
                  id: "CVE-2026-1234",
                  modified: "2026-01-02T00:00:00Z",
                },
              ],
            },
          ],
          failedDependencies: [],
        };
      },

      async getVulnerabilityDetails(ids) {
        requestedDetailIds = ids;

        return {
          records: [
            {
              id: "GHSA-alias-example",
              modified: "2026-01-01T00:00:00Z",
              summary: "GHSA description",
              aliases: ["CVE-2026-1234"],
              database_specific: {
                severity: "HIGH",
              },
              references: [
                {
                  type: "ADVISORY",
                  url: "https://example.com/advisory",
                },
              ],
              affected: [
                {
                  package: {
                    ecosystem: "npm",
                    name: "axios",
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [
                        { introduced: "0" },
                        { fixed: "0.21.2" },
                      ],
                    },
                  ],
                },
              ],
            },
            {
              id: "CVE-2026-1234",
              modified: "2026-01-02T00:00:00Z",
              summary: "CVE description",
              aliases: ["GHSA-alias-example"],
              database_specific: {
                severity: "CRITICAL",
              },
              references: [
                {
                  type: "ADVISORY",
                  url: "https://example.com/advisory",
                },
                {
                  type: "REPORT",
                  url: "https://example.com/report",
                },
              ],
              affected: [
                {
                  package: {
                    ecosystem: "npm",
                    name: "axios",
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [
                        { introduced: "0" },
                        { fixed: "0.21.2" },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
          failedVulnerabilityIds: [],
        };
      },
    };

    const result = await scanDependencies(
      [axiosDependency],
      client,
    );

    expect(new Set(requestedDetailIds)).toEqual(
      new Set([
        "GHSA-alias-example",
        "CVE-2026-1234",
      ]),
    );
    expect(result.summary).toEqual({
      dependenciesScanned: 1,
      dependenciesUnchecked: 0,
      affectedPackages: 1,
      uniqueVulnerabilities: 1,
      criticalVulnerabilities: 1,
      detailsUnavailable: 0,
      findings: 1,
    });
    expect(result.matches[0]?.vulnerabilities).toEqual([
      expect.objectContaining({
        status: "available",
        id: "CVE-2026-1234",
        aliases: ["GHSA-alias-example"],
        severity: expect.objectContaining({
          level: "critical",
        }),
        references: [
          {
            type: "ADVISORY",
            url: "https://example.com/advisory",
          },
          {
            type: "REPORT",
            url: "https://example.com/report",
          },
        ],
        recommendedFixedVersion: "0.21.2",
        sourceFixes: [
          {
            advisoryId: "CVE-2026-1234",
            fixedVersions: ["0.21.2"],
          },
          {
            advisoryId: "GHSA-alias-example",
            fixedVersions: ["0.21.2"],
          },
        ],
      }),
    ]);
  });

  it("preserves every installation path when mapping a vulnerability to a dependency", async () => {
    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [
            {
              dependency: multiPathLodashDependency,
              vulnerabilities: [
                {
                  id: "GHSA-lodash-paths",
                  modified: "2026-01-01T00:00:00Z",
                },
              ],
            },
          ],
          failedDependencies: [],
        };
      },

      async getVulnerabilityDetails() {
        return {
          records: [
            {
              id: "GHSA-lodash-paths",
              modified: "2026-01-01T00:00:00Z",
              summary: "Lodash vulnerability",
              affected: [
                {
                  package: {
                    ecosystem: "npm",
                    name: "lodash",
                  },
                  ranges: [
                    {
                      type: "SEMVER",
                      events: [
                        { introduced: "0" },
                        { fixed: "4.17.12" },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
          failedVulnerabilityIds: [],
        };
      },
    };

    const result = await scanDependencies(
      [multiPathLodashDependency],
      client,
    );

    expect(result.matches).toHaveLength(1);

    expect(result.matches[0]?.dependency).toEqual(
      multiPathLodashDependency,
    );

    expect(result.matches[0]?.dependency.paths).toEqual([
      "node_modules/lodash",
      "node_modules/example/node_modules/lodash",
    ]);

    expect(
      result.matches[0]?.vulnerabilities,
    ).toEqual([
      expect.objectContaining({
        status: "available",
        id: "GHSA-lodash-paths",
        recommendedFixedVersion: "4.17.12",
        sourceFixes: [
          {
            advisoryId: "GHSA-lodash-paths",
            fixedVersions: ["4.17.12"],
          },
        ],
      }),
    ]);
  });

  it("returns partial results without treating unchecked dependencies as safe", async () => {
    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [
            {
              dependency: axiosDependency,
              vulnerabilities: [],
            },
          ],
          failedDependencies: [lodashDependency],
        };
      },

      async getVulnerabilityDetails() {
        return {
          records: [],
          failedVulnerabilityIds: [],
        };
      },
    };

    const result = await scanDependencies(
      [axiosDependency, lodashDependency],
      client,
    );

    expect(result.completionStatus).toBe(
      "partial",
    );
    expect(result.summary.dependenciesScanned).toBe(
      1,
    );
    expect(
      result.summary.dependenciesUnchecked,
    ).toBe(1);
    expect(result.matches).toEqual([]);
    expect(result.warnings).toEqual([
      expect.objectContaining({
        code: "OSV_BATCH_FAILED",
        dependencyCount: 1,
      }),
    ]);
  });

  it("keeps advisory IDs and marks the scan partial when detail retrieval fails", async () => {
    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [
            {
              dependency: axiosDependency,
              vulnerabilities: [
                {
                  id: "GHSA-unavailable",
                  modified: "2026-01-01T00:00:00Z",
                },
              ],
            },
          ],
          failedDependencies: [],
        };
      },

      async getVulnerabilityDetails() {
        return {
          records: [],
          failedVulnerabilityIds: [
            "GHSA-unavailable",
          ],
        };
      },
    };

    const result = await scanDependencies(
      [axiosDependency],
      client,
    );

    expect(result.completionStatus).toBe("partial");
    expect(result.summary.detailsUnavailable).toBe(1);
    expect(result.matches).toEqual([
      {
        dependency: axiosDependency,
        vulnerabilities: [
          {
            status: "unavailable",
            id: "GHSA-unavailable",
            modified: "2026-01-01T00:00:00Z",
          },
        ],
      },
    ]);
    expect(result.warnings).toEqual([
      expect.objectContaining({
        code: "OSV_DETAIL_FETCH_FAILED",
        vulnerabilityCount: 1,
      }),
    ]);
  });

  it("throws when every dependency batch fails", async () => {
    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        return {
          results: [],
          failedDependencies: [
            axiosDependency,
            lodashDependency,
          ],
        };
      },

      async getVulnerabilityDetails() {
        return {
          records: [],
          failedVulnerabilityIds: [],
        };
      },
    };

    await expect(
      scanDependencies(
        [axiosDependency, lodashDependency],
        client,
      ),
    ).rejects.toBeInstanceOf(
      VulnerabilityScanUnavailableError,
    );
  });

  it("skips OSV for an empty dependency list", async () => {
    let wasCalled = false;

    const client: VulnerabilityQueryClient = {
      async queryDependencies() {
        wasCalled = true;
        return {
          results: [],
          failedDependencies: [],
        };
      },

      async getVulnerabilityDetails() {
        wasCalled = true;
        return {
          records: [],
          failedVulnerabilityIds: [],
        };
      },
    };

    const result = await scanDependencies([], client);

    expect(wasCalled).toBe(false);
    expect(result.summary).toEqual({
      dependenciesScanned: 0,
      dependenciesUnchecked: 0,
      affectedPackages: 0,
      uniqueVulnerabilities: 0,
      criticalVulnerabilities: 0,
      detailsUnavailable: 0,
      findings: 0,
    });
  });
});