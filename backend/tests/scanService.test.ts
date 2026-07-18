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

describe("scanDependencies", () => {
  it("maps affected dependencies and calculates distinct counts", async () => {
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
    };

    const result = await scanDependencies(
      [axiosDependency, lodashDependency],
      client,
    );

    expect(result.completionStatus).toBe(
      "complete",
    );
    expect(result.summary).toEqual({
      dependenciesScanned: 2,
      dependenciesUnchecked: 0,
      affectedPackages: 2,
      uniqueVulnerabilities: 2,
      findings: 3,
    });
    expect(result.matches).toHaveLength(2);
    expect(result.warnings).toEqual([]);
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
    };

    const result = await scanDependencies([], client);

    expect(wasCalled).toBe(false);
    expect(result.summary).toEqual({
      dependenciesScanned: 0,
      dependenciesUnchecked: 0,
      affectedPackages: 0,
      uniqueVulnerabilities: 0,
      findings: 0,
    });
  });
});