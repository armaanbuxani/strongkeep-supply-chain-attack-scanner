import { readFileSync } from "node:fs";
import {
  describe,
  expect,
  it,
} from "vitest";

import {
  PackageLockParseError,
  parsePackageLock,
} from "../src/parsers/packageLockParser.js";

function readFixture(fileName: string): string {
  return readFileSync(
    new URL(
      `../../fixtures/${fileName}`,
      import.meta.url,
    ),
    "utf8",
  );
}

describe("parsePackageLock", () => {
  it(
    "extracts direct and transitive dependencies from the supplied v3 fixture",
    () => {
      const result = parsePackageLock(
        readFixture(
          "small-vulnerable.package-lock.json",
        ),
      );

      expect(result.lockfileVersion).toBe(3);
      expect(result.dependencies).toHaveLength(15);

      expect(result.dependencies).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            name: "axios",
            version: "0.21.1",
          }),

          expect.objectContaining({
            name: "ms",
            version: "2.1.2",
          }),

          expect.objectContaining({
            name: "qs",
            version: "6.7.0",
          }),
        ]),
      );
    },
  );

  it(
    "supports lockfile version 2 packages maps",
    () => {
      const result = parsePackageLock(
        JSON.stringify({
          lockfileVersion: 2,

          packages: {
            "": {},

            "node_modules/lodash": {
              version: "4.17.21",
            },
          },
        }),
      );

      expect(result.lockfileVersion).toBe(2);

      expect(result.dependencies).toEqual([
        {
          name: "lodash",
          version: "4.17.21",
          paths: ["node_modules/lodash"],
        },
      ]);
    },
  );

  it(
    "extracts scoped packages and nested transitive packages",
    () => {
      const result = parsePackageLock(
        JSON.stringify({
          lockfileVersion: 3,

          packages: {
            "": {},

            "node_modules/@scope/tool": {
              version: "1.2.3",
            },

            "node_modules/parent/node_modules/@nested/package":
              {
                version: "4.5.6",
              },
          },
        }),
      );

      expect(result.dependencies).toEqual([
        {
          name: "@nested/package",
          version: "4.5.6",
          paths: [
            "node_modules/parent/node_modules/@nested/package",
          ],
        },

        {
          name: "@scope/tool",
          version: "1.2.3",
          paths: [
            "node_modules/@scope/tool",
          ],
        },
      ]);
    },
  );

  it(
    "deduplicates identical package versions and preserves their paths",
    () => {
      const result = parsePackageLock(
        JSON.stringify({
          lockfileVersion: 3,

          packages: {
            "": {},

            "node_modules/axios": {
              version: "1.7.0",
            },

            "node_modules/example/node_modules/axios":
              {
                version: "1.7.0",
              },
          },
        }),
      );

      expect(result.installationCount).toBe(2);

      expect(result.dependencies).toEqual([
        {
          name: "axios",
          version: "1.7.0",
          paths: [
            "node_modules/axios",
            "node_modules/example/node_modules/axios",
          ],
        },
      ]);
    },
  );

  it(
    "returns no dependencies for the valid empty fixture",
    () => {
      const result = parsePackageLock(
        readFixture(
          "empty.package-lock.json",
        ),
      );

      expect(result.dependencies).toEqual([]);
      expect(result.installationCount).toBe(0);
    },
  );

  it(
    "rejects valid JSON that is not a supported package lockfile",
    () => {
      expect(() =>
        parsePackageLock(
          readFixture(
            "malformed.package-lock.json",
          ),
        ),
      ).toThrowError(
        expect.objectContaining<
          Partial<PackageLockParseError>
        >({
          code: "INVALID_LOCKFILE",
        }),
      );
    },
  );

  it(
    "rejects unsupported lockfile versions",
    () => {
      expect(() =>
        parsePackageLock(
          JSON.stringify({
            lockfileVersion: 1,
            packages: {},
          }),
        ),
      ).toThrowError(
        expect.objectContaining<
          Partial<PackageLockParseError>
        >({
          code:
            "UNSUPPORTED_LOCKFILE_VERSION",
        }),
      );
    },
  );
});