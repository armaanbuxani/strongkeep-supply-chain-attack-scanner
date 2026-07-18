import { Router, text } from "express";
import type {
  NextFunction,
  Request,
  Response,
} from "express";

import type {
  ApiErrorResponse,
  ScanSuccessResponse,
} from "@supply-chain-scan/shared";

import {
  PackageLockParseError,
  parsePackageLock,
} from "../parsers/packageLockParser.js";
import {
  scanDependencies,
  VulnerabilityScanUnavailableError,
} from "../services/scanService.js";

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;

export const scanRouter = Router();

scanRouter.post(
  "/scan",

  (req: Request, res: Response, next: NextFunction) => {
    if (!req.is("text/plain")) {
      const response: ApiErrorResponse = {
        error: {
          code: "UNSUPPORTED_MEDIA_TYPE",
          message:
            "The uploaded file must be sent as plain text.",
        },
      };

      res.status(415).json(response);
      return;
    }

    next();
  },

  text({ limit: MAX_FILE_SIZE_BYTES }),

  async (
    req: Request,
    res: Response<
      ScanSuccessResponse | ApiErrorResponse
    >,
    next: NextFunction,
  ) => {
    const encodedFileName =
      req.header("x-file-name");

    if (!encodedFileName) {
      res.status(400).json({
        error: {
          code: "MISSING_FILE_NAME",
          message: "No file name was provided.",
        },
      });
      return;
    }

    let fileName: string;

    try {
      fileName = decodeURIComponent(encodedFileName);
    } catch {
      res.status(400).json({
        error: {
          code: "INVALID_FILE_NAME",
          message:
            "The uploaded file name is invalid.",
        },
      });
      return;
    }

    if (!fileName.toLowerCase().endsWith(".json")) {
      res.status(400).json({
        error: {
          code: "INVALID_FILE_NAME",
          message: "Please upload a JSON file.",
        },
      });
      return;
    }

    if (
      typeof req.body !== "string" ||
      req.body.trim().length === 0
    ) {
      res.status(400).json({
        error: {
          code: "EMPTY_FILE",
          message: "The uploaded file is empty.",
        },
      });
      return;
    }

    try {
      const parsedLockfile =
        parsePackageLock(req.body);

      const dependencyCount =
        parsedLockfile.dependencies.length;

      const vulnerabilityScan =
        await scanDependencies(
          parsedLockfile.dependencies,
        );

      const affectedPackageCount =
        vulnerabilityScan.summary.affectedPackages;

      const completionMessage =
        vulnerabilityScan.completionStatus ===
        "partial"
          ? "The vulnerability check completed with partial results."
          : "The vulnerability check completed successfully.";

      res.status(200).json({
        message: `${completionMessage} Found ${affectedPackageCount} affected package${
          affectedPackageCount === 1 ? "" : "s"
        } across ${dependencyCount} unique installed package version${
          dependencyCount === 1 ? "" : "s"
        }.`,

        file: {
          name: fileName,
          sizeBytes: Buffer.byteLength(
            req.body,
            "utf8",
          ),
        },

        lockfile: {
          version:
            parsedLockfile.lockfileVersion,
          dependencyCount,
          installationCount:
            parsedLockfile.installationCount,
        },

        scan: {
          completionStatus:
            vulnerabilityScan.completionStatus,
          summary: vulnerabilityScan.summary,
        },

        dependencies:
          parsedLockfile.dependencies,
        matches: vulnerabilityScan.matches,
        warnings: [
          ...parsedLockfile.warnings,
          ...vulnerabilityScan.warnings,
        ],
      });
    } catch (error) {
      if (error instanceof PackageLockParseError) {
        res.status(400).json({
          error: {
            code: error.code,
            message: error.message,
          },
        });
        return;
      }

      if (
        error instanceof
        VulnerabilityScanUnavailableError
      ) {
        res.status(502).json({
          error: {
            code: "OSV_UNAVAILABLE",
            message: error.message,
          },
        });
        return;
      }

      next(error);
    }
  },
);