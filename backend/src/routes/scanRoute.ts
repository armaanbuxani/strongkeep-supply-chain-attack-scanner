import { Router, text } from "express";
import type { NextFunction, Request, Response } from "express";
import type { ApiErrorResponse, UploadSuccessResponse } from "../types/api.js";

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;

export const scanRouter = Router();

scanRouter.post(
  "/scan",
  (req: Request, res: Response, next: NextFunction) => {
    if (!req.is("text/plain")) {
      const response: ApiErrorResponse = {
        error: {
          code: "UNSUPPORTED_MEDIA_TYPE",
          message: "The uploaded file must be sent as plain text.",
        },
      };

      res.status(415).json(response);
      return;
    }

    next();
  },

  // The frontend reads the file and sends its raw text contents.
  // This body parser is route-specific so other routes can use
  // different body formats later.
  text({ limit: MAX_FILE_SIZE_BYTES }),

  (req: Request, res: Response<UploadSuccessResponse | ApiErrorResponse>) => {
    const encodedFileName = req.header("x-file-name");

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
          message: "The uploaded file name is invalid.",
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

    if (typeof req.body !== "string" || req.body.trim().length === 0) {
      res.status(400).json({
        error: {
          code: "EMPTY_FILE",
          message: "The uploaded file is empty.",
        },
      });
      return;
    }

    try {
      JSON.parse(req.body);
    } catch {
      res.status(400).json({
        error: {
          code: "INVALID_JSON",
          message: "The uploaded file does not contain valid JSON.",
        },
      });
      return;
    }

    res.status(200).json({
      message: "File uploaded successfully and contains valid JSON.",
      file: {
        name: fileName,
        sizeBytes: Buffer.byteLength(req.body, "utf8"),
      },
    });
  },
);