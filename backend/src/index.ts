import express from "express";
import { scanRouter } from "./routes/scanRoute.js";
import type { ApiErrorResponse } from "@supply-chain-scan/shared";

const app = express();
const PORT = Number(process.env.PORT ?? 3008);

app.use(express.json({ limit: "10mb" }));

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.use(scanRouter);

// Handles malformed JSON and payloads larger than 10 MB.
app.use(
  (
    error: unknown,
    _req: express.Request,
    res: express.Response<ApiErrorResponse>,
    _next: express.NextFunction,
  ) => {
    if (
      error instanceof SyntaxError &&
      "status" in error &&
      error.status === 400
    ) {
      res.status(400).json({
        error: {
          code: "INVALID_JSON",
          message: "The uploaded file does not contain valid JSON.",
        },
      });
      return;
    }

    if (
      typeof error === "object" &&
      error !== null &&
      "type" in error &&
      error.type === "entity.too.large"
    ) {
      res.status(413).json({
        error: {
          code: "PAYLOAD_TOO_LARGE",
          message: "The uploaded file must be 10 MB or smaller.",
        },
      });
      return;
    }

    console.error("Unhandled backend error", error);

    res.status(500).json({
      error: {
        code: "INTERNAL_ERROR",
        message: "The server could not process the upload.",
      },
    });
  },
);

app.listen(PORT, () => {
  console.log(`backend listening on http://localhost:${PORT}`);
});