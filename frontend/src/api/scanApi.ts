import type {
  ApiErrorResponse,
  UploadSuccessResponse,
} from "../types/api";

function isApiErrorResponse(value: unknown): value is ApiErrorResponse {
  if (typeof value !== "object" || value === null || !("error" in value)) {
    return false;
  }

  const error = value.error;

  return (
    typeof error === "object" &&
    error !== null &&
    "message" in error &&
    typeof error.message === "string"
  );
}

function isUploadSuccessResponse(
  value: unknown,
): value is UploadSuccessResponse {
  if (
    typeof value !== "object" ||
    value === null ||
    !("message" in value) ||
    !("file" in value)
  ) {
    return false;
  }

  const file = value.file;

  return (
    typeof value.message === "string" &&
    typeof file === "object" &&
    file !== null &&
    "name" in file &&
    "sizeBytes" in file &&
    typeof file.name === "string" &&
    typeof file.sizeBytes === "number"
  );
}

export async function uploadPackageLock(
  fileName: string,
  fileContents: string,
): Promise<UploadSuccessResponse> {
  let response: Response;

  try {
    response = await fetch("/api/scan", {
      method: "POST",
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-File-Name": encodeURIComponent(fileName),
      },
      body: fileContents,
    });
  } catch {
    throw new Error(
      "Could not reach the backend. Make sure both development servers are running.",
    );
  }

  const responseBody: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    if (isApiErrorResponse(responseBody)) {
      throw new Error(responseBody.error.message);
    }

    throw new Error(`Upload failed with status ${response.status}.`);
  }

  if (!isUploadSuccessResponse(responseBody)) {
    throw new Error("The backend returned an unexpected response.");
  }

  return responseBody;
}