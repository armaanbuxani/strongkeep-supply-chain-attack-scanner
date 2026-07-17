export interface UploadSuccessResponse {
  message: string;
  file: {
    name: string;
    sizeBytes: number;
  };
}

export interface ApiErrorResponse {
  error: {
    code:
      | "MISSING_FILE_NAME"
      | "INVALID_FILE_NAME"
      | "EMPTY_FILE"
      | "INVALID_JSON"
      | "PAYLOAD_TOO_LARGE"
      | "UNSUPPORTED_MEDIA_TYPE"
      | "INTERNAL_ERROR";
    message: string;
  };
}