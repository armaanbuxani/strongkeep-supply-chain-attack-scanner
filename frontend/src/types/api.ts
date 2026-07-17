export interface UploadSuccessResponse {
  message: string;
  file: {
    name: string;
    sizeBytes: number;
  };
}

export interface ApiErrorResponse {
  error: {
    code: string;
    message: string;
  };
}