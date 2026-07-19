import { useRef, useState } from "react";
import type { ChangeEvent, DragEvent } from "react";
import { uploadPackageLock } from "../api/scanApi";
import type {
  ScanSuccessResponse,
} from "@supply-chain-scan/shared";

import ScanResults from "./ScanResults";

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;

function formatFileSize(sizeBytes: number): string {
  if (sizeBytes < 1024) {
    return `${sizeBytes} B`;
  }

  if (sizeBytes < 1024 * 1024) {
    return `${(sizeBytes / 1024).toFixed(1)} KB`;
  }

  return `${(sizeBytes / (1024 * 1024)).toFixed(1)} MB`;
}

function validateFile(file: File): string | null {
  if (!file.name.toLowerCase().endsWith(".json")) {
    return "Please choose a JSON file.";
  }

  if (file.size === 0) {
    return "The selected file is empty.";
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    return "The selected file must be 10 MB or smaller.";
  }

  return null;
}

export default function PackageLockUploader() {
  const inputRef = useRef<HTMLInputElement>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [uploadResult, setUploadResult] =
    useState<ScanSuccessResponse | null>(null);

  function selectFile(file: File) {
    if (isUploading) {
      return;
    }

    const validationError = validateFile(file);

    setUploadResult(null);

    if (validationError) {
      setSelectedFile(null);
      setError(validationError);
      return;
    }

    setSelectedFile(file);
    setError(null);
  }

  function handleFileInput(event: ChangeEvent<HTMLInputElement>) {
    if (isUploading) {
      return;
    }

    const file = event.target.files?.[0];

    if (file) {
      selectFile(file);
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);

    if (isUploading) {
      return;
    }

    const file = event.dataTransfer.files[0];

    if (file) {
      selectFile(file);
    }
  }

  async function handleUpload() {
    if (!selectedFile || isUploading) {
      return;
    }

    const fileToUpload = selectedFile;

    setIsUploading(true);
    setIsDragging(false);
    setError(null);
    setUploadResult(null);

    try {
      // Explicitly read the file contents inside the browser.
      const fileContents = await fileToUpload.text();
      const normalizedContents = fileContents.replace(/^\uFEFF/, "");

      if (normalizedContents.trim().length === 0) {
        throw new Error("The selected file is empty.");
      }

      // Give immediate feedback in the browser. The backend repeats
      // this validation because client-side validation cannot be trusted.
      try {
        JSON.parse(normalizedContents);
      } catch {
        throw new Error("The selected file does not contain valid JSON.");
      }

      const result = await uploadPackageLock(
        fileToUpload.name,
        normalizedContents,
      );

      setUploadResult(result);
    } catch (uploadError) {
      setError(
        uploadError instanceof Error
          ? uploadError.message
          : "The file could not be uploaded.",
      );
    } finally {
      setIsUploading(false);
    }
  }

  function resetSelection() {
    setSelectedFile(null);
    setError(null);
    setUploadResult(null);

    if (inputRef.current) {
      inputRef.current.value = "";
    }
  }

  return (
    <section className="mx-auto w-full max-w-5xl rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-2xl shadow-black/20 sm:p-8">
      <div className="mb-6">
        <p className="mb-2 text-xs font-semibold uppercase tracking-[0.2em] text-cyan-400">
          Dependency vulnerability scanner
        </p>

        <h2 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
          Upload a package lockfile
        </h2>

        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
          Choose or drag in an npm package-lock JSON file. The file is
          read in your browser and sent to the backend for validation
          and scanning.
        </p>
      </div>

      <div
        aria-disabled={isUploading}
        className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
          isUploading
            ? "cursor-not-allowed border-slate-800 bg-slate-950/40 opacity-60"
            : isDragging
              ? "border-cyan-400 bg-cyan-400/10"
              : "border-slate-700 bg-slate-950/50 hover:border-slate-500"
        }`}
        onDragEnter={(event) => {
          event.preventDefault();

          if (!isUploading) {
            setIsDragging(true);
          }
        }}
        onDragOver={(event) => {
          event.preventDefault();
        }}
        onDragLeave={(event) => {
          if (
            !event.currentTarget.contains(
              event.relatedTarget as Node,
            )
          ) {
            setIsDragging(false);
          }
        }}
        onDrop={handleDrop}
      >
        <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-700 bg-slate-800 text-slate-300">
          <svg
            aria-hidden="true"
            className="h-6 w-6"
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M5 14.5v3A2.5 2.5 0 007.5 20h9a2.5 2.5 0 002.5-2.5v-3"
            />
          </svg>
        </div>

        <p className="font-medium text-slate-200">
          Drag and drop your JSON file here
        </p>

        <p className="mt-1 text-sm text-slate-500">or</p>

        <label
          className={`mt-4 inline-flex items-center justify-center rounded-lg px-4 py-2 text-sm font-semibold transition focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-cyan-400 ${
            isUploading
              ? "cursor-not-allowed bg-slate-700 text-slate-400"
              : "cursor-pointer bg-slate-100 text-slate-950 hover:bg-white"
          }`}
        >
          Choose file

          <input
            ref={inputRef}
            className="sr-only"
            type="file"
            accept=".json,application/json"
            disabled={isUploading}
            onChange={handleFileInput}
          />
        </label>

        <p className="mt-4 text-xs text-slate-500">
          JSON only · Maximum 10 MB
        </p>
      </div>

      {selectedFile && (
        <div className="mt-4 flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <p className="truncate text-sm font-medium text-slate-200">
              {selectedFile.name}
            </p>

            <p className="mt-1 text-xs text-slate-500">
              {formatFileSize(selectedFile.size)}
            </p>
          </div>

          <button
            type="button"
            className="self-start text-sm font-medium text-slate-400 transition hover:text-white disabled:cursor-not-allowed disabled:opacity-50 sm:self-auto"
            onClick={resetSelection}
            disabled={isUploading}
          >
            Remove
          </button>
        </div>
      )}

      <div aria-live="polite" className="mt-4 min-h-12">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200"
          >
            {error}
          </div>
        )}

        {uploadResult && (
          <div
            className={`rounded-lg border px-4 py-3 text-sm ${
              uploadResult.scan.completionStatus === "partial"
                ? "border-amber-500/30 bg-amber-500/10 text-amber-100"
                : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
            }`}
          >
            <p className="font-medium">
              {uploadResult.message}
            </p>

            <p className="mt-1 opacity-80">
              Received {uploadResult.file.name} ·{" "}
              {formatFileSize(uploadResult.file.sizeBytes)}
            </p>
          </div>
        )}
      </div>

      <button
        type="button"
        className="mt-2 inline-flex w-full items-center justify-center rounded-lg bg-cyan-400 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-400"
        onClick={handleUpload}
        disabled={!selectedFile || isUploading}
      >
        {isUploading ? (
          <>
            <svg
              aria-hidden="true"
              className="mr-2 h-4 w-4 animate-spin"
              fill="none"
              viewBox="0 0 24 24"
            >
              <circle
                className="opacity-25"
                cx="12"
                cy="12"
                r="10"
                stroke="currentColor"
                strokeWidth="4"
              />

              <path
                className="opacity-75"
                fill="currentColor"
                d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z"
              />
            </svg>

            Scanning dependencies…
          </>
        ) : (
          "Upload package-lock.json"
        )}
      </button>

      {uploadResult && (
        <ScanResults result={uploadResult} />
      )}
    </section>
  );
}