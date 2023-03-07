import type {
  Distributions,
  Health,
  ScanCreated,
  ScanDetail,
  ScanList,
  ScanRequestBody,
  SandboxState,
  TemplateCatalogue,
} from "./types";

const BASE = "/api";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function parseErrorBody(body: unknown): { code: string; message: string } {
  if (body !== null && typeof body === "object" && "error" in body) {
    const error = (body as { error?: unknown }).error;
    if (error !== null && typeof error === "object") {
      const record = error as Record<string, unknown>;
      const code = typeof record.code === "string" ? record.code : "http_error";
      const message =
        typeof record.message === "string" ? record.message : "The request was rejected.";
      return { code, message };
    }
  }
  if (typeof body === "string" && body.trim() !== "") {
    return { code: "http_error", message: body.trim().slice(0, 400) };
  }
  return { code: "http_error", message: "The control plane returned an unexpected response." };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(BASE + path, init);
  } catch (cause) {
    throw new ApiError(
      0,
      "network_error",
      "Cannot reach the control plane. Start it with 'make run' and reload this page.",
      cause,
    );
  }
  const text = await response.text();
  let body: unknown = null;
  if (text !== "") {
    try {
      body = JSON.parse(text);
    } catch {
      body = text;
    }
  }
  if (!response.ok) {
    const parsed = parseErrorBody(body);
    throw new ApiError(response.status, parsed.code, parsed.message, body);
  }
  return body as T;
}

export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export const api = {
  health(): Promise<Health> {
    return request<Health>("/health");
  },
  catalogue(): Promise<TemplateCatalogue> {
    return request<TemplateCatalogue>("/templates");
  },
  listScans(limit: number = 20): Promise<ScanList> {
    return request<ScanList>("/scans?limit=" + String(limit));
  },
  getScan(scanId: string): Promise<ScanDetail> {
    return request<ScanDetail>("/scans/" + encodeURIComponent(scanId));
  },
  distributions(scanId: string): Promise<Distributions> {
    return request<Distributions>(
      "/scans/" + encodeURIComponent(scanId) + "/distributions",
    );
  },
  createScan(body: ScanRequestBody): Promise<ScanCreated> {
    return request<ScanCreated>("/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  },
  reportUrl(scanId: string, format: "json" | "sarif" = "json"): string {
    return (
      BASE +
      "/report/" +
      encodeURIComponent(scanId) +
      ".json?format=" +
      format
    );
  },
  sandbox(): Promise<SandboxState> {
    return request<SandboxState>("/sandbox");
  },
  startSandbox(delayMs?: number): Promise<SandboxState> {
    const suffix = delayMs === undefined ? "" : "?delay_ms=" + String(delayMs);
    return request<SandboxState>("/sandbox/start" + suffix, { method: "POST" });
  },
  stopSandbox(): Promise<SandboxState> {
    return request<SandboxState>("/sandbox/stop", { method: "POST" });
  },
};
