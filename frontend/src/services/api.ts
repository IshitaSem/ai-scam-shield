/** Centralized HTTP client for Threatora Shield with in-memory JWT & rotating refresh handling. */

import type { AuthTokenResponse, ErrorResponse } from "@/types/api";

const DEV_DEFAULT_BASE_URL = "http://127.0.0.1:8000/api";
const PROD_DEFAULT_BASE_URL = "https://ai-scam-shield-iace.onrender.com/api";
const DEFAULT_TIMEOUT_MS = 20000;

function isLocalHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

function isLoopbackApiUrl(url: string): boolean {
  if (url.startsWith("/")) return false;
  try {
    const parsed = new URL(url);
    return isLocalHostname(parsed.hostname);
  } catch {
    return /(^|\/\/)(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(\/|$)/i.test(url);
  }
}

function normalizeApiBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  if (trimmed.startsWith("/")) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.pathname === "" || parsed.pathname === "/") {
      parsed.pathname = "/api";
      return parsed.toString().replace(/\/+$/, "");
    }
  } catch {
    return trimmed;
  }
  return trimmed;
}

export function resolveApiBaseUrl(
  configuredUrl?: string,
  runtimeHostname?: string,
  isDevEnv: boolean = Boolean(import.meta.env?.DEV),
): string {
  const host =
    runtimeHostname ??
    (typeof window !== "undefined" ? window.location.hostname : "");
  const isLocalRuntime = host ? isLocalHostname(host) : isDevEnv;
  const cleaned = configuredUrl ? normalizeApiBaseUrl(configuredUrl) : "";

  if (cleaned) {
    // Prevent accidental loopback builds from breaking deployed non-local origins
    if (!isLocalRuntime && isLoopbackApiUrl(cleaned)) {
      return PROD_DEFAULT_BASE_URL;
    }
    return cleaned;
  }

  return isLocalRuntime ? DEV_DEFAULT_BASE_URL : PROD_DEFAULT_BASE_URL;
}

export const API_BASE_URL: string = resolveApiBaseUrl(
  import.meta.env?.VITE_API_BASE_URL as string | undefined,
);

function getBackendUnavailableMessage(context: "default" | "export" = "default"): string {
  if (isLoopbackApiUrl(API_BASE_URL)) {
    return context === "export"
      ? "Cannot reach local backend server on http://127.0.0.1:8000 to export report."
      : "Cannot reach the Threatora Shield backend server. Ensure FastAPI is running on http://127.0.0.1:8000.";
  }
  return context === "export"
    ? "Unable to reach the security API service to export your report. Please try again in a few moments."
    : "Unable to connect to the Threatora Shield security API. The server may be waking up or temporarily unavailable—please retry in a few seconds.";
}

const CONFIGURED_TIMEOUT_MS = Number(
  (import.meta.env.VITE_REQUEST_TIMEOUT_MS as string | undefined) || DEFAULT_TIMEOUT_MS,
);

// In-memory ONLY token store (never written to localStorage or sessionStorage)
let inMemoryAccessToken: string | null = null;
let inMemoryCsrfToken: string | null = null;
let onUnauthorizedCallback: ((reason?: string) => void) | null = null;
let inflightRefreshPromise: Promise<string | null> | null = null;

export function setAuthSessionTokens(accessToken: string | null, csrfToken: string | null): void {
  inMemoryAccessToken = accessToken;
  if (csrfToken !== null) {
    inMemoryCsrfToken = csrfToken;
  } else if (accessToken === null) {
    inMemoryCsrfToken = null;
  }
}

export function getInMemoryAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function readCsrfCookie(): string | null {
  if (inMemoryCsrfToken) return inMemoryCsrfToken;
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(/(?:^|;\s*)scam_shield_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

export function registerSessionExpiredHandler(handler: ((reason?: string) => void) | null): void {
  onUnauthorizedCallback = handler;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown> | null;
  readonly requestId?: string;
  readonly isNetworkError: boolean;
  readonly isTimeout: boolean;

  constructor(options: {
    message: string;
    status: number;
    code: string;
    details?: Record<string, unknown> | null;
    requestId?: string;
    isNetworkError?: boolean;
    isTimeout?: boolean;
  }) {
    super(options.message);
    this.name = "ApiClientError";
    this.status = options.status;
    this.code = options.code;
    this.details = options.details;
    this.requestId = options.requestId;
    this.isNetworkError = Boolean(options.isNetworkError);
    this.isTimeout = Boolean(options.isTimeout);
  }
}

export function getFriendlyErrorMessage(err: unknown): string {
  if (err instanceof ApiClientError) {
    return err.message;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return "An unexpected error occurred. Please try again.";
}

const inflightGetRequests = new Map<string, Promise<unknown>>();

function buildUrl(path: string, query?: Record<string, string | number | boolean | undefined | null>): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const full = `${API_BASE_URL}${normalizedPath}`;
  if (!query) return full;
  const params = new URLSearchParams();
  for (const [key, val] of Object.entries(query)) {
    if (val !== undefined && val !== null && val !== "") {
      params.set(key, String(val));
    }
  }
  const qs = params.toString();
  return qs ? `${full}?${qs}` : full;
}

async function parseErrorResponse(res: Response): Promise<ApiClientError> {
  let payload: Partial<ErrorResponse> & { detail?: unknown } | null = null;
  try {
    const text = await res.text();
    payload = text ? (JSON.parse(text) as Partial<ErrorResponse> & { detail?: unknown }) : null;
  } catch {
    payload = null;
  }

  const errObj = payload?.error;
  let code = errObj?.code || `HTTP_${res.status}`;
  let message = errObj?.message || "";
  const details = errObj?.details ?? null;
  const requestId = errObj?.requestId;

  if (!message && typeof payload?.detail === "string") {
    message = payload.detail;
  }

  if (res.status === 429) {
    code = errObj?.code || "RATE_LIMITED";
    const retryAfter = res.headers.get("Retry-After");
    if (!message) {
      message = retryAfter
        ? `Too many requests. Please wait ${retryAfter}s before trying again.`
        : "Rate limit exceeded. Please wait a moment and try again.";
    }
  } else if (res.status === 422) {
    code = errObj?.code || "VALIDATION_ERROR";
    if (!message) {
      message = "Please review your input and try again.";
    }
  } else if (res.status >= 500) {
    code = errObj?.code || "SERVER_ERROR";
    if (!message) {
      message = "The server encountered an unexpected error. Please try again shortly.";
    }
  } else if (!message) {
    message = `Request failed with status ${res.status}.`;
  }

  return new ApiClientError({
    message,
    status: res.status,
    code,
    details,
    requestId,
  });
}

export async function attemptTokenRefresh(): Promise<string | null> {
  if (inflightRefreshPromise) {
    return inflightRefreshPromise;
  }
  const csrf = readCsrfCookie();
  if (!csrf) {
    return null;
  }

  inflightRefreshPromise = (async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/auth/refresh`, {
        method: "POST",
        credentials: "include",
        headers: {
          Accept: "application/json",
          "X-CSRF-Token": csrf,
        },
      });
      if (!res.ok) {
        setAuthSessionTokens(null, null);
        return null;
      }
      const data = (await res.json()) as AuthTokenResponse;
      setAuthSessionTokens(data.accessToken, data.csrfToken);
      return data.accessToken;
    } catch {
      return null;
    } finally {
      inflightRefreshPromise = null;
    }
  })();

  return inflightRefreshPromise;
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined | null>;
  timeoutMs?: number;
  signal?: AbortSignal;
  dedupe?: boolean;
  skipAuthRefresh?: boolean;
  includeCredentials?: boolean;
  extraHeaders?: Record<string, string>;
}

async function performRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const url = buildUrl(path, options.query);
  const timeoutMs =
    options.timeoutMs ?? (Number.isFinite(CONFIGURED_TIMEOUT_MS) && CONFIGURED_TIMEOUT_MS > 0 ? CONFIGURED_TIMEOUT_MS : DEFAULT_TIMEOUT_MS);

  const executeAttempt = async (allowRetry: boolean): Promise<T> => {
    const controller = new AbortController();
    let timedOut = false;

    const timer = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const onExternalAbort = () => controller.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        controller.abort();
      } else {
        options.signal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }

    try {
      const headers: Record<string, string> = {
        Accept: "application/json",
        ...(options.extraHeaders || {}),
      };
      if (inMemoryAccessToken) {
        headers["Authorization"] = `Bearer ${inMemoryAccessToken}`;
      }
      let bodyStr: string | undefined;
      if (options.body !== undefined) {
        headers["Content-Type"] = "application/json";
        bodyStr = JSON.stringify(options.body);
      }

      const res = await fetch(url, {
        method,
        headers,
        body: bodyStr,
        credentials: options.includeCredentials ? "include" : "same-origin",
        signal: controller.signal,
      });

      if (res.status === 401 && allowRetry && !options.skipAuthRefresh) {
        const refreshedToken = await attemptTokenRefresh();
        if (refreshedToken) {
          return executeAttempt(false);
        }
        setAuthSessionTokens(null, null);
        onUnauthorizedCallback?.("Your session has expired. Please sign in again.");
      }

      if (!res.ok) {
        throw await parseErrorResponse(res);
      }

      if (res.status === 204) {
        return undefined as T;
      }

      const rawText = await res.text();
      if (!rawText) {
        return undefined as T;
      }

      try {
        return JSON.parse(rawText) as T;
      } catch {
        throw new ApiClientError({
          message: "Received an invalid response format from the server.",
          status: res.status,
          code: "INVALID_JSON",
        });
      }
    } catch (err) {
      if (err instanceof ApiClientError) {
        throw err;
      }
      if (err instanceof DOMException && err.name === "AbortError") {
        if (timedOut) {
          throw new ApiClientError({
            message: "Request timed out. Please check the backend server and try again.",
            status: 0,
            code: "REQUEST_TIMEOUT",
            isTimeout: true,
          });
        }
        throw new ApiClientError({
          message: "Request was cancelled.",
          status: 0,
          code: "REQUEST_CANCELLED",
        });
      }
      throw new ApiClientError({
        message: getBackendUnavailableMessage("default"),
        status: 0,
        code: "BACKEND_UNAVAILABLE",
        isNetworkError: true,
      });
    } finally {
      window.clearTimeout(timer);
      if (options.signal) {
        options.signal.removeEventListener("abort", onExternalAbort);
      }
    }
  };

  if (method === "GET" && options.dedupe !== false && !options.signal) {
    const existing = inflightGetRequests.get(url);
    if (existing) {
      return existing as Promise<T>;
    }
    const pending = executeAttempt(true).finally(() => {
      inflightGetRequests.delete(url);
    });
    inflightGetRequests.set(url, pending);
    return pending;
  }

  return executeAttempt(true);
}

export async function apiRequestBlob(
  path: string,
  query?: Record<string, string | number | boolean | undefined | null>,
): Promise<{ blob: Blob; filename: string }> {
  const url = buildUrl(path, query);

  const attemptDownload = async (allowRetry: boolean): Promise<{ blob: Blob; filename: string }> => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);
    try {
      const headers: Record<string, string> = {};
      if (inMemoryAccessToken) {
        headers["Authorization"] = `Bearer ${inMemoryAccessToken}`;
      }
      const res = await fetch(url, { method: "GET", headers, signal: controller.signal });
      if (res.status === 401 && allowRetry) {
        const refreshed = await attemptTokenRefresh();
        if (refreshed) {
          return attemptDownload(false);
        }
        setAuthSessionTokens(null, null);
        onUnauthorizedCallback?.("Your session has expired. Please sign in again.");
      }
      if (!res.ok) {
        throw await parseErrorResponse(res);
      }
      const blob = await res.blob();
      const disposition = res.headers.get("Content-Disposition") || "";
      const match = disposition.match(/filename="?([^";]+)"?/i);
      const filename = match?.[1] || "threatora-shield-report";
      return { blob, filename };
    } catch (err) {
      if (err instanceof ApiClientError) throw err;
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new ApiClientError({
          message: "Export request timed out.",
          status: 0,
          code: "REQUEST_TIMEOUT",
          isTimeout: true,
        });
      }
      throw new ApiClientError({
        message: getBackendUnavailableMessage("export"),
        status: 0,
        code: "BACKEND_UNAVAILABLE",
        isNetworkError: true,
      });
    } finally {
      window.clearTimeout(timer);
    }
  };

  return attemptDownload(true);
}

export const api = {
  get: <T>(path: string, options?: Omit<RequestOptions, "method" | "body">) =>
    performRequest<T>(path, { ...options, method: "GET" }),
  post: <T>(path: string, body?: unknown, options?: Omit<RequestOptions, "method" | "body">) =>
    performRequest<T>(path, { ...options, method: "POST", body }),
  patch: <T>(path: string, body?: unknown, options?: Omit<RequestOptions, "method" | "body">) =>
    performRequest<T>(path, { ...options, method: "PATCH", body }),
  delete: <T>(path: string, options?: Omit<RequestOptions, "method">) =>
    performRequest<T>(path, { ...options, method: "DELETE" }),
};
