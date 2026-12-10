let cachedCsrfToken = "";

export function setCsrfToken(token: string) {
  cachedCsrfToken = token;
}

export function getCsrfCookie(): string {
  if (cachedCsrfToken) return cachedCsrfToken;
  if (typeof document === "undefined") return "";
  const match = document.cookie
    .split("; ")
    .find((row) => row.startsWith("cs_csrf="));
  return match ? decodeURIComponent(match.split("=")[1]) : "";
}

export class ApiClientError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers || {});

  if (
    !(options.body instanceof FormData) &&
    options.body !== undefined &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCsrfCookie();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(`/api/v1${path}`, {
    ...options,
    method,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let code = "api_error";
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) {
        code = errBody.error.code || code;
        message = errBody.error.message || message;
      }
    } catch {
      // Non-JSON error body
    }
    throw new ApiClientError(res.status, code, message);
  }

  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

export async function downloadReportFile(
  path: string,
  fallbackFilename: string
): Promise<void> {
  const res = await fetch(`/api/v1${path}`, {
    method: "GET",
    credentials: "include",
  });
  if (!res.ok) {
    throw new ApiClientError(
      res.status,
      "export_failed",
      "Could not export report."
    );
  }
  const blob = await res.blob();
  const disposition = res.headers.get("Content-Disposition") || "";
  const fnMatch = disposition.match(/filename="([^"]+)"/);
  const filename = fnMatch ? fnMatch[1] : fallbackFilename;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
