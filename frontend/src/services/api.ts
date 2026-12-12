const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");

export function getApiBaseUrl(): string {
  return API_BASE_URL;
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE_URL}${path.startsWith("/") ? path : `/${path}`}`;
  const isFormData = typeof FormData !== "undefined" && init?.body instanceof FormData;
  const headers: HeadersInit = isFormData
    ? init?.headers || {}
    : {
        "Content-Type": "application/json",
        ...(init?.headers || {}),
      };

  const response = await fetch(url, {
    ...init,
    headers,
  });

  if (!response.ok) {
    let detail = `Request failed with HTTP ${response.status}`;
    try {
      const errBody = await response.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }

  return response.json() as Promise<T>;
}

export interface HealthResponse {
  status: string;
  timestamp_utc: string;
  database: {
    connected: boolean;
    dialect: string;
    error: string | null;
  };
  ai_model: {
    status: string;
    configured_model: string;
    runtime: string;
    available: boolean;
  };
}
