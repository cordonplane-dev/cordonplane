export const gateway = (
  process.env.NEXT_PUBLIC_GATEWAY_URL || "http://localhost:8000"
).replace(/\/+$/, "");

export type PolicyInput = {
  name: string;
  cel_expression: string;
  priority: number;
  effect: "allow" | "deny";
  enabled: boolean;
};
export type Policy = PolicyInput & { id: string };
export type Readiness = {
  database: "ok" | "unavailable";
  redis: "ok" | "unavailable";
};

export class GatewayError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export function messageFor(error: unknown) {
  return error instanceof GatewayError
    ? error.message
    : "Could not reach the gateway. Check its address and allowed origins.";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(gateway + path, {
    ...init,
    cache: "no-store",
    redirect: "error",
    credentials: "omit",
    signal: init.signal ?? AbortSignal.timeout(12000),
  });
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  // A partially unavailable gateway still reports both individual probe results.
  if (
    path === "/readyz" &&
    response.status === 503 &&
    data?.database &&
    data?.redis
  ) {
    return data;
  }
  if (!response.ok) {
    const detail = data?.detail;
    const message = Array.isArray(detail)
      ? detail.map((item) => item.msg).join(" · ")
      : typeof detail === "string"
        ? detail
        : "Gateway request failed";
    throw new GatewayError(
      response.status,
      message + " (HTTP " + response.status + ")",
    );
  }
  if (data === null)
    throw new GatewayError(
      response.status,
      "Invalid gateway response. Check the configured gateway URL.",
    );
  return data;
}

export const health = (signal: AbortSignal) =>
  request<{ status: "ok" }>("/healthz", { signal });
export const readiness = (signal: AbortSignal) =>
  request<Readiness>("/readyz", { signal });

export function adminClient(key: string) {
  function send<T>(path: string, method = "GET", body?: unknown) {
    return request<T>("/v1/admin/" + path, {
      method,
      headers: {
        Authorization: "Bearer " + key,
        ...(body !== undefined && { "Content-Type": "application/json" }),
      },
      body: JSON.stringify(body),
    });
  }
  return {
    policies: () => send<Policy[]>("policies"),
    create: (policy: PolicyInput) => send<Policy>("policies", "POST", policy),
    toggle: (id: string, enabled: boolean) =>
      send<Policy>("policies/" + encodeURIComponent(id), "PATCH", { enabled }),
    remove: (id: string) =>
      send<void>("policies/" + encodeURIComponent(id), "DELETE"),
    pending: () => send<{ id: string }[]>("hitl?status=pending"),
    // The writer numbers this tenant's append-only events consecutively from 1.
    auditCount: async () => {
      const events = await send<{ seq: number }[]>("audit?limit=1&offset=0");
      return events[0]?.seq ?? 0;
    },
  };
}

export type Admin = ReturnType<typeof adminClient>;
