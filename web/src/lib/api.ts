export const gateway = (
  process.env.NEXT_PUBLIC_GATEWAY_URL || "http://127.0.0.1:8001"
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

function gatewayFetch(path: string, init: RequestInit) {
  return fetch(gateway + path, {
    ...init,
    cache: "no-store",
    redirect: "error",
    credentials: "omit",
    signal: init.signal ?? AbortSignal.timeout(12000),
  });
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await gatewayFetch(path, init);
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

export type Approval = {
  id: string;
  request_id: string;
  actor_id: string;
  tool_name: string;
  arguments_redacted: Record<string, unknown>;
  payload_sha256: string;
  status: "pending" | "approved" | "rejected" | "expired" | "consumed";
  reason: string;
  expires_at: string;
  review_note?: string | null;
};

export type AuditEvent = {
  id: string;
  seq: number;
  created_at: string;
  actor_id: string;
  tool_name: string;
  decision:
    | "allow"
    | "deny"
    | "hitl_hold"
    | "hitl_approve"
    | "hitl_reject"
    | "upstream_error";
  event_hash: string;
  prev_hash: string;
};

export type Verification = {
  status: "valid" | "tampered";
  event_count: number;
  chain_head_hash: string;
};

type InvocationResponse = {
  policy_decision?: {
    effect: "allow" | "deny";
    reason: string;
    matched_policy_name?: string | null;
  };
  pii_redaction?: Record<string, number>;
  audit_event_id?: string;
  approval_hold?: { approval_id: string; reason: string; expires_at: string };
  result?: unknown;
  detail?: string;
};

// HTTP 403 is a policy result here. Preserve its decision, counts and audit ID.
export async function invoke(agentKey: string, body: Record<string, unknown>) {
  const start = performance.now();
  const response = await gatewayFetch("/v1/mcp/invoke", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + agentKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  const data: InvocationResponse = await response
    .json()
    .catch(() => ({ detail: "Invalid gateway response" }));
  return {
    status: response.status,
    latency: Math.round(performance.now() - start),
    data,
  };
}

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
    approvals: (status: Approval["status"] | "all") =>
      send<Approval[]>(status === "all" ? "hitl" : "hitl?status=" + status),
    review: (id: string, action: "approve" | "reject", note: string) =>
      send<Approval>("hitl/" + encodeURIComponent(id) + "/" + action, "POST", {
        review_note: note.trim() || null,
      }),
    audit: (limit: number, offset: number) =>
      send<AuditEvent[]>("audit?limit=" + limit + "&offset=" + offset),
    verify: () => send<Verification>("audit/verify", "POST"),
    // The writer numbers this tenant's append-only events consecutively from 1.
    auditCount: async () => {
      const events = await send<{ seq: number }[]>("audit?limit=1&offset=0");
      return events[0]?.seq ?? 0;
    },
  };
}

export type Admin = ReturnType<typeof adminClient>;
