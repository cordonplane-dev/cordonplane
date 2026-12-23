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
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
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
    if (path.startsWith("/v1/admin/providers")) {
      const status = response.status;
      const hint =
        status === 400 || status === 422
          ? "Check the key and label. The upstream URL must exactly match the provider’s allowed HTTPS origin."
          : status === 404
            ? "Credential not found. Refresh the list."
            : (failureMessages[status] ?? "Provider request failed.");
      throw new GatewayError(status, hint + " (HTTP " + status + ")");
    }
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

export type Provider = "openai" | "anthropic";
export const providerNames = { openai: "OpenAI", anthropic: "Anthropic" };
export type ProviderView = {
  id: string;
  provider: Provider;
  key_label: string;
  key_last4: string;
  upstream_base_url: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
};
export type ProviderInput = {
  provider: Provider;
  key_label?: string;
  api_key: string;
  upstream_base_url?: string;
};
export type ProviderPatch =
  | { api_key: string; is_active?: boolean }
  | { is_active: boolean; api_key?: string };

export type LlmUsage = {
  provider?: Provider;
  model?: string;
  stream?: boolean;
  input_tokens?: number | null;
  output_tokens?: number | null;
  cost_usd?: number;
  redaction_counts?: Record<string, number>;
  latency_ms?: number;
  estimated?: boolean;
  reason?: string;
  decision?: string;
};

export const modelPaths = {
  openai: "/v1/chat/completions",
  anthropic: "/v1/messages",
} as const;

export type CompletionRequest = {
  model: string;
  messages: { role: "user" | "assistant"; content: string }[];
  stream: boolean;
  max_tokens: number;
};

type Usage = {
  prompt_tokens?: number;
  completion_tokens?: number;
  input_tokens?: number;
  output_tokens?: number;
  total_tokens?: number;
  cache_creation_input_tokens?: number;
  cache_read_input_tokens?: number;
};

export type CompletionMetadata = {
  usage?: Usage;
  pii_redaction?: Record<string, number>;
  redaction_counts?: Record<string, number>;
  audit_event_id?: string;
};

type ProviderEvent = CompletionMetadata & {
  type?: string;
  choices?: { delta?: { content?: string } }[];
  message?: { usage?: Usage };
  delta?: { text?: string };
  content_block?: { text?: string };
  error?: unknown;
};

export type ModelUpdate = CompletionMetadata & {
  status: number;
  text: string;
  json?: Record<string, unknown>;
};

const failureMessages: Record<number, string> = {
  400: "Check the request fields.",
  401: "The gateway key is invalid or inactive.",
  403: "Access denied by the gateway.",
  404: "Configure and enable this provider in Providers.",
  422: "Check the model, token limit and message format.",
  429: "Tenant rate or cost limit reached.",
  502: "The provider could not complete this request.",
  503: "A gateway dependency is unavailable.",
  504: "The provider timed out.",
};

function modelFailure(status: number, detail: unknown) {
  const reason =
    typeof detail === "string" &&
    /^(matched_deny|default_deny_no_matching_policy|cel_[a-z_]+|rate_limit_exceeded|budget_exceeded|budget_unavailable)$/.test(
      detail,
    )
      ? " " + detail
      : "";
  return new GatewayError(
    status,
    (failureMessages[status] ?? "Request failed.") + reason,
  );
}

function metadata(
  event: ProviderEvent,
  previous: CompletionMetadata,
): CompletionMetadata {
  const usage = event.usage ?? event.message?.usage;
  return {
    usage: usage ? { ...previous.usage, ...usage } : previous.usage,
    redaction_counts:
      event.redaction_counts ??
      event.pii_redaction ??
      previous.redaction_counts,
    audit_event_id: event.audit_event_id ?? previous.audit_event_id,
  };
}

// An SSE frame can span network reads, CRLF boundaries and UTF-8 code points.
async function* frames(body: ReadableStream<Uint8Array>) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return;
      pending += decoder.decode(value, { stream: true });
      let boundary;
      while ((boundary = /\r?\n\r?\n/.exec(pending))) {
        const lines = pending.slice(0, boundary.index).split(/\r?\n/);
        pending = pending.slice(boundary.index + boundary[0].length);
        const data = lines
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).trimStart())
          .join("\n");
        if (lines.some((line) => /^event:\s*error\s*$/.test(line)))
          throw new GatewayError(200, "The upstream stream was interrupted.");
        if (data) yield data;
      }
      if (pending.length > 1048576)
        throw new GatewayError(200, "Oversized stream event.");
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function invokeModel(
  provider: Provider,
  agentKey: string,
  body: CompletionRequest,
  signal: AbortSignal,
  update: (data: ModelUpdate) => void,
) {
  const response = await gatewayFetch(modelPaths[provider], {
    method: "POST",
    headers: {
      Authorization: "Bearer " + agentKey,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal,
  });
  const { status } = response;
  let current: ModelUpdate = { status, text: "" };
  update(current);
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw modelFailure(status, error?.detail);
  }
  if (!body.stream) {
    const json = await response.json().catch(() => null);
    if (!json || typeof json !== "object" || Array.isArray(json))
      throw new GatewayError(status, "Invalid provider response.");
    update({ ...current, json, ...metadata(json, {}) });
    return;
  }
  if (
    !response.body ||
    !response.headers
      .get("content-type")
      ?.toLowerCase()
      .startsWith("text/event-stream")
  )
    throw new GatewayError(status, "Expected an event stream.");
  for await (const frame of frames(response.body)) {
    if (provider === "openai" && frame.trim() === "[DONE]") return;
    let event: ProviderEvent;
    try {
      event = JSON.parse(frame);
    } catch {
      throw new GatewayError(status, "Invalid JSON in provider stream.");
    }
    if (!event || event.error || event.type === "error")
      throw new GatewayError(status, "The provider stream failed.");
    const delta =
      provider === "openai"
        ? event.choices?.[0]?.delta?.content
        : (event.delta?.text ?? event.content_block?.text);
    current = {
      ...current,
      ...metadata(event, current),
      text: current.text + (typeof delta === "string" ? delta : ""),
    };
    update(current);
    if (provider === "anthropic" && event.type === "message_stop") return;
  }
  throw new GatewayError(
    status,
    "The connection closed before the completion finished.",
  );
}

export type AuditEvent = {
  llm_usage?: LlmUsage | null;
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

export type AnchorRecord = {
  id: string;
  tenant_id: string;
  anchored_seq: number;
  chain_head_hash: string;
  checkpoint_signature: string;
  storage_backend: "local_file" | "s3_compatible";
  external_ref: string;
  status: "published";
  created_at: string;
};

export type Verification = {
  verified: boolean;
  tail_truncation_detected: boolean;
  anchor_mismatch: boolean;
  anchor_status: "verified" | "not_anchored" | "tail_truncated" | "mismatch" | "sink_unavailable";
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

export type SinkInput = {
  name: string;
  endpoint_url: string;
  signing_secret: string;
  is_active?: boolean;
};
export type Delivery = {
  status: "delivered" | "failed" | "timeout";
  http_code: number | null;
};
export type Sink = {
  id: string;
  name: string;
  endpoint_url: string;
  secret_last4: string;
  is_active: boolean;
  last_delivery_status: Delivery["status"] | null;
  last_delivery_at: string | null;
  created_at: string;
  updated_at: string;
};

export type Identity = {
  tenant_id: string;
  role: "admin" | "operator" | "viewer";
  actor_type: "api_key" | "oidc";
  actor_sub: string;
};

export function adminClient(key: string) {
  function send<T>(path: string, method = "GET", body?: unknown) {
    return request<T>("/v1/admin/" + path, {
      method,
      // Checkpoint verification can require multiple bounded object-store reads.
      signal: path === "audit/anchor" || path === "audit/verify"
        ? AbortSignal.timeout(60000)
        : undefined,
      headers: {
        Authorization: "Bearer " + key,
        ...(body !== undefined && { "Content-Type": "application/json" }),
      },
      body: JSON.stringify(body),
    });
  }
  return {
    me: () => send<Identity>("me"),
    providers: () => send<ProviderView[]>("providers"),
    saveProvider: (input: ProviderInput) =>
      send<ProviderView>("providers", "POST", input),
    updateProvider: (id: string, change: ProviderPatch) =>
      send<ProviderView>(
        "providers/" + encodeURIComponent(id),
        "PATCH",
        change,
      ),
    deleteProvider: (id: string) =>
      send<void>("providers/" + encodeURIComponent(id), "DELETE"),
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
    sinks: () => send<Sink[]>("siem"),
    addSink: (input: SinkInput) => send<Sink>("siem", "POST", input),
    patchSink: (id: string, change: Partial<SinkInput>) =>
      send<Sink>("siem/" + encodeURIComponent(id), "PATCH", change),
    deleteSink: (id: string) => send<void>("siem/" + encodeURIComponent(id), "DELETE"),
    testSink: (id: string) => send<Delivery>("siem/" + encodeURIComponent(id) + "/test", "POST"),
    exportAudit: async (from: number, to: number, limit: number): Promise<Blob> => {
      const query = new URLSearchParams({
        format: "ndjson", from_seq: String(from), to_seq: String(to), limit: String(limit),
      });
      const response = await gatewayFetch("/v1/admin/audit/export?" + query, {
        headers: { Authorization: "Bearer " + key },
      });
      if (!response.ok || !response.headers.get("content-type")?.startsWith("application/x-ndjson")) {
        throw new GatewayError(response.status, "Audit export failed. Refresh the page and retry.");
      }
      return response.blob();
    },
    audit: (limit: number, offset: number) =>
      send<AuditEvent[]>("audit?limit=" + limit + "&offset=" + offset),
    verify: () => send<Verification>("audit/verify", "POST"),
    anchor: () => send<AnchorRecord>("audit/anchor", "POST"),
    anchors: (limit = 50, offset = 0) =>
      send<AnchorRecord[]>("audit/anchors?limit=" + limit + "&offset=" + offset),
    // The writer numbers this tenant's append-only events consecutively from 1.
    auditCount: async () => {
      const events = await send<{ seq: number }[]>("audit?limit=1&offset=0");
      return events[0]?.seq ?? 0;
    },
  };
}

export type Admin = ReturnType<typeof adminClient> & Pick<Identity, "role">;
