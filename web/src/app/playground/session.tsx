"use client";

import { createContext, useContext, useState } from "react";
import { invoke, messageFor } from "../../lib/api";

export const scenarios = [
  {
    name: "PII Redaction Test",
    tool_name: "get_customer_profile",
    arguments: { customer_id: "demo-001" },
  },
  {
    name: "SQL Exfiltration Block",
    tool_name: "run_readonly_sql",
    arguments: {
      query: "SELECT 'demo' UNION SELECT 'DROP TABLE demo_fixture'",
    },
  },
  {
    name: "HITL Hold & Replay Test",
    tool_name: "send_external_webhook",
    arguments: {
      url: "https://example.invalid/hook",
      payload: { email: "alex@example.com" },
    },
  },
  {
    name: "Benign Allowed Tool Call",
    tool_name: "run_readonly_sql",
    arguments: { query: "SELECT * FROM customers" },
  },
];

function preset(scenario: (typeof scenarios)[number]) {
  return JSON.stringify(
    {
      tool_name: scenario.tool_name,
      arguments: scenario.arguments,
      environment: "test",
      estimated_cost_usd: 0.1,
    },
    null,
    2,
  );
}

const initial = {
  agentKey: "",
  tenant_id: "",
  actor_id: "demo",
  actor_role: "reader",
  json: preset(scenarios[0]),
};

type Reply = Awaited<ReturnType<typeof invoke>> & {
  body: Record<string, unknown>;
};

function useAgentSession() {
  const [draft, setDraft] = useState(initial);
  const [reply, setReply] = useState<Reply>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  function edit(change: Partial<typeof initial>) {
    setDraft({ ...draft, ...change });
    setReply(undefined);
    setError("");
  }

  async function run(scenario?: (typeof scenarios)[number], replay = false) {
    if (busy) return;
    const { agentKey, tenant_id, actor_id, actor_role } = draft;
    const json = scenario ? preset(scenario) : draft.json;
    if (scenario) edit({ json });
    setError("");
    if (
      !agentKey.trim() ||
      !tenant_id.trim() ||
      !actor_id.trim() ||
      !actor_role.trim()
    ) {
      setError(
        "Enter the agent key, tenant ID, actor ID and role registered to the key.",
      );
      return;
    }
    let body: Record<string, unknown>;
    const hold = reply?.data.approval_hold;
    if (replay && hold) {
      // The gateway binds approval to the exact original invocation.
      body = { ...reply.body, hitl_approval_id: hold.approval_id };
    } else {
      let request;
      try {
        request = JSON.parse(json);
      } catch {
        setError("Invalid JSON. Check the request syntax.");
        return;
      }
      if (!request || typeof request !== "object" || Array.isArray(request)) {
        setError("Enter a JSON object for the tool request.");
        return;
      }
      body = {
        ...request,
        tenant_id: tenant_id.trim(),
        actor_id: actor_id.trim(),
        actor_role: actor_role.trim(),
      };
    }
    setBusy(true);
    try {
      const response = await invoke(agentKey.trim(), body);
      setReply({ ...response, body });
    } catch (err) {
      setError(messageFor(err));
      if (!replay) setReply(undefined);
    } finally {
      setBusy(false);
    }
  }

  return { draft, edit, reply, busy, error, run, clear: () => edit(initial) };
}

// Keep the pending invocation available across client navigation to the review queue.
const AgentContext = createContext<ReturnType<typeof useAgentSession> | null>(
  null,
);

export function AgentProvider({ children }: { children: React.ReactNode }) {
  const session = useAgentSession();
  return (
    <AgentContext.Provider value={session}>{children}</AgentContext.Provider>
  );
}

export function useAgent() {
  const session = useContext(AgentContext);
  if (!session) throw new Error("Missing playground session");
  return session;
}
