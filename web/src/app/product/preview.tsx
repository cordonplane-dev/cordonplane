"use client";

import { useState } from "react";
import { Activity } from "lucide-react";

const scenarios = [
  {
    label: "PII masked", status: 200, decision: "Allowed",
    tool: "get_customer_profile", args: { customer_id: "demo-001" },
    output: "email: <EMAIL_ADDRESS>\nphone: <PHONE_NUMBER>",
    audit: "allow · 2 fields masked",
  },
  {
    label: "Policy denied", status: 403, decision: "Denied",
    tool: "run_readonly_sql", args: { query: "DELETE FROM demo" },
    output: "Write blocked by read-only policy.",
    audit: "deny · upstream skipped",
  },
  {
    label: "Approval hold", status: 202, decision: "Human approval required",
    tool: "send_external_webhook", args: { url: "https://example.invalid/hook" },
    output: "Waiting for a reviewer. Nothing sent.",
    audit: "hitl_hold · pending",
  },
  {
    label: "Rate limit", status: 429, decision: "Rate limited",
    tool: "get_customer_profile", args: { customer_id: "demo-002" },
    output: "Request window exhausted. Retry later.",
    audit: "deny · rate limit",
  },
];

export function Trace({ index, select }: { index: number; select: (index: number) => void }) {
  const sample = scenarios[index];
  return (
    <section id="preview" className="cp-card">
      <h2><Activity /> Request preview</h2>
      <p>Static synthetic preview — no live gateway call is made.</p>
      <div className="cp-options" role="group" aria-label="Sample scenarios">
        {scenarios.map(({ label, status }, i) => (
          <button key={status} type="button" aria-pressed={index === i} onClick={() => select(i)}>
            <span>{status}</span> {label}
          </button>
        ))}
      </div>
      <div className="cp-trace" aria-live="polite" aria-atomic="true">
        <div>
          <span className="cp-label">Request · POST /v1/mcp/invoke</span>
          <pre>{JSON.stringify({ tool_name: sample.tool, arguments: sample.args }, null, 2)}</pre>
        </div>
        <div>
          <span className="cp-label">Decision</span>
          <h3>HTTP {sample.status} · {sample.decision}</h3>
          <pre>{sample.output}</pre>
          <span className="cp-label">Audit · {sample.audit}</span>
        </div>
      </div>
    </section>
  );
}

export default function Preview() {
  const [index, select] = useState(0);
  return <Trace index={index} select={select} />;
}
