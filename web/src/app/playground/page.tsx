"use client";

import Link from "next/link";
import { useState } from "react";
import ModelPlayground from "./model-playground";
import {
  ArrowUpRight,
  Braces,
  Database,
  FileCheck2,
  Fingerprint,
  Play,
  RotateCcw,
  Webhook,
} from "lucide-react";
import { scenarios, useAgent } from "./session";

const icons = [Fingerprint, Database, Webhook, FileCheck2];

function ResponsePanel() {
  const { reply, busy, run } = useAgent();
  if (!reply || busy)
    return (
      <section className="panel empty" role="status">
        <Braces className="mx-auto mb-4" />
        <h2>{busy ? "Waiting for the gateway…" : "Gateway response"}</h2>
        {!busy && (
          <p className="muted mt-2">
            Run a preset or send the edited request to see its decision.
          </p>
        )}
      </section>
    );
  const { data, status, latency } = reply;
  const decision = data.policy_decision;
  const hold = data.approval_hold;
  const counts = Object.entries(data.pii_redaction ?? {});
  return (
    <section className="panel p-5 min-w-0" aria-live="polite">
      <div className="panelHead">
        <h2>Gateway response</h2>
        <div className="flex items-center gap-3">
          <span
            className={
              "badge " +
              (status === 202 ? "pending" : status === 200 ? "good" : "bad")
            }
          >
            HTTP {status}
          </span>
          <span className="muted text-sm">{latency} ms</span>
        </div>
      </div>
      {data.detail && <p role="alert">{data.detail}</p>}
      {decision && (
        <dl className="responseGrid">
          <div>
            <dt>Policy decision</dt>
            <dd>
              <span className={"badge " + decision.effect}>
                {decision.effect}
              </span>
              <p>{decision.reason}</p>
              {decision.matched_policy_name}
            </dd>
          </div>
          <div>
            <dt>PII redaction</dt>
            <dd>
              {counts.length
                ? counts.map(([name, count]) => (
                    <p key={name}>
                      {name} × {count}
                    </p>
                  ))
                : "No replacements"}
            </dd>
          </div>
          <div className="col-span-full">
            <dt>Audit event ID</dt>
            <dd>
              <code>{data.audit_event_id}</code>
            </dd>
          </div>
        </dl>
      )}
      {hold && (
        <div className="hold">
          <h3>Pending approval · {hold.reason}</h3>
          <p className="text-xs mt-1">
            Expires {new Date(hold.expires_at).toLocaleString()}
          </p>
          <div className="flex gap-4 items-center flex-wrap mt-4">
            <Link
              className="good inline-flex gap-1 items-center"
              href={"/hitl?approval=" + encodeURIComponent(hold.approval_id)}
            >
              Review in HITL Queue <ArrowUpRight size={16} />
            </Link>
            <button onClick={() => run(undefined, true)}>
              <RotateCcw size={15} />
              Replay Approved Call
            </button>
          </div>
        </div>
      )}
      {"result" in data && (
        <>
          <h3>Tool result</h3>
          <pre className="json">{JSON.stringify(data.result, null, 2)}</pre>
        </>
      )}
      <details className="mt-5">
        <summary className="muted cursor-pointer">Full response JSON</summary>
        <pre className="json">{JSON.stringify(data, null, 2)}</pre>
      </details>
    </section>
  );
}

export default function Playground() {
  const [llm, setLlm] = useState(false);
  const { busy } = useAgent();
  return (
    <>
      <div className="heading">
        <h1>Attack playground</h1>
        {!llm && <ClearAgent />}
      </div>
      <div
        role="group"
        aria-label="Proxy mode"
        className="grid gap-3 mb-5 md:grid-cols-2"
      >
        <button
          aria-pressed={!llm}
          onClick={() => setLlm(false)}
          className="flex-col"
        >
          <span>MCP Tool Proxy</span>
          <code className="text-xs">/v1/mcp/invoke</code>
        </button>
        <button
          disabled={busy}
          aria-pressed={llm}
          onClick={() => setLlm(true)}
          className="flex-col"
        >
          <span>LLM HTTP Proxy</span>
          <code className="text-xs">
            /v1/chat/completions &amp; /v1/messages
          </code>
        </button>
      </div>
      {llm ? <ModelPlayground /> : <ToolPlayground />}
    </>
  );
}

function ClearAgent() {
  const { clear, busy } = useAgent();
  return (
    <button onClick={clear} disabled={busy}>
      Clear session
    </button>
  );
}

function ToolPlayground() {
  const { draft, edit, run, busy, error } = useAgent();
  return (
    <>
      <fieldset
        disabled={busy}
        className="panel grid gap-4 p-5 sm:grid-cols-2 lg:grid-cols-[2fr_2fr_1fr_1fr]"
      >
        <label>
          Agent API key
          <input
            autoComplete="off"
            type="password"
            placeholder="In memory only"
            value={draft.agentKey}
            onChange={(e) => edit({ agentKey: e.target.value })}
          />
        </label>
        <label>
          Tenant ID
          <input
            placeholder="Tenant UUID"
            value={draft.tenant_id}
            onChange={(e) => edit({ tenant_id: e.target.value })}
          />
        </label>
        <label>
          Actor ID
          <input
            value={draft.actor_id}
            onChange={(e) => edit({ actor_id: e.target.value })}
          />
        </label>
        <label>
          Actor role
          <input
            value={draft.actor_role}
            onChange={(e) => edit({ actor_role: e.target.value })}
          />
        </label>
      </fieldset>
      <p className="muted mt-6 mb-3 text-sm">
        Choose a preset to send a live gateway request using this identity.
        Outcomes depend on tenant policies.
      </p>
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-5">
        {scenarios.map((scenario, index) => {
          const Icon = icons[index];
          return (
            <button
              className="scenario"
              disabled={busy}
              key={scenario.name}
              onClick={() => run(scenario)}
            >
              <Icon size={19} />
              {scenario.name}
            </button>
          );
        })}
      </div>
      {error && <p role="alert">{error}</p>}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="panel p-5 min-w-0">
          <div className="panelHead">
            <h2>
              <Braces />
              Request JSON
            </h2>
            <code className="text-xs muted">POST /v1/mcp/invoke</code>
          </div>
          <textarea
            aria-label="Request JSON"
            className="json"
            rows={13}
            spellCheck={false}
            disabled={busy}
            value={draft.json}
            onChange={(e) => edit({ json: e.target.value })}
          />
          <div className="actions">
            <button className="primary" disabled={busy} onClick={() => run()}>
              <Play size={15} />
              Send request
            </button>
          </div>
        </section>
        <ResponsePanel />
      </div>
    </>
  );
}
