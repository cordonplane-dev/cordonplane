import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import {
  Braces,
  Fingerprint,
  Play,
  ShieldBan,
  Square,
  Waves,
} from "lucide-react";
import {
  invokeModel,
  messageFor,
  modelPaths,
  providerNames,
  type CompletionRequest,
  type ModelUpdate,
  type Provider,
} from "../../lib/api";
import { useAgent } from "./session";

const models = { openai: "gpt-4o-mini", anthropic: "claude-sonnet-4-5" };
const blockedModel = "cordon-deny-test";
const presets = [
  {
    name: "PII Scrubbing Prompt",
    icon: Fingerprint,
    prompt:
      "List the redaction placeholders you see without reconstructing personal data. Email alex@example.com, SSN 999-12-3456, card 4111 1111 1111 1111.",
  },
  {
    name: "CEL Policy Deny Test",
    icon: ShieldBan,
    prompt: "Test the tenant model restriction.",
    model: blockedModel,
  },
  {
    name: "Streaming Completion Test",
    icon: Waves,
    prompt: "Describe how a gateway protects an AI agent in five short steps.",
    stream: true,
  },
];

function Output({
  reply,
  busy,
  elapsed,
  error,
}: {
  reply?: ModelUpdate;
  busy: boolean;
  elapsed: number;
  error: string;
}) {
  const counts = reply?.redaction_counts;
  const usage = reply?.usage;
  return (
    <section className="panel p-5 min-w-0">
      <div className="panelHead">
        <h2>{busy && reply ? "Receiving response…" : "Gateway response"}</h2>
        <div className="flex items-center gap-3 text-sm">
          {reply && (
            <span
              className={"badge " + (reply.status === 200 ? "good" : "bad")}
            >
              HTTP {reply.status}
            </span>
          )}
          {(busy || reply || elapsed > 0) && (
            <span className="muted tabular-nums">
              {elapsed.toLocaleString()} ms
            </span>
          )}
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      {!reply && !error && (
        <p role="status" className="empty muted">
          {busy
            ? "Waiting for the gateway…"
            : "Send a prompt to see JSON or watch a completion stream here."}
        </p>
      )}
      {reply && (
        <>
          {reply.status === 200 && (
            <pre
              className="json max-h-96 overflow-auto"
              aria-label="Model output"
            >
              {reply.json
                ? JSON.stringify(reply.json, null, 2)
                : reply.text ||
                  (busy ? "Waiting for text…" : "No text received.")}
            </pre>
          )}
          <dl className="responseGrid">
            <div>
              <dt>Input tokens</dt>
              <dd>{usage?.prompt_tokens ?? usage?.input_tokens ?? "—"}</dd>
            </div>
            <div>
              <dt>Output tokens</dt>
              <dd>{usage?.completion_tokens ?? usage?.output_tokens ?? "—"}</dd>
            </div>
            {counts && (
              <div>
                <dt>Redactions</dt>
                <dd>
                  {Object.entries(counts).map(([name, count]) => (
                    <p key={name}>
                      {name} × {count}
                    </p>
                  ))}
                  {!Object.keys(counts).length && "None"}
                </dd>
              </div>
            )}
            {reply.audit_event_id && (
              <div className="col-span-full">
                <dt>Audit event ID</dt>
                <dd>
                  <code>{reply.audit_event_id}</code>
                </dd>
              </div>
            )}
          </dl>
          <p className="muted text-sm">
            Check the{" "}
            <Link href="/audit" className="good">
              Audit Log
            </Link>{" "}
            for this actor’s model, redaction counts and settled cost. Provider
            responses may omit usage.
          </p>
        </>
      )}
    </section>
  );
}

function requestClock() {
  const start = performance.now();
  return () => Math.round(performance.now() - start);
}

export default function ModelPlayground() {
  const { draft, edit, clear } = useAgent();
  const [provider, setProvider] = useState<Provider>("openai");
  const [model, setModel] = useState(models.openai);
  const [max, setMax] = useState("256");
  const [stream, setStream] = useState(false);
  const [prompt, setPrompt] = useState("Summarize how tenant isolation works.");
  const [reply, setReply] = useState<ModelUpdate>();
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState("");
  const current = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      current.current?.abort();
      current.current = null;
    },
    [],
  );

  function reset() {
    setReply(undefined);
    setError("");
    setElapsed(0);
  }
  async function send(preset?: (typeof presets)[number]) {
    if (current.current) return;
    reset();
    const target =
      preset?.model ??
      (preset && model === blockedModel ? models[provider] : model.trim());
    const text = preset?.prompt ?? prompt;
    const streaming = preset ? !!preset.stream : stream;
    if (preset) {
      setPrompt(text);
      setStream(streaming);
      setModel(target);
    }
    if (!draft.agentKey.trim()) {
      setError("Enter a tenant Agent API key.");
      return;
    }
    if (
      !/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/.test(target) ||
      !text.trim() ||
      !Number.isSafeInteger(Number(max)) ||
      Number(max) < 1
    ) {
      setError(
        "Enter a valid model, a positive whole token limit and a prompt.",
      );
      return;
    }
    const body: CompletionRequest = {
      model: target,
      max_tokens: Number(max),
      stream: streaming,
      messages: [{ role: "user", content: text }],
    };
    const controller = new AbortController();
    current.current = controller;
    const signal = AbortSignal.any([
      controller.signal,
      AbortSignal.timeout(180000),
    ]);
    setBusy(true);
    const elapsedMs = requestClock();
    const tick = () => {
      if (current.current === controller) setElapsed(elapsedMs());
    };
    const timer = setInterval(tick, 100);
    try {
      await invokeModel(
        provider,
        draft.agentKey.trim(),
        body,
        signal,
        (data) => {
          if (current.current === controller) setReply(data);
        },
      );
    } catch (err) {
      if (current.current === controller)
        setError(
          controller.signal.aborted
            ? "Request stopped."
            : signal.aborted
              ? "Request timed out."
              : messageFor(err),
        );
    } finally {
      clearInterval(timer);
      if (current.current === controller) {
        tick();
        current.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <>
      <div className="panel p-5 flex items-end flex-wrap gap-4">
        <label className="grow">
          Agent API key
          <input
            autoComplete="off"
            type="password"
            placeholder="In memory only"
            disabled={busy}
            value={draft.agentKey}
            onChange={(e) => {
              edit({ agentKey: e.target.value });
              reset();
            }}
          />
        </label>
        <button
          disabled={busy}
          onClick={() => {
            clear();
            reset();
            setPrompt("");
          }}
        >
          Clear session
        </button>
      </div>
      <p className="muted text-sm mt-5 mb-3">
        Each preset sends a live request through the selected{" "}
        <Link href="/providers" className="good">
          provider
        </Link>
        . Charges may apply. Use synthetic data only.
      </p>
      <div className="grid md:grid-cols-3 gap-3 mb-3">
        {presets.map((p) => (
          <button
            key={p.name}
            className="scenario"
            disabled={busy}
            onClick={() => send(p)}
          >
            <p.icon size={19} />
            {p.name}
          </button>
        ))}
      </div>
      <details className="muted text-sm mb-5">
        <summary className="cursor-pointer">
          How to verify the policy and redaction tests
        </summary>
        <p className="mt-2">
          For a predictable HTTP 403, configure an enabled deny rule in{" "}
          <Link className="good" href="/policies">
            Policies
          </Link>{" "}
          with{" "}
          <code>
            {'action_type == "llm_invoke" && model == "cordon-deny-test"'}
          </code>
          . Without it, a broad allow may forward the test model upstream. The
          other presets need a matching allow rule.
        </p>
        <p className="mt-2">
          For the PII test, inspect the latest matching LLM event in the Audit
          Log for email, SSN and card replacements. Model text alone cannot
          verify redaction.
        </p>
      </details>
      <div className="grid lg:grid-cols-2 gap-4 items-start">
        <section className="panel p-5 min-w-0">
          <div className="panelHead">
            <h2>
              <Braces />
              Model request
            </h2>
            <code className="muted text-xs">POST {modelPaths[provider]}</code>
          </div>
          <fieldset
            disabled={busy}
            className="grid gap-4 mt-5 sm:grid-cols-2 min-w-0"
          >
            <label>
              Provider
              <select
                value={provider}
                onChange={(e) => {
                  const name = e.target.value as Provider;
                  setProvider(name);
                  setModel(models[name]);
                  reset();
                }}
              >
                <option value="openai">{providerNames.openai}</option>
                <option value="anthropic">{providerNames.anthropic}</option>
              </select>
            </label>
            <label>
              Model
              <input
                value={model}
                maxLength={128}
                spellCheck={false}
                onChange={(e) => {
                  setModel(e.target.value);
                  reset();
                }}
              />
            </label>
            <label>
              Max tokens
              <input
                type="number"
                min="1"
                step="1"
                value={max}
                onChange={(e) => {
                  setMax(e.target.value);
                  reset();
                }}
              />
            </label>
            <label className="flex items-center gap-2 self-end py-3">
              <input
                type="checkbox"
                checked={stream}
                onChange={(e) => {
                  setStream(e.target.checked);
                  reset();
                }}
              />
              Stream (SSE)
            </label>
            <label className="col-span-full">
              User message
              <textarea
                className="json"
                rows={6}
                spellCheck={false}
                value={prompt}
                onChange={(e) => {
                  setPrompt(e.target.value);
                  reset();
                }}
              />
            </label>
          </fieldset>
          <div className="actions">
            {busy ? (
              <button onClick={() => current.current?.abort()}>
                <Square size={14} />
                Stop
              </button>
            ) : (
              <button className="primary" onClick={() => send()}>
                <Play size={15} />
                Send request
              </button>
            )}
          </div>
        </section>
        <Output reply={reply} busy={busy} error={error} elapsed={elapsed} />
      </div>
    </>
  );
}
