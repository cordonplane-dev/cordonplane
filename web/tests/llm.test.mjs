// Run with node --test tests/llm.test.mjs on Node 24 or later.
import test from "node:test";
import assert from "node:assert/strict";
import { adminClient, GatewayError, invokeModel } from "../src/lib/api.ts";

const input = {
  model: "test",
  max_tokens: 32,
  stream: true,
  messages: [{ role: "user", content: "Hi" }],
};

function events(text) {
  const bytes = new TextEncoder().encode(text);
  return new Response(
    new ReadableStream({
      start(controller) {
        for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
        controller.close();
      },
    }),
    { headers: { "Content-Type": "text/event-stream; charset=utf-8" } },
  );
}

function send(provider, updates, body = input) {
  return invokeModel(
    provider,
    "fixture-agent",
    body,
    new AbortController().signal,
    (part) => updates.push(part),
  );
}

test("OpenAI preserves UTF-8, CRLF, multiple data lines, text and final usage", (t) => {
  const updates = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(new URL(url).pathname, "/v1/chat/completions");
    assert.equal(options.headers.Authorization, "Bearer fixture-agent");
    assert.deepEqual(JSON.parse(options.body), input);
    assert.equal(options.credentials, "omit");
    return events(
      ': ping\r\n\r\ndata: {"choices":\r\ndata: [{"delta":{"content":"hé"}}]}\r\n\r\ndata: {"choices":[{"delta":{"content":"llo"}}]}\n\ndata: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":2}}\n\ndata: [DONE]\n\n',
    );
  });
  return send("openai", updates).then(() => {
    assert.equal(updates[1].text, "hé");
    assert.equal(updates.at(-1).text, "héllo");
    assert.equal(updates.at(-1).usage.completion_tokens, 2);
  });
});

test("Anthropic combines starting and final usage around incremental text", async (t) => {
  const updates = [];
  t.mock.method(globalThis, "fetch", async (url) => {
    assert.equal(new URL(url).pathname, "/v1/messages");
    return events(
      'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1}}}\n\ndata: {"type":"content_block_delta","delta":{"text":"hello"}}\n\ndata: {"type":"message_delta","usage":{"output_tokens":3}}\n\ndata: {"type":"message_stop"}\n\n',
    );
  });
  await send("anthropic", updates);
  assert.deepEqual(updates.at(-1).usage, {
    input_tokens: 12,
    output_tokens: 3,
  });
  assert.equal(updates.at(-1).text, "hello");
});

test("unexpected EOF, malformed frames and provider errors cannot report success", async (t) => {
  const bodies = [
    'data: {"choices":[]}\n\n',
    "data: broken\n\n",
    'event: error\ndata: {"error":"private upstream detail"}\n\n',
  ];
  t.mock.method(globalThis, "fetch", async () => events(bodies.shift()));
  while (bodies.length)
    await assert.rejects(
      send("openai", []),
      (e) => e instanceof GatewayError && !e.message.includes("private"),
    );
});

test("JSON metadata and 403 reason are preserved", async (t) => {
  const replies = [
    Response.json({
      usage: { input_tokens: 19 },
      audit_event_id: "evt",
      pii_redaction: { EMAIL_ADDRESS: 1 },
    }),
    Response.json({ detail: "matched_deny" }, { status: 403 }),
  ];
  t.mock.method(globalThis, "fetch", async () => replies.shift());
  const updates = [];
  await send("anthropic", updates, { ...input, stream: false });
  assert.equal(updates.at(-1).audit_event_id, "evt");
  assert.equal(updates.at(-1).redaction_counts.EMAIL_ADDRESS, 1);
  await assert.rejects(
    send("openai", updates),
    (e) => e.status === 403 && e.message.includes("matched_deny"),
  );
});

test("vault mutations use admin auth, no URL credentials and safe errors", async (t) => {
  const admin = adminClient("fixture-admin");
  const methods = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(options.headers.Authorization, "Bearer fixture-admin");
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    const path = new URL(url);
    assert.equal(path.search, "");
    assert.equal(
      path.pathname,
      options.method === "DELETE" || options.method === "PATCH"
        ? "/v1/admin/providers/sample"
        : "/v1/admin/providers",
    );
    methods.push(options.method);
    if (options.method === "POST")
      return Response.json({ detail: "sensitive-value" }, { status: 422 });
    if (options.method === "DELETE") return new Response(null, { status: 204 });
    return Response.json([]);
  });
  await admin.providers();
  await assert.rejects(
    admin.saveProvider({ provider: "openai", api_key: "sensitive-value" }),
    (e) => e.status === 422 && !e.message.includes("sensitive-value"),
  );
  await admin.updateProvider("sample", { is_active: false });
  await admin.updateProvider("sample", { api_key: "replacement-value" });
  await admin.deleteProvider("sample");
  assert.deepEqual(methods, ["GET", "POST", "PATCH", "PATCH", "DELETE"]);
});
