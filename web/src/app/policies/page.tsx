"use client";

import { Plus, RefreshCw, SlidersHorizontal, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import {
  GatewayError,
  messageFor,
  type Admin,
  type Policy,
  type PolicyInput,
} from "../../lib/api";
import { Modal, useConsole } from "../console";

function CreatePolicy({
  admin,
  close,
  created,
}: {
  admin: Admin;
  close: () => void;
  created: (rule: Policy) => void;
}) {
  const [error, setError] = useState("");
  const [invalid, setInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <Modal
      title="Create policy"
      close={() => {
        if (!busy) close();
      }}
    >
      <form
        className="space-y-4"
        onSubmit={async (event) => {
          event.preventDefault();
          const data = new FormData(event.currentTarget);
          const input: PolicyInput = {
            name: String(data.get("name")).trim(),
            cel_expression: String(data.get("expression")).trim(),
            effect: data.get("effect") === "allow" ? "allow" : "deny",
            priority: Number(data.get("priority")),
            enabled: data.has("enabled"),
          };
          if (!input.name || !input.cel_expression) {
            setError("Enter a policy name and CEL expression.");
            return;
          }
          setBusy(true);
          setError("");
          setInvalid(false);
          try {
            created(await admin.create(input));
          } catch (err) {
            setInvalid(err instanceof GatewayError && err.status === 422);
            setError(messageFor(err));
            setBusy(false);
          }
        }}
      >
        <label>
          Policy name
          <input
            name="name"
            placeholder="Restrict external webhooks"
            required
          />
        </label>
        <div className="grid grid-cols-2 gap-4">
          <label>
            Effect
            <select name="effect" defaultValue="deny">
              <option value="deny">Deny</option>
              <option value="allow">Allow</option>
            </select>
          </label>
          <label>
            Priority
            <input
              name="priority"
              type="number"
              required
              min={-2147483648}
              max={2147483647}
              defaultValue={100}
            />
          </label>
        </div>
        <label>
          CEL expression
          <textarea
            name="expression"
            required
            rows={4}
            spellCheck={false}
            placeholder={'tool_name == "send_external_webhook"'}
            aria-invalid={invalid}
            aria-describedby={error ? "policy-error" : undefined}
          />
        </label>
        {error && (
          <p role="alert" id="policy-error">
            {invalid && "Check your CEL expression. "}
            {error}
          </p>
        )}
        <label className="flex items-center gap-2">
          <input type="checkbox" name="enabled" defaultChecked />
          Enabled
        </label>
        <div className="actions">
          <button type="button" disabled={busy} onClick={close}>
            Cancel
          </button>
          <button className="primary" disabled={admin.role !== "admin" || busy}>
            {busy ? "Creating…" : "Create policy"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function PolicyList({ admin }: { admin: Admin }) {
  const [rules, setRules] = useState<Policy[]>([]);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Policy>();

  useEffect(() => {
    let active = true;
    admin
      .policies()
      .then((data) => {
        if (active) setRules(data);
      })
      .catch((err) => {
        if (active) setError(messageFor(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [admin, revision]);

  async function update(rule: Policy, action: "toggle" | "delete") {
    setBusy(true);
    setError("");
    try {
      if (action === "toggle") {
        const changed = await admin.toggle(rule.id, !rule.enabled);
        setRules((items) =>
          items.map((item) => (item.id === rule.id ? changed : item)),
        );
      } else {
        await admin.remove(rule.id);
        setRules((items) => items.filter((item) => item.id !== rule.id));
      }
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setDeleting(undefined);
      setBusy(false);
    }
  }
  return (
    <>
      <div className="heading">
        <h1>Policies</h1>
        <div className="flex gap-3">
          <button
            aria-label="Refresh policies"
            disabled={busy || loading}
            onClick={() => {
              setLoading(true);
              setError("");
              setRevision(revision + 1);
            }}
          >
            <RefreshCw size={16} />
          </button>
          <button
            className="primary"
            disabled={admin.role !== "admin" || busy || loading}
            onClick={() => setCreating(true)}
          >
            <Plus size={17} />
            Create policy
          </button>
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      <section className="panel overflow-x-auto">
        {loading ? (
          <p className="empty">Loading policies…</p>
        ) : !rules.length ? (
          <p className="empty">
            {error
              ? "Refresh to retry."
              : "No policies yet. Create a rule to start evaluating tool calls."}
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Priority</th>
                <th>Name</th>
                <th>Effect</th>
                <th>CEL expression</th>
                <th>Enabled</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td>{rule.priority}</td>
                  <td>{rule.name}</td>
                  <td>
                    <span
                      className={
                        "badge " + (rule.effect === "allow" ? "good" : "bad")
                      }
                    >
                      {rule.effect}
                    </span>
                  </td>
                  <td>
                    <code>{rule.cel_expression}</code>
                  </td>
                  <td>
                    <button
                      role="switch"
                      aria-label={"Enable " + rule.name}
                      aria-checked={rule.enabled}
                      disabled={admin.role !== "admin" || busy}
                      onClick={() => update(rule, "toggle")}
                    >
                      <span />
                    </button>
                  </td>
                  <td>
                    <button
                      className="icon"
                      disabled={admin.role !== "admin" || busy}
                      aria-label={"Delete " + rule.name}
                      onClick={() => setDeleting(rule)}
                    >
                      <Trash2 size={17} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {creating && (
        <CreatePolicy
          admin={admin}
          close={() => setCreating(false)}
          created={(rule) => {
            setRules((items) =>
              [...items, rule].sort(
                (a, b) => a.priority - b.priority || a.id.localeCompare(b.id),
              ),
            );
            setCreating(false);
            setError("");
          }}
        />
      )}
      {deleting && (
        <Modal
          title="Delete policy?"
          close={() => {
            if (!busy) setDeleting(undefined);
          }}
        >
          <p className="break-words">
            Permanently remove “{deleting.name}” from this tenant?
          </p>
          <div className="actions">
            <button disabled={busy} onClick={() => setDeleting(undefined)}>
              Cancel
            </button>
            <button
              className="danger"
              disabled={admin.role !== "admin" || busy}
              onClick={() => update(deleting, "delete")}
            >
              {busy ? "Deleting…" : "Delete policy"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

export default function Policies() {
  const { admin, connect } = useConsole();
  if (admin) return <PolicyList admin={admin} />;
  return (
    <>
      <div className="heading">
        <h1>Policies</h1>
      </div>
      <section className="panel empty">
        <SlidersHorizontal className="mx-auto mb-4" />
        <h2>Connect to manage policies</h2>
        <p className="muted my-4">
          Use your tenant’s admin key to view and edit CEL rules.
        </p>
        <button className="primary" onClick={connect}>
          Connect admin
        </button>
      </section>
    </>
  );
}
