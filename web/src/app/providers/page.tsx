"use client";

import { useRef, useState, type FormEvent } from "react";
import {
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  messageFor,
  providerNames,
  type Admin,
  type Provider,
  type ProviderView,
} from "../../lib/api";
import { AdminPrompt, useRows } from "../admin-data";
import { Modal, useConsole } from "../console";

const origins = {
  openai: "https://api.openai.com",
  anthropic: "https://api.anthropic.com",
};
type Action =
  | { type: "add" }
  | { type: "rotate" | "delete"; row: ProviderView };

function CredentialDialog({
  admin,
  action,
  close,
  refresh,
  existing,
}: {
  admin: Admin;
  action: Action;
  close: () => void;
  refresh: () => void;
  existing: ProviderView[];
}) {
  const row = action.type === "add" ? undefined : action.row;
  const [provider, setProvider] = useState<Provider>(
    row?.provider ??
      (existing.some((p) => p.provider === "openai") ? "anthropic" : "openai"),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const secret = useRef<HTMLInputElement>(null);
  const removing = action.type === "delete";
  const configured = existing.find((p) => p.provider === provider);
  function dismiss() {
    if (busy) return;
    if (secret.current) secret.current.value = "";
    close();
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    setBusy(true);
    setError("");
    try {
      if (action.type === "delete") await admin.deleteProvider(action.row.id);
      else {
        // Keep the write-only value out of React state and clear it before awaiting I/O.
        const input = secret.current!;
        const api_key = input.value;
        input.value = "";
        if (action.type === "rotate")
          await admin.updateProvider(action.row.id, { api_key });
        else {
          const fields = new FormData(form);
          const origin = String(fields.get("origin") ?? "").trim();
          await admin.saveProvider({
            provider,
            key_label: String(fields.get("label")),
            api_key,
            ...(origin ? { upstream_base_url: origin } : {}),
          });
        }
      }
      refresh();
      close();
    } catch (err) {
      setError(messageFor(err));
      setBusy(false);
    }
  }
  return (
    <Modal
      title={
        removing
          ? "Delete provider key?"
          : row
            ? "Rotate provider key"
            : "Add / Rotate Provider Key"
      }
      close={dismiss}
    >
      <form autoComplete="off" onSubmit={submit}>
        <fieldset disabled={admin.role !== "admin" || busy} className="grid gap-4 min-w-0">
          {row ? (
            <p className="break-all">
              {providerNames[row.provider]} · {row.key_label} ·{" "}
              <code>••••{row.key_last4.slice(-4)}</code>
            </p>
          ) : (
            <>
              <label>
                Provider
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as Provider)}
                >
                  <option value="openai">OpenAI</option>
                  <option value="anthropic">Anthropic</option>
                </select>
              </label>
              <label>
                Key label
                <input
                  key={provider}
                  name="label"
                  required
                  defaultValue={configured?.key_label ?? "default"}
                  maxLength={64}
                  pattern="[a-zA-Z0-9_.\-]{1,64}"
                  title="Use letters, digits, dots, underscores and hyphens."
                />
              </label>
            </>
          )}
          {removing ? (
            <p className="muted">
              Model requests for this provider will fail until a new key is
              configured. This cannot be undone.
            </p>
          ) : (
            <>
              {configured && (
                <p className="muted text-sm">
                  Saving replaces the current {providerNames[provider]} key. The
                  provider will stay{" "}
                  {configured.is_active ? "active" : "disabled"}.
                </p>
              )}
              <label>
                Provider API key
                <input
                  type="password"
                  autoComplete="off"
                  ref={secret}
                  required
                  minLength={12}
                  maxLength={1024}
                  placeholder="Write-only credential"
                  key={"secret-" + provider}
                />
              </label>
              {!row && (
                <label>
                  Upstream base URL <span className="muted">(optional)</span>
                  <input
                    type="url"
                    name="origin"
                    key={"origin-" + provider}
                    placeholder={origins[provider]}
                    spellCheck={false}
                  />
                  <span className="muted text-xs block mt-2">
                    Leave blank or use exactly {origins[provider]}.
                  </span>
                </label>
              )}
              <p className="muted text-sm">
                The gateway encrypts this key. Only its final four characters
                can be viewed later.
              </p>
            </>
          )}
        </fieldset>
        {error && <p role="alert">{error}</p>}
        <div className="actions">
          <button type="button" disabled={busy} onClick={dismiss}>
            Cancel
          </button>
          <button disabled={admin.role !== "admin" || busy} className={removing ? "danger" : "primary"}>
            {busy
              ? "Working…"
              : removing
                ? "Delete key"
                : configured
                  ? "Rotate key"
                  : "Save key"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Vault({ admin }: { admin: Admin }) {
  const list = useRows(admin.providers);
  const [action, setAction] = useState<Action>();
  const [updating, setUpdating] = useState<string>();
  const [error, setError] = useState("");
  async function toggle(row: ProviderView) {
    setError("");
    setUpdating(row.id);
    try {
      await admin.updateProvider(row.id, { is_active: !row.is_active });
      list.refresh();
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setUpdating(undefined);
    }
  }
  return (
    <>
      <div className="heading">
        <div>
          <h1>Providers</h1>
          <p className="muted text-sm mt-1">
            Manage the encrypted API keys used for this tenant’s model requests.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            aria-label="Refresh providers"
            disabled={list.loading || !!updating}
            onClick={() => {
              setError("");
              list.refresh();
            }}
          >
            <RefreshCw size={16} />
          </button>
          <button
            className="primary"
            disabled={admin.role !== "admin" || !list.rows || !!updating}
            onClick={() => setAction({ type: "add" })}
          >
            <Plus size={17} />
            Add / Rotate Provider Key
          </button>
        </div>
      </div>
      {(error || list.error) && <p role="alert">{error || list.error}</p>}
      <section className="panel overflow-x-auto">
        {list.loading && (
          <p className="empty" role="status">
            Loading providers…
          </p>
        )}
        {list.rows?.length === 0 && (
          <div className="empty">
            <KeyRound className="mx-auto mb-4" />
            <h2>No provider keys yet</h2>
            <p className="muted mt-2">
              Add an OpenAI or Anthropic key to enable model requests.
            </p>
          </div>
        )}
        {!!list.rows?.length && (
          <table aria-label="Provider credentials">
            <thead>
              <tr>
                <th>Provider</th>
                <th>Key label</th>
                <th>Upstream origin</th>
                <th>Status</th>
                <th>Updated</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {list.rows.map((row) => (
                <tr key={row.id}>
                  <td>
                    <span className="badge text-sky-300">
                      {providerNames[row.provider]}
                    </span>
                  </td>
                  <td>
                    {row.key_label}
                    <code className="block mt-1">
                      ••••{row.key_last4.slice(-4)}
                    </code>
                  </td>
                  <td className="muted">{row.upstream_base_url}</td>
                  <td>
                    <div className="flex items-center gap-2">
                      <button
                        disabled={admin.role !== "admin" || !!updating}
                        role="switch"
                        aria-label={providerNames[row.provider] + " active"}
                        aria-checked={row.is_active}
                        onClick={() => toggle(row)}
                      >
                        <span />
                      </button>
                      <span
                        className={
                          "badge " + (row.is_active ? "good" : "muted")
                        }
                      >
                        {updating === row.id
                          ? "Saving…"
                          : row.is_active
                            ? "Active"
                            : "Disabled"}
                      </span>
                    </div>
                  </td>
                  <td>
                    <time dateTime={row.updated_at}>
                      {new Date(row.updated_at).toLocaleString()}
                    </time>
                  </td>
                  <td>
                    <div className="flex gap-2">
                      <button
                        disabled={admin.role !== "admin" || !!updating}
                        onClick={() => setAction({ type: "rotate", row })}
                      >
                        <RotateCw size={14} />
                        Rotate
                      </button>
                      <button
                        className="icon"
                        disabled={admin.role !== "admin" || !!updating}
                        aria-label={
                          "Delete " + providerNames[row.provider] + " key"
                        }
                        onClick={() => setAction({ type: "delete", row })}
                      >
                        <Trash2 size={16} className="bad" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <p className="muted flex items-center gap-2 text-sm mt-5">
        <ShieldCheck size={16} />
        One credential per provider. Review tenant policies before enabling live
        traffic.
      </p>
      {action && (
        <CredentialDialog
          admin={admin}
          action={action}
          existing={list.rows ?? []}
          close={() => setAction(undefined)}
          refresh={() => {
            setError("");
            list.refresh();
          }}
        />
      )}
    </>
  );
}

export default function Providers() {
  const { admin } = useConsole();
  return admin ? <Vault admin={admin} /> : <AdminPrompt title="Providers" />;
}
