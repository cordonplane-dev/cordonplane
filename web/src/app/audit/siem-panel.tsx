import { useRef, useState, type FormEvent } from "react";
import { type Admin, type Sink, messageFor } from "../../lib/api";
import { useRows } from "../admin-data";

export function SiemPanel({ admin }: { admin: Admin }) {
  const list = useRows(admin.sinks);
  const dialog = useRef<HTMLDialogElement>(null);
  const [editing, setEditing] = useState<Sink>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  function open(sink?: Sink) {
    setEditing(sink);
    setNotice("");
    setError("");
    dialog.current?.showModal();
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    // Keep the credential out of React state. Reset the DOM on submit and close.
    const data = new FormData(form);
    const signing_secret = String(data.get("signing_secret"));
    form.reset();
    setBusy(true);
    setError("");
    try {
      if (editing) {
        await admin.patchSink(editing.id, { signing_secret });
      } else {
        await admin.addSink({
          name: String(data.get("name")).trim(),
          endpoint_url: String(data.get("url")).trim(),
          signing_secret,
        });
      }
      dialog.current?.close();
      list.refresh();
      setNotice(editing ? "Signing secret rotated." : "Webhook added.");
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setBusy(false);
    }
  }

  async function change(sink: Sink, action: "test" | "toggle" | "delete") {
    if (action === "delete" && !window.confirm("Delete webhook " + sink.name + "?")) return;
    setBusy(true);
    setNotice("");
    try {
      if (action === "test") {
        const result = await admin.testSink(sink.id);
        setNotice(sink.name + " test " + result.status +
          (result.http_code ? " (HTTP " + result.http_code + ")" : ""));
      } else if (action === "toggle") {
        await admin.patchSink(sink.id, { is_active: !sink.is_active });
      } else {
        await admin.deleteSink(sink.id);
      }
      list.refresh();
    } catch (err) {
      setNotice(messageFor(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="panel p-4 mb-4">
      <summary className="cursor-pointer font-semibold">SIEM Webhooks</summary>
      <div className="flex flex-wrap items-center justify-between gap-3 my-4">
        <p className="muted text-sm">Signed audit metadata only. Delivery is best effort.</p>
        <div className="flex gap-2">
          <button disabled={busy || list.loading} onClick={list.refresh}>Refresh</button>
          <button className="primary" disabled={admin.role !== "admin" || busy} onClick={() => open()}>Add webhook</button>
        </div>
      </div>
      {notice && <p role="status">{notice}</p>}
      {list.error && <p role="alert">{list.error}</p>}
      {list.loading && <p role="status">Loading webhooks...</p>}
      {list.rows?.length === 0 && <p className="muted">No webhooks configured.</p>}
      {list.rows?.map((sink) => (
        <article key={sink.id} className="border-t border-slate-700 py-4 space-y-2">
          <h2>{sink.name} <span className={sink.is_active ? "good" : "muted"}>
            {sink.is_active ? "Active" : "Paused"}
          </span></h2>
          <p className="text-sm break-all">{sink.endpoint_url}</p>
          <p className="muted text-sm">
            Secret ****{sink.secret_last4} &middot; {sink.last_delivery_status ?? "No deliveries"}
            {sink.last_delivery_at && " at " + new Date(sink.last_delivery_at).toLocaleString()}
          </p>
          <div className="flex flex-wrap gap-2">
            <button disabled={admin.role !== "admin" || busy} onClick={() => change(sink, "test")}>Send Test Event</button>
            <button disabled={admin.role !== "admin" || busy} onClick={() => change(sink, "toggle")}>
              {sink.is_active ? "Pause" : "Activate"}
            </button>
            <button disabled={admin.role !== "admin" || busy} onClick={() => open(sink)}>Rotate secret</button>
            <button disabled={admin.role !== "admin" || busy} className="danger" onClick={() => change(sink, "delete")}>Delete</button>
          </div>
        </article>
      ))}
      <dialog ref={dialog} aria-labelledby="siem-title" onCancel={(e) => {
        if (busy) e.preventDefault();
      }} onClose={() => {
        dialog.current?.querySelector("form")?.reset();
        setEditing(undefined);
        setError("");
      }}>
        <form className="p-5 space-y-4" autoComplete="off" onSubmit={save}>
          <h2 id="siem-title">{editing ? "Rotate secret for " + editing.name : "Add webhook"}</h2>
          {!editing && <>
            <label>Name<input name="name" required maxLength={80} placeholder="Security operations" /></label>
            <label>Public HTTPS endpoint<input type="url" name="url" required maxLength={2048}
              placeholder="https://collector.example.com/audit" /></label>
            <p className="muted text-sm">Use a credential-free URL without a query or fragment.</p>
          </>}
          <label>Signing secret<input name="signing_secret" type="password" autoComplete="new-password"
            required minLength={12} maxLength={1024} placeholder="12 or more printable ASCII characters" /></label>
          {error && <p role="alert">{error}</p>}
          <div className="flex gap-2 justify-end">
            <button type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button>
            <button className="primary" disabled={admin.role !== "admin" || busy}>{busy ? "Saving..." : "Save"}</button>
          </div>
        </form>
      </dialog>
    </details>
  );
}
