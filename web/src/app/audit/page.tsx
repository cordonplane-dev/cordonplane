"use client";

import { useCallback, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  type AuditEvent,
  providerNames,
  type Admin,
  type Verification,
  messageFor,
} from "../../lib/api";
import { SiemPanel } from "./siem-panel";
import { useConsole } from "../console";
import { AdminPrompt, Digest, useRows } from "../admin-data";

const pageSize = 20;

const vaultActions: Record<string, string> = {
  provider_create: "Provider key added",
  provider_rotate: "Provider key rotated",
  provider_toggle: "Provider status changed",
  provider_delete: "Provider key deleted",
};

function Activity({ event }: { event: AuditEvent }) {
  const usage = event.llm_usage;
  if (!usage)
    return (
      <>
        {Object.hasOwn(vaultActions, event.tool_name)
          ? vaultActions[event.tool_name]
          : event.tool_name}
      </>
    );
  const redactions = Object.entries(usage.redaction_counts ?? {});
  return (
    <div className="min-w-48">
      <strong>
        {usage.provider ? providerNames[usage.provider] : "LLM"} · {usage.model}
      </strong>
      <div className="text-xs muted mt-1">
        {usage.stream ? "SSE" : "JSON"} · {usage.reason}{" "}
        {usage.latency_ms != null && " · " + usage.latency_ms + " ms"}
      </div>
      <details className="mt-2 text-xs">
        <summary className="cursor-pointer good">Usage and redactions</summary>
        <p className="mt-2">
          Tokens · {usage.input_tokens ?? "—"} in / {usage.output_tokens ?? "—"}{" "}
          out
        </p>
        {usage.cost_usd != null && (
          <p>
            Cost · ${usage.cost_usd.toFixed(6)}{" "}
            {usage.estimated && "(estimated)"}
          </p>
        )}
        {redactions.length ? (
          redactions.map(([name, count]) => (
            <p key={name}>
              {name} × {count}
            </p>
          ))
        ) : (
          <p>No redactions recorded</p>
        )}
        <p className="muted mt-1">Event ID · {event.id}</p>
      </details>
    </div>
  );
}

function Audit({ admin }: { admin: Admin }) {
  const [page, setPage] = useState(0);
  const [report, setReport] = useState<Verification>();
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");
  // Ask for one extra row so a full last page never offers an empty next page.
  const load = useCallback(
    () => admin.audit(pageSize + 1, page * pageSize),
    [admin, page],
  );
  const list = useRows(load);
  const loadLatest = useCallback(() => admin.anchors(1), [admin]);
  const anchors = useRows(loadLatest);
  const latest = anchors.rows?.[0];
  const [anchoring, setAnchoring] = useState(false);
  const [exporting, setExporting] = useState(false);
  const busy = verifying || anchoring || exporting;
  const rows = list.rows?.slice(0, pageSize);

  async function download() {
    if (!rows?.length) return;
    const from = rows[rows.length - 1].seq;
    const to = rows[0].seq;
    setExporting(true);
    setError("");
    try {
      const blob = await admin.exportAudit(from, to, rows.length);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = "audit-" + from + "-" + to + ".ndjson";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setExporting(false);
    }
  }

  async function anchor() {
    setAnchoring(true);
    setError("");
    try {
      await admin.anchor();
      await verify();
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setAnchoring(false);
      anchors.refresh();
    }
  }
  async function verify() {
    setReport(undefined);
    setError("");
    setVerifying(true);
    try {
      setReport(await admin.verify());
      anchors.refresh();
      list.refresh();
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setVerifying(false);
    }
  }
  const valid = report?.verified;
  const title = report?.tail_truncation_detected
    ? "Audit tail truncated"
    : report?.anchor_mismatch
      ? "Checkpoint signature or hash mismatch"
      : report?.anchor_status === "sink_unavailable"
        ? "External verification unavailable"
        : valid ? "Chain verified" : "Chain tampered";
  return (
    <>
      <div className="heading">
        <h1>Audit log</h1>
        <div className="flex flex-wrap gap-3">
          <button
            aria-label="Refresh audit events"
            disabled={busy || list.loading}
            onClick={() => {
              setReport(undefined);
              setError("");
              list.refresh();
              anchors.refresh();
            }}
          >
            <RefreshCw size={16} />
          </button>
          <button title="Download the visible sequence range" disabled={busy || !rows?.length} onClick={download}>
            {exporting ? "Exporting..." : "Export NDJSON"}
          </button>
          <button disabled={admin.role !== "admin" || busy} onClick={anchor}>
            {anchoring ? "Anchoring…" : "Anchor Chain Head"}
          </button>
          <button className="primary" disabled={admin.role !== "admin" || busy} onClick={verify}>
            <ShieldCheck size={18} />
            {verifying ? "Verifying…" : "Verify Hash Chain"}
          </button>
        </div>
      </div>
      <SiemPanel admin={admin} />
      <div className="panel p-4 mb-4" aria-live="polite">
        <h2>Latest recorded checkpoint</h2>
        {anchors.loading ? "Loading…" : anchors.error ? (
          <p role="alert">{anchors.error}</p>
        ) : latest ? (
          <p className="text-sm mt-2">
            Sequence {latest.anchored_seq} · {latest.storage_backend} ·{" "}
            <time dateTime={latest.created_at}>{new Date(latest.created_at).toLocaleString()}</time>
          </p>
        ) : "No checkpoint recorded for this tenant."}
      </div>
      {report && (
        <section
          role={valid ? "status" : "alert"}
          className={"verification " + (valid ? "good" : "bad")}
        >
          <h2>
            {valid ? <ShieldCheck /> : <ShieldAlert />}
            {title} · {report.event_count} events
          </h2>
          <p>External anchor · {report.anchor_status}</p>
          {report.anchor_status === "not_anchored" && (
            <p>Internal check only. Missing recent events may go undetected.</p>
          )}
          <p className="text-sm mt-2 break-all">
            Chain head <code>{report.chain_head_hash}</code>
          </p>
        </section>
      )}
      {error && <p role="alert">{error}</p>}
      {list.error && <p role="alert">{list.error}</p>}
      <section className="panel">
        {list.loading && (
          <p className="empty" role="status">
            Loading audit events…
          </p>
        )}
        {list.rows && !list.rows.length && (
          <p className="empty">No audit events yet.</p>
        )}
        {!!list.rows?.length && (
          <div className="overflow-x-auto">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Activity</th>
                  <th>Decision</th>
                  <th>Event hash</th>
                  <th>Previous hash</th>
                </tr>
              </thead>
              <tbody>
                {list.rows.slice(0, pageSize).map((event) => (
                  <tr key={event.id}>
                    <td>{event.seq}</td>
                    <td>
                      <time dateTime={event.created_at}>
                        {new Date(event.created_at).toLocaleString()}
                      </time>
                    </td>
                    <td>{event.actor_id}</td>
                    <td>
                      <Activity event={event} />
                    </td>
                    <td>
                      <span className={"badge " + event.decision}>
                        {event.decision}
                      </span>
                    </td>
                    <td>
                      <Digest value={event.event_hash} />
                    </td>
                    <td>
                      <Digest value={event.prev_hash} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="panelHead p-4 border-t border-slate-700">
          <span className="muted text-sm">Page {page + 1}</span>
          <div className="flex gap-2">
            <button
              disabled={!page || list.loading}
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeft size={16} />
              Previous
            </button>
            <button
              disabled={!list.rows || list.rows.length <= pageSize}
              onClick={() => setPage(page + 1)}
            >
              Next
              <ChevronRight size={16} />
            </button>
          </div>
        </div>
      </section>
    </>
  );
}

export default function AuditPage() {
  const { admin } = useConsole();
  return admin ? <Audit admin={admin} /> : <AdminPrompt title="Audit log" />;
}
