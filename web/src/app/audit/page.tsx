"use client";

import { useCallback, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { type Admin, type Verification, messageFor } from "../../lib/api";
import { useConsole } from "../console";
import { AdminPrompt, Digest, useRows } from "../admin-data";

const pageSize = 20;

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
  async function verify() {
    setReport(undefined);
    setError("");
    setVerifying(true);
    try {
      setReport(await admin.verify());
      list.refresh();
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setVerifying(false);
    }
  }
  const valid = report?.status === "valid";
  return (
    <>
      <div className="heading">
        <h1>Audit log</h1>
        <div className="flex gap-3">
          <button
            aria-label="Refresh audit events"
            disabled={verifying || list.loading}
            onClick={() => {
              setReport(undefined);
              setError("");
              list.refresh();
            }}
          >
            <RefreshCw size={16} />
          </button>
          <button className="primary" disabled={verifying} onClick={verify}>
            <ShieldCheck size={18} />
            {verifying ? "Verifying…" : "Verify Hash Chain"}
          </button>
        </div>
      </div>
      {report && (
        <section
          role="status"
          className={"verification " + (valid ? "good" : "bad")}
        >
          <h2>
            {valid ? <ShieldCheck /> : <ShieldAlert />}
            {valid ? "Verified" : "Tampered"} · {report.event_count} events
          </h2>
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
                  <th>Tool</th>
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
                    <td>{event.tool_name}</td>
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
