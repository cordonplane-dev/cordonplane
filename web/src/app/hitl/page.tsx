"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Check, Clock3, RefreshCw, X } from "lucide-react";
import { type Admin, type Approval, messageFor } from "../../lib/api";
import { useConsole } from "../console";
import { AdminPrompt, Digest, useRows } from "../admin-data";

const filters = ["pending", "approved", "rejected", "expired", "all"] as const;

function countdown(seconds: number) {
  const minutes = Math.floor(seconds / 60);
  return minutes + ":" + String(seconds % 60).padStart(2, "0");
}

function Queue({ admin }: { admin: Admin }) {
  const target = useSearchParams().get("approval");
  const [status, setStatus] = useState<(typeof filters)[number]>("pending");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [now, setNow] = useState(Date.now);
  const load = useCallback(() => admin.approvals(status), [admin, status]);
  const list = useRows(load);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  async function review(id: string, action: "approve" | "reject") {
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const reviewed = await admin.review(id, action, notes[id] ?? "");
      setNotice("Request " + reviewed.request_id + " " + reviewed.status + ".");
      setNotes((prev) => ({ ...prev, [id]: "" }));
    } catch (err) {
      setError(messageFor(err));
    } finally {
      setSaving(false);
      list.refresh();
    }
  }
  const rows = list.rows ?? [];
  const selected = rows.find((item) => item.id === target);
  const ordered = selected
    ? [selected, ...rows.filter((item) => item.id !== target)]
    : rows;
  return (
    <>
      <div className="heading">
        <h1>HITL approval queue</h1>
        <div className="flex items-center gap-4">
          {target && (
            <Link className="good underline" href="/playground">
              Back to playground
            </Link>
          )}
          <button disabled={saving || list.loading} onClick={list.refresh}>
            <RefreshCw size={16} />
            Refresh
          </button>
        </div>
      </div>
      <div
        className="flex gap-2 overflow-x-auto pb-5"
        role="group"
        aria-label="Filter by status"
      >
        {filters.map((filter) => (
          <button
            key={filter}
            className="capitalize"
            aria-pressed={status === filter}
            disabled={saving}
            onClick={() => {
              setStatus(filter);
              setError("");
              setNotice("");
            }}
          >
            {filter}
          </button>
        ))}
      </div>
      {notice && (
        <p role="status" className="good mb-4 break-all">
          {notice}
        </p>
      )}
      {(error || list.error) && <p role="alert">{error || list.error}</p>}
      {list.loading && <p role="status">Loading holds…</p>}
      {target && status === "pending" && list.rows && !selected && !notice && (
        <p className="muted mb-4">
          The linked hold is no longer pending or belongs to another tenant.
        </p>
      )}
      {list.rows && !rows.length && (
        <p className="panel empty">No requests in this view.</p>
      )}
      {ordered.length > 0 && (
        <section className="panel overflow-x-auto">
          <table className="queue">
            <thead>
              <tr>
                <th>Tool &amp; request ID</th>
                <th>Actor &amp; reason</th>
                <th>Redacted arguments</th>
                <th>Status</th>
                <th>Review</th>
              </tr>
            </thead>
            <tbody>
              {ordered.map((hold: Approval) => {
                const seconds = Math.ceil(
                  (Date.parse(hold.expires_at) - now) / 1000,
                );
                const expired =
                  (hold.status === "pending" || hold.status === "approved") &&
                  seconds <= 0;
                const state = expired ? "expired" : hold.status;
                return (
                  <tr
                    key={hold.id}
                    className={hold.id === target ? "linked" : ""}
                  >
                    <td>
                      <strong>{hold.tool_name}</strong>
                      <div className="muted text-xs mt-2">
                        {hold.request_id}
                      </div>
                    </td>
                    <td>
                      {hold.actor_id}
                      <div className="muted mt-2">{hold.reason}</div>
                    </td>
                    <td>
                      <details open={hold.id === target}>
                        <summary className="cursor-pointer good">
                          View JSON
                        </summary>
                        <pre className="json">
                          {JSON.stringify(hold.arguments_redacted, null, 2)}
                        </pre>
                      </details>
                      <div className="mt-2 text-xs muted">
                        SHA-256 <Digest value={hold.payload_sha256} />
                      </div>
                    </td>
                    <td>
                      <span className={"badge " + state}>{state}</span>
                      {state === "pending" && (
                        <time
                          dateTime={hold.expires_at}
                          className="mt-2 flex gap-1 items-center tabular-nums"
                          title={new Date(hold.expires_at).toLocaleString()}
                        >
                          <Clock3 size={14} />
                          {countdown(seconds)}
                        </time>
                      )}
                    </td>
                    <td>
                      {state === "pending" ? (
                        <>
                          <input
                            aria-label={"Review note for " + hold.request_id}
                            placeholder="Optional review note"
                            value={notes[hold.id] ?? ""}
                            disabled={admin.role === "viewer" || saving}
                            onChange={(e) =>
                              setNotes({ ...notes, [hold.id]: e.target.value })
                            }
                          />
                          <div className="flex gap-2 mt-2">
                            <button
                              className="primary"
                              disabled={admin.role === "viewer" || saving}
                              onClick={() => review(hold.id, "approve")}
                            >
                              <Check size={15} />
                              Approve
                            </button>
                            <button
                              className="danger"
                              disabled={admin.role === "viewer" || saving}
                              onClick={() => review(hold.id, "reject")}
                            >
                              <X size={15} />
                              Reject
                            </button>
                          </div>
                        </>
                      ) : (
                        hold.review_note || "—"
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}

export default function HitlPage() {
  const { admin } = useConsole();
  if (!admin) return <AdminPrompt title="HITL approval queue" />;
  return (
    <Suspense fallback={<p>Loading queue…</p>}>
      <Queue admin={admin} />
    </Suspense>
  );
}
